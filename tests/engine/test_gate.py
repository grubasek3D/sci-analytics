from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
import warnings
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from numpy.typing import NDArray

from sci_analytics import deployment
from sci_analytics import gate as core
from sci_analytics.deployment import (
    BelowFloorWarning,
    Closed,
    Compose,
    Databases,
    Deployment,
    Scan,
    Workspace,
    load,
)
from sci_analytics.gate import (
    CheckResult,
    Coefficient,
    ColumnProfile,
    FullDateError,
    Gate,
    GateError,
    ModelResult,
)

MODULE = Path(core.__file__)


@pytest.fixture
def out(tmp_path: Path) -> Path:
    return tmp_path / "out"


@pytest.fixture
def gate(out: Path) -> Gate:
    return Gate(lambda: out, 10)


def _read(path: Path) -> pd.DataFrame:
    return pd.read_csv(path)


def _assert_partners(table: pd.DataFrame, dims: Sequence[str]) -> None:
    """Each line along each dimension: no lone masked cell, and a masked cell above zero has
    another masked cell above zero unless the line has no visible cell above zero."""
    for dim in dims:
        others = [other for other in dims if other != dim]
        for _, line in table.groupby(others):
            masked = line["masked"].to_numpy(dtype=bool)
            above = (line["n"] > 0).to_numpy(dtype=bool)
            assert int(masked.sum()) != 1 or len(line) == 1
            assert int((masked & above).sum()) != 1 or not (above & ~masked).any()


def _profile(column: str = "age", /, **changes: object) -> ColumnProfile:
    values: dict[str, object] = {
        "table": "visits",
        "column": column,
        "dtype": "int",
        "n_rows": 1500,
        "null_share": 0.0,
        "cardinality": "medium",
        "detector_hits": {"national_id": 0.0},
        "distinct_share": 0.06,
        "value_range": ("0", "101"),
    }
    values.update(changes)
    return ColumnProfile(**values)  # type: ignore[arg-type]


# --- configuration --------------------------------------------------------------------------


@pytest.mark.parametrize("min_n", [9, 0, -1, True, 10.0])
def test_threshold_below_floor_rejected(min_n: object, out: Path) -> None:
    with pytest.raises(GateError):
        Gate(lambda: out, min_n)  # type: ignore[arg-type]


def test_threshold_at_floor_accepted(out: Path) -> None:
    assert Gate(lambda: out, core.MIN_N_FLOOR).min_n == 10


@pytest.mark.parametrize("name", ["", "Runs", "../runs", "runs.json", "/runs"])
def test_bad_run_manifest_name_rejected(name: str, out: Path) -> None:
    with pytest.raises(GateError):
        Gate(lambda: out, 10, run_manifest=name)


@pytest.mark.parametrize("notes", [(), ("one",), ("", "two"), ("one", "two", "three")])
def test_bad_null_share_notes_rejected(notes: tuple[str, ...], out: Path) -> None:
    with pytest.raises(GateError):
        Gate(lambda: out, 10, null_share_notes=notes)  # type: ignore[arg-type]


def _imported(nodes: Iterable[ast.AST]) -> set[str]:
    """Top-level package of each import, or the full module name for an engine module."""
    names: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None
            top = node.module.split(".")[0]
            names.add(node.module if top == "sci_analytics" else top)
    return names


def test_core_imports_only_stdlib_numpy_and_pandas_at_import_time() -> None:
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names)
    assert _imported(tree.body) - stdlib == {"numpy", "pandas"}
    # Inside functions and under `TYPE_CHECKING` the only engine module is the stdlib-only
    # `deployment`, so the gate still loads without the rest of the engine.
    assert _imported(ast.walk(tree)) - stdlib == {"numpy", "pandas", "sci_analytics.deployment"}


def test_out_dir_is_read_at_each_write(tmp_path: Path) -> None:
    current = {"dir": tmp_path / "first"}
    gate = Gate(lambda: current["dir"], 10)
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]})
    first = gate.write_table("t", df, dims=["unit"])
    current["dir"] = tmp_path / "second"
    second = gate.write_table("t", df, dims=["unit"])
    assert first == tmp_path / "first" / "t.csv"
    assert second == tmp_path / "second" / "t.csv"
    assert gate.written() == [first, second]


def test_instances_keep_separate_written_lists(tmp_path: Path) -> None:
    one, two = Gate(lambda: tmp_path / "one", 10), Gate(lambda: tmp_path / "two", 10)
    path = one.write_counts("c", {"k": 1})
    assert one.written() == [path]
    assert two.written() == []
    one.reset_written()
    assert one.written() == []


def test_limits_are_read_at_call_time(gate: Gate, monkeypatch: pytest.MonkeyPatch) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [50, 60, 70]})
    monkeypatch.setattr(core, "MAX_ROWS", 2)
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=["unit"])
    monkeypatch.setattr(core, "PCT_DECIMALS", 0)
    shares = pd.DataFrame({"unit": ["A"], "n": [50], "share_pct": [12.3456]})
    assert _read(gate.write_table("s", shares, dims=["unit"]))["share_pct"].tolist() == [12.35]


# --- tables ---------------------------------------------------------------------------------


def test_table_written_under_out_dir(gate: Gate, out: Path) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "mean_cost": [1234.567, 99.0]})
    path = gate.write_table("summary/costs", df, dims=["unit"])
    assert path == out / "summary" / "costs.csv"
    table = _read(path)
    assert table["n"].tolist() == [50, 60]
    assert table["mean_cost"].tolist() == [1234.57, 99.0]
    assert table["masked"].tolist() == [0, 0]
    assert gate.written() == [path]


def test_percent_columns_keep_more_places(gate: Gate) -> None:
    share = 100.0 * 10008 / 38424
    df = pd.DataFrame({"unit": ["A"], "n": [38424], "share_pct": [share], "cost_mean": [1234.5678]})
    table = _read(gate.write_table("t", df, dims=["unit"]))
    assert table["share_pct"].tolist() == [round(share, core.PCT_DECIMALS)]
    assert table["cost_mean"].tolist() == [1234.57]
    wide = _read(gate.write_table("t2", df, dims=["unit"], decimals=8))
    assert wide["share_pct"].tolist() == [round(share, 8)]


def test_small_cells_masked_with_measures(gate: Gate) -> None:
    df = pd.DataFrame(
        {"unit": ["A", "B", "C", "D"], "n": [9, 3, 40, 50], "mean_cost": [1.0, 2.0, 3.0, 4.0]}
    )
    table = _read(gate.write_table("t", df, dims=["unit"]))
    assert table["masked"].tolist() == [1, 1, 0, 0]
    assert table.loc[table["masked"] == 1, ["n", "mean_cost"]].isna().all().all()


def test_threshold_comes_from_instance(out: Path) -> None:
    strict = Gate(lambda: out, 20)
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [15, 16, 50]})
    assert strict.suppressed(df, ["unit"]).tolist() == [True, True, False]
    with pytest.raises(GateError):
        strict.write_model("m", ModelResult("m", n_obs=19, coefficients=[], metrics={}))


def test_zero_cells_stay_visible(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [0, 25]})
    assert _read(gate.write_table("t", df, dims=["unit"]))["masked"].tolist() == [0, 0]


def test_secondary_masking_one_dimension(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [4, 30, 80]})
    assert _read(gate.write_table("t", df, dims=["unit"]))["masked"].tolist() == [1, 1, 0]


def test_secondary_masking_two_dimensions(gate: Gate) -> None:
    df = pd.DataFrame(
        {
            "unit": ["A", "A", "A", "B", "B", "B"],
            "year": [2020, 2021, 2022, 2020, 2021, 2022],
            "n": [5, 40, 60, 30, 45, 70],
        }
    )
    masked = _read(gate.write_table("t", df, dims=["unit", "year"]))
    masked = masked[masked["masked"] == 1]
    assert (masked.groupby("unit").size() >= 2).all()
    assert (masked.groupby("year").size() >= 2).all()
    assert len(masked) == 4


def test_masked_zero_counts_as_a_partner_of_the_count_column(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [3, 0, 50, 60]})
    extra = np.array([False, True, False, False])
    # A limit, not a guarantee: two masked cells, so no partner joins, and the two sum to 3.
    assert gate.suppressed(df, ["unit"], extra=extra).tolist() == [True, True, False, False]
    zeros = pd.DataFrame({"unit": ["A", "B", "C"], "n": [0, 0, 40]})
    # A lone masked zero still gets a partner.
    lone = np.array([False, True, False])
    assert gate.suppressed(zeros, ["unit"], extra=lone).tolist() == [False, True, True]


def test_lone_masked_cell_among_zeros_gets_a_zero_partner(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [3, 0, 0]})

    masked = gate.suppressed(df, ["unit"])
    written = _read(gate.write_table("zero_partner", df, dims=["unit"]))

    assert masked.tolist() == [True, True, False]
    assert written["masked"].tolist() == [1, 1, 0]
    assert written["n"].isna().tolist() == [True, True, False]
    assert written.loc[2, "n"] == 0
    # A limit, not a guarantee: the two masked cells sum to the small count.


def test_zero_partner_only_when_the_line_has_no_non_zero_one(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [3, 0, 40, 20]})
    assert gate.suppressed(df, ["unit"]).tolist() == [True, False, False, True]
    zeros = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [0, 3, 0, 0]})
    # One zero joins, the first in row order; the rest stay visible.
    assert gate.suppressed(zeros, ["unit"]).tolist() == [True, True, False, False]


def test_zero_partner_takes_a_non_zero_partner_in_its_other_line(gate: Gate) -> None:
    df = pd.DataFrame(
        {
            "unit": [unit for unit in "ABCD" for _ in range(3)],
            "year": [2020, 2021, 2022] * 4,
            "n": [3, 0, 0, 30, 60, 40, 35, 45, 55, 20, 0, 25],
        }
    )
    table = df.assign(masked=gate.suppressed(df, ["unit", "year"]))

    def cell(unit: str, year: int) -> bool:
        return bool(table.loc[(table["unit"] == unit) & (table["year"] == year), "masked"].item())

    # Unit A has only zeros next to its small cell, so a zero joins it; in 2021 that zero is
    # alone again and takes the smallest non-zero cell, not the zero of unit D.
    assert cell("A", 2021)
    assert cell("C", 2021)
    assert not cell("D", 2021)
    assert not cell("A", 2022)
    _assert_partners(table, ["unit", "year"])


def test_zero_partner_does_not_stand_in_for_a_non_zero_partner_in_another_line(gate: Gate) -> None:
    df = pd.DataFrame(
        {
            "unit": [unit for unit in "ABCD" for _ in range(2)],
            "year": [2020, 2021] * 4,
            "n": [3, 0, 50, 4, 60, 70, 80, 90],
        }
    )
    # A's zero joins A's small cell. In 2021 it stands next to B's small cell, which still takes
    # the non-zero partner it has without the zero (C), so the masks of the table without the
    # zero partner all stay.
    masked = gate.suppressed(df, ["year", "unit"])
    assert masked.tolist() == [True, True, True, True, True, True, False, False]
    _assert_partners(df.assign(masked=masked), ["unit", "year"])


@pytest.mark.parametrize("seed", range(40))
def test_secondary_masking_with_zeros_keeps_its_line_rules(gate: Gate, seed: int) -> None:
    rng = np.random.default_rng(seed)
    draw = rng.random((4, 5))
    small, large = rng.integers(1, 10, draw.shape), rng.integers(10, 80, draw.shape)
    counts = np.where(draw < 0.4, 0, np.where(draw < 0.6, small, large))
    df = pd.DataFrame(
        {
            "unit": np.repeat(list("ABCD"), 5),
            "year": np.tile(np.arange(2020, 2025), 4),
            "n": counts.ravel().astype(np.int64),
        }
    )
    masked = gate.suppressed(df, ["unit", "year"])
    _assert_partners(df.assign(masked=masked), ["unit", "year"])
    assert gate.suppressed(df, ["unit", "year"], extra=masked).tolist() == masked.tolist()


def test_zero_masked_by_the_step_gets_a_zero_partner_only_without_a_non_zero_one(
    gate: Gate,
) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [0, 0, 0]})
    extra = np.array([True, False, False])
    assert gate.suppressed(df, ["unit"], extra=extra).tolist() == [True, True, False]
    mixed = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [0, 0, 40, 30]})
    extra = np.array([True, False, False, False])
    assert gate.suppressed(mixed, ["unit"], extra=extra).tolist() == [True, False, False, True]
    # A zero the step masks is itself the partner of a small cell; no further zero joins.
    paired = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [3, 0, 0, 0]})
    extra = np.array([False, False, True, False])
    assert gate.suppressed(paired, ["unit"], extra=extra).tolist() == [True, False, True, False]


RULES: tuple[core.SecondaryRule, ...] = ("nonzero", "zero_partners", "joined")


def _revealed(
    df: pd.DataFrame, dims: Sequence[str], mask: NDArray[np.bool_], zeros_known: bool
) -> set[int]:
    """Rows whose `n` is known from the visible cells and the total of every line along every
    dimension: visible, or masked and fixed by those equations (no bounds). With `zeros_known`
    the attacker also knows every zero cell, masked or not."""
    counts = df["n"].to_numpy(dtype=np.int64)
    unknown = mask & ~(zeros_known & (counts == 0))
    known = {int(row) for row in np.flatnonzero(~unknown)}
    if not unknown.any():
        return known
    lines: list[NDArray[np.bool_]] = []
    for dim in dims:
        others = [other for other in dims if other != dim]
        codes = (
            df.groupby(others).ngroup().to_numpy() if others else np.zeros(len(df), dtype=np.int64)
        )
        lines.extend(codes == code for code in np.unique(codes))
    matrix = np.vstack(lines).astype(np.float64)[:, unknown]
    rank = np.linalg.matrix_rank(matrix)
    for place, row in enumerate(np.flatnonzero(unknown)):
        unit = np.zeros((1, matrix.shape[1]))
        unit[0, place] = 1.0
        if np.linalg.matrix_rank(np.vstack([matrix, unit])) == rank:
            known.add(int(row))
    return known


def _small_revealed(
    df: pd.DataFrame, dims: Sequence[str], mask: NDArray[np.bool_], zeros_known: bool
) -> set[str]:
    counts = df["n"].to_numpy(dtype=np.int64)
    rows = _revealed(df, dims, mask, zeros_known)
    return {"".join(map(str, df.loc[row, dims])) for row in rows if 0 < counts[row] < 10}


def _mechanism_grid() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "unit": np.repeat(["U0", "U1", "U2"], 3),
            "year": ["Y0", "Y1", "Y2"] * 3,
            "n": [65, 0, 66, 50, 3, 3, 50, 0, 3],
        }
    )


def test_rules_differ_on_a_lone_cell_among_zeros(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [3, 0, 0]})
    assert gate.suppressed(df, ["unit"], rule="nonzero").tolist() == [True, False, False]
    assert gate.suppressed(df, ["unit"], rule="zero_partners").tolist() == [True, True, False]
    assert gate.suppressed(df, ["unit"]).tolist() == [True, True, False]
    with pytest.raises(GateError, match="rule"):
        gate.suppressed(df, ["unit"], rule="other")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("columns", "dims", "measures"),
    [
        ({"unit": list("ABC"), "n": [3, 0, 0]}, ["unit"], []),
        ({"unit": list("ABCD"), "n": [0, 3, 0, 0]}, ["unit"], []),
        (_mechanism_grid().to_dict("list"), ["unit", "year"], []),
        (
            {
                "unit": [unit for unit in "ABCD" for _ in range(3)],
                "year": [2020, 2021, 2022] * 4,
                "n": [3, 0, 0, 30, 60, 40, 35, 45, 55, 20, 0, 25],
            },
            ["unit", "year"],
            [],
        ),
        (
            {
                "unit": [unit for unit in "ABCD" for _ in range(2)],
                "year": [2020, 2021] * 4,
                "n": [3, 0, 50, 4, 60, 70, 80, 90],
            },
            ["year", "unit"],
            [],
        ),
        (
            {
                "unit": [unit for unit in "AB" for _ in range(4)],
                "year": [year for year in (2020, 2021) for _ in range(2)] * 2,
                "kind": ["x", "y"] * 4,
                "n": [3, 0, 0, 40, 0, 0, 25, 30],
            },
            ["unit", "year", "kind"],
            [],
        ),
        (
            {"unit": list("ABCD"), "n": [50, 55, 60, 65], "events": [3, np.nan, 0, 0]},
            ["unit"],
            ["events"],
        ),
    ],
    ids=["lone", "zero_first", "mechanism", "other_line", "stand_in", "three_dims", "measure"],
)
def test_joined_rule_holds_the_masks_with_and_without_zero_partners(
    gate: Gate, columns: dict[str, list[object]], dims: list[str], measures: list[str]
) -> None:
    df = pd.DataFrame(columns)
    masks = {rule: gate.suppressed(df, dims, count_measures=measures, rule=rule) for rule in RULES}
    joined = masks["joined"]
    assert bool((joined >= masks["nonzero"]).all())
    assert bool((joined >= masks["zero_partners"]).all())
    assert np.array_equal(gate.suppressed(df, dims, count_measures=measures), joined)
    again = gate.suppressed(df, dims, extra=joined, count_measures=measures)
    assert np.array_equal(again, joined)
    written = _read(gate.write_table("joined", df, dims=dims, count_measures=measures))
    assert written["masked"].astype(bool).tolist() == joined.tolist()


def test_joined_rule_is_not_worse_than_either_rule_where_zero_partners_alone_reveal_more(
    gate: Gate,
) -> None:
    df = _mechanism_grid()
    dims = ["unit", "year"]
    masks = {rule: gate.suppressed(df, dims, rule=rule) for rule in RULES}
    # Without zero partners U1Y1 is alone among the zeros of Y1. With them the zero U0Y1 joins
    # it, takes U0Y0 as its own partner, and U0Y0 replaces U1Y0 as the second mask of Y0.
    grids = {rule: mask.astype(int).reshape(3, 3).tolist() for rule, mask in masks.items()}
    assert grids["nonzero"] == [[0, 0, 0], [1, 1, 1], [1, 0, 1]]
    assert grids["zero_partners"] == [[1, 1, 1], [0, 1, 1], [1, 0, 1]]
    assert grids["joined"] == [[1, 1, 1], [1, 1, 1], [1, 0, 1]]
    # Zeros known: Y1 gives U1Y1 under every rule; with zero partners alone the visible U1Y0
    # then gives U1Y2 from the total of U1. Zeros unknown: the zero partners hide both.
    assert _small_revealed(df, dims, masks["nonzero"], True) == {"U1Y1"}
    assert _small_revealed(df, dims, masks["zero_partners"], True) == {"U1Y1", "U1Y2"}
    assert _small_revealed(df, dims, masks["joined"], True) == {"U1Y1"}
    assert _small_revealed(df, dims, masks["nonzero"], False) == {"U1Y1"}
    assert _small_revealed(df, dims, masks["zero_partners"], False) == set()
    assert _small_revealed(df, dims, masks["joined"], False) == set()


def _random_counts(rng: np.random.Generator, shape: tuple[int, ...]) -> pd.DataFrame:
    draw = rng.random(shape)
    small, large = rng.integers(1, 10, shape), rng.integers(10, 80, shape)
    counts = np.where(draw < 0.3, 0, np.where(draw < 0.5, small, large))
    names = ["unit", "year", "kind"][: len(shape)]
    cells = pd.MultiIndex.from_product([range(size) for size in shape], names=names)
    table = cells.to_frame(index=False).assign(n=counts.ravel().astype(np.int64))
    return table.assign(events=rng.binomial(table["n"].to_numpy(), 0.3))


@pytest.mark.parametrize("ndim", [1, 2, 3])
def test_joined_rule_on_random_tables_with_zeros_is_not_worse_than_either_rule(
    gate: Gate, ndim: int
) -> None:
    differs = 0
    for seed in range(60):
        rng = np.random.default_rng([ndim, seed])
        df = _random_counts(rng, tuple(int(size) for size in rng.integers(2, 6, ndim)))
        dims = [str(column) for column in df.columns[:ndim]]
        masks = {rule: gate.suppressed(df, dims, rule=rule) for rule in RULES}
        joined = masks["joined"]
        assert np.array_equal(gate.suppressed(df, dims, extra=joined), joined)
        for rule in ("nonzero", "zero_partners"):
            assert bool((joined >= masks[rule]).all())
            differs += not np.array_equal(joined, masks[rule])
            for zeros_known in (True, False):
                known = _revealed(df, dims, joined, zeros_known)
                assert known <= _revealed(df, dims, masks[rule], zeros_known)
        counted = {
            rule: gate.suppressed(df, dims, count_measures=["events"], rule=rule) for rule in RULES
        }
        assert bool((counted["joined"] >= counted["nonzero"]).all())
        assert bool((counted["joined"] >= counted["zero_partners"]).all())
        repeated = gate.suppressed(df, dims, extra=counted["joined"], count_measures=["events"])
        assert np.array_equal(repeated, counted["joined"])
    assert differs > 0


@pytest.mark.parametrize(
    ("counts", "extra"),
    [
        ([3, 0, 0], [0, 0, 0]),
        ([3, 0, 50, 60], [0, 1, 0, 0]),
        ([0, 50, 60], [1, 0, 0]),
        ([4, 30, 80], [0, 0, 0]),
        ([5, 200, 300, 400], [0, 0, 0, 1]),
    ],
)
def test_suppressed_mask_fed_back_as_extra_adds_nothing(
    gate: Gate, counts: list[int], extra: list[int]
) -> None:
    df = pd.DataFrame({"unit": [f"u{i}" for i in range(len(counts))], "n": counts})
    once = gate.suppressed(df, ["unit"], extra=np.array(extra, dtype=bool))
    assert gate.suppressed(df, ["unit"], extra=once).tolist() == once.tolist()


def test_extra_mask_masks_more_never_less(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [5, 200, 300, 400]})
    extra = np.array([False, False, False, True])
    table = _read(gate.write_table("t", df, dims=["unit"], extra_mask=extra))
    assert table["masked"].tolist() == [1, 0, 0, 1]
    assert gate.suppressed(df, ["unit"], extra=extra).tolist() == [True, False, False, True]


def test_labels_of_masked_rows_are_written_empty_only_when_named(gate: Gate) -> None:
    df = pd.DataFrame(
        {"hospital": ["H"] * 4, "unit": ["u-4711", "B", "C", "D"], "n": [3, 50, 60, 70]}
    )
    dims = ["hospital", "unit"]
    # A limit, not a guarantee: by default a masked row keeps its labels.
    assert "u-4711" in gate.write_table("kept", df, dims=dims).read_text(encoding="utf-8")
    hidden = gate.write_table("hidden", df, dims=dims, mask_labels=["unit"])
    assert hidden.read_text(encoding="utf-8").splitlines() == [
        "hospital,unit,n,masked",
        "H,,,1",
        "H,,,1",
        "H,C,60,0",
        "H,D,70,0",
    ]
    for bad in ("unit", ["n"], ["absent"]):
        with pytest.raises(GateError):
            gate.write_table("bad", df, dims=dims, mask_labels=bad)


@pytest.mark.parametrize("label", ["2026-03-14", "14.03.2026", "2026/3/14", "u_2026-03-14"])
def test_masked_row_with_a_date_label_is_refused(gate: Gate, out: Path, label: str) -> None:
    df = pd.DataFrame({"day": [label, "B", "C"], "n": [3, 40, 50]})
    with pytest.raises(FullDateError, match="Dimension day: a masked row") as excinfo:
        gate.write_table("t", df, dims=["day"])
    assert label not in str(excinfo.value)
    assert not out.exists()
    # Written empty, the label leaves nothing.
    gate.write_table("t", df, dims=["day"], mask_labels=["day"])


# Full dates with the shape a refusal names (digits as `N`, the whole run of digits and
# separators), and text that is not a full date: codes that go on after a separator, impossible
# days, months and years, a date touched by a digit, and other date forms.
FULL_DATES = [
    ("2026-03-14", "NNNN-NN-NN"),
    ("2026/3/14", "NNNN/N/NN"),
    ("14.03.2026", "NN.NN.NNNN"),
    ("1.2.2024", "N.N.NNNN"),
    ("2026-03-14 10:00", "NNNN-NN-NN"),
    ("2026-03-14T10:00", "NNNN-NN-NN"),
    ("3/14/2026", "N/NN/NNNN"),
    ("14-03-2026", "NN-NN-NNNN"),
    ("31.12.1900", "NN.NN.NNNN"),
    ("1.1.2099", "N.N.NNNN"),
    ("u_2026-03-14", "NNNN-NN-NN"),
    ("ward A, 14.03.2026.", "NN.NN.NNNN"),
    # A group before a date does not stop it, so the last date of a range is found.
    ("7.14.03.2026", "N.NN.NN.NNNN"),
    ("14.03.2026-15.03.2026", "NN.NN.NNNN-NN.NN.NNNN"),
]
NOT_DATES = [
    "99.06.0011",
    "5.51.01.0003056",
    "32.01.2024",
    "13.13.2024",
    "0.03.2024",
    "14.00.2024",
    "14.03.1899",
    "14.03.2100",
    "2026-13-14",
    "2026-03-32",
    "2026-03-00",
    "12026-03-14",
    "2026-03-145",
    "114.03.2026",
    "14.03.20261",
    "14.03.2026.5",
    "14.03.2026-1",
    "2026-03-14/2",
    "2026.03.14",
    "2026-03/14",
    "14 03 2026",
    "14.03.26",
    "2024-03",
    "2020-2025",
    "A12 Surgery (A12-A34)",
]


@pytest.mark.parametrize(("label", "shape"), FULL_DATES)
def test_full_date_pattern_finds_the_date_and_its_shape(label: str, shape: str) -> None:
    assert core._FULL_DATE.search(label) is not None
    assert core._date_shapes(label, ()) == [shape]
    # One pattern for every rule: a model name and a model term are refused with it too.
    assert core._dated(label)


@pytest.mark.parametrize("label", NOT_DATES)
def test_full_date_pattern_leaves_codes_and_other_forms(label: str) -> None:
    assert core._FULL_DATE.search(label) is None
    assert core._date_shapes(label, ()) == []
    assert not core._dated(label)


@pytest.mark.parametrize(("label", "shape"), FULL_DATES)
def test_full_date_in_a_visible_row_is_refused(
    gate: Gate, out: Path, label: str, shape: str
) -> None:
    df = pd.DataFrame({"day": [label, "B"], "n": [40, 50]})
    with pytest.raises(FullDateError) as excinfo:
        gate.write_table("t", df, dims=["day"])
    message = str(excinfo.value)
    assert message.startswith("Dimension day: a visible row has a full date in its label")
    assert f"shape {shape}." in message
    assert re.search("[0-9]", message) is None
    assert not out.exists()


@pytest.mark.parametrize("label", NOT_DATES)
def test_text_that_is_not_a_full_date_passes_in_any_row(gate: Gate, label: str) -> None:
    df = pd.DataFrame({"code": [label, "B", "C"], "n": [3, 40, 50]})
    table = _read(gate.write_table("t", df, dims=["code"]))
    assert table["code"].tolist() == [label, "B", "C"]
    assert table["masked"].tolist() == [1, 1, 0]
    term = f"code={label}"
    result = ModelResult("m", n_obs=500, coefficients=[Coefficient(term, 1.0)], metrics={})
    payload = json.loads(gate.write_model("m", result).read_text(encoding="utf-8"))
    assert payload["coefficients"][0]["term"] == term


def test_full_date_refusal_is_a_gate_error_of_its_own_type() -> None:
    assert issubclass(FullDateError, GateError)
    assert FullDateError is not GateError


def test_date_dims_let_full_dates_pass_in_visible_rows(gate: Gate, out: Path) -> None:
    df = pd.DataFrame(
        {
            "unit": ["A", "A", "B"],
            "day": ["2026-03-14", "14.03.2026", "2026-03-14"],
            "n": [40, 50, 60],
        }
    )
    text = gate.write_table("days", df, dims=["unit", "day"], date_dims=["day"]).read_text(
        encoding="utf-8"
    )
    assert "2026-03-14" in text and "14.03.2026" in text
    # Only the dimension named: a full date in another one is still refused.
    other = df.assign(unit=["2026-03-14", "A", "B"])
    with pytest.raises(FullDateError, match="Dimension unit: a visible row"):
        gate.write_table("other", other, dims=["unit", "day"], date_dims=["day"])
    assert not (out / "other.csv").exists()


def test_masked_row_with_a_full_date_is_refused_also_in_date_dims(gate: Gate, out: Path) -> None:
    df = pd.DataFrame({"day": ["2026-03-14", "2026-03-15", "2026-03-16"], "n": [3, 40, 50]})
    with pytest.raises(FullDateError, match="Dimension day: a masked row"):
        gate.write_table("t", df, dims=["day"], date_dims=["day"])
    assert not out.exists()
    # Written empty in masked rows, the dates of the visible rows stay.
    path = gate.write_table("t", df, dims=["day"], date_dims=["day"], mask_labels=["day"])
    assert path.read_text(encoding="utf-8").splitlines() == [
        "day,n,masked",
        ",,1",
        ",,1",
        "2026-03-16,50,0",
    ]


@pytest.mark.parametrize("date_dims", ["day", ["n"], ["cost"], ["absent"]])
def test_date_dims_must_name_dimensions_of_the_table(
    gate: Gate, out: Path, date_dims: Sequence[str]
) -> None:
    df = pd.DataFrame({"day": ["2026-03-14", "2026-03-15"], "n": [40, 50], "cost": [1.0, 2.0]})
    with pytest.raises(GateError, match="`date_dims` must be a sequence of dimension columns"):
        gate.write_table("t", df, dims=["day"], date_dims=date_dims)
    assert not out.exists()


def test_dimension_of_a_date_type_is_refused_also_in_date_dims(gate: Gate, out: Path) -> None:
    df = pd.DataFrame({"day": pd.to_datetime(["2020-01-01", "2020-01-02"]), "n": [50, 60]})
    with pytest.raises(GateError, match="Dimension day: group dates") as excinfo:
        gate.write_table("t", df, dims=["day"], date_dims=["day"])
    assert not isinstance(excinfo.value, FullDateError)
    assert not out.exists()


CODES = [("code", "NN.NN.NNNN")]


def test_declared_code_shape_is_not_a_date_in_its_column(out: Path) -> None:
    gate = Gate(lambda: out, 10, date_like_codes=CODES)
    df = pd.DataFrame({"code": ["12.03.2024", "01.02.2023", "B"], "n": [3, 40, 50]})
    # In a visible row and in a masked one, which keeps its label.
    assert _read(gate.write_table("t", df, dims=["code"]))["code"].tolist() == df["code"].tolist()
    # The same label in another column is a date.
    with pytest.raises(FullDateError, match="Dimension other: a masked row"):
        gate.write_table("other", df.rename(columns={"code": "other"}), dims=["other"])
    # Another shape in the column is a date, also when the date sits in a longer run.
    for label, shape in [("1.3.2024", "N.N.NNNN"), ("7.12.03.2024", "N.NN.NN.NNNN")]:
        longer = pd.DataFrame({"code": [label, "B"], "n": [40, 50]})
        with pytest.raises(FullDateError, match="Dimension code: a visible row") as excinfo:
            gate.write_table("longer", longer, dims=["code"])
        assert f"shape {shape}." in str(excinfo.value)
    assert sorted(path.name for path in out.iterdir()) == ["t.csv"]
    # Declared, the longer run is a code too.
    wider = Gate(lambda: out, 10, date_like_codes=[*CODES, ("code", "N.NN.NN.NNNN")])
    longer = pd.DataFrame({"code": ["7.12.03.2024", "B"], "n": [40, 50]})
    assert wider.write_table("longer", longer, dims=["code"]).is_file()


def test_declared_code_shape_is_not_a_date_in_the_level_of_its_variable(out: Path) -> None:
    gate = Gate(lambda: out, 10, date_like_codes=CODES)
    terms = ["code=12.03.2024", "C(code)[T.12.03.2024]", "code=12.03.2024 [ref]"]
    result = ModelResult(
        "m", n_obs=500, coefficients=[Coefficient(t, 1.0) for t in terms], metrics={}
    )
    payload = json.loads(gate.write_model("m", result).read_text(encoding="utf-8"))
    assert [row["term"] for row in payload["coefficients"]] == terms
    # Another variable, the variable part itself and another shape hold a date.
    for term in ["other=12.03.2024", "code_12.03.2024", "code=1.3.2024"]:
        coefficients = [Coefficient("age", 1.0), Coefficient(term, 1.0)]
        with pytest.raises(FullDateError, match="Coefficient 2: its term holds a full date"):
            gate.write_model("bad", ModelResult("m", 500, coefficients, {}))
    # A model name gets no code exception.
    named = ModelResult("code 12.03.2024", 500, [Coefficient("age", 1.0)], {})
    with pytest.raises(GateError, match="Model name") as excinfo:
        gate.write_model("bad", named)
    assert not isinstance(excinfo.value, FullDateError)
    assert not (out / "bad.json").exists()


@pytest.mark.parametrize(
    "codes",
    [
        "code",
        [("code",)],
        [("code", "NN.NN.NNNN", "x")],
        ["code:NN.NN.NNNN"],
        [(1, "NN.NN.NNNN")],
        [("co de", "NN.NN.NNNN")],
        [("code*", "NN.NN.NNNN")],
        [("*", "NN.NN.NNNN")],
        [("", "NN.NN.NNNN")],
        [("code", "")],
        [("code", "NN.NN")],
        [("code", "DD.MM.YYYY")],
        [("code", "99.99.9999")],
        [("code", "NN..NN.NNNN")],
        [("code", ".NN.NN.NNNN")],
        [("code", "NN.NN.NNNN ")],
        [("code", "NN NN NNNN")],
        [("code", "NN:NN:NNNN")],
        [("code", "N." * 60 + "N")],
    ],
)
def test_malformed_date_like_codes_stop_the_gate(out: Path, codes: object) -> None:
    with pytest.raises(GateError, match="`date_like_codes`"):
        Gate(lambda: out, 10, date_like_codes=codes)  # type: ignore[arg-type]


def test_code_patterns_of_the_gate_and_the_config_loader_agree() -> None:
    assert deployment.CODE_SHAPE.pattern == core._CODE_SHAPE.pattern
    assert deployment.CODE_COLUMN.pattern == core._COLUMN_PATTERN
    assert deployment.CODE_SHAPE_MAX_LEN == core.MAX_LABEL_LEN


@pytest.mark.parametrize("extra", [np.array([True, False]), np.array([[False], [False], [True]])])
def test_extra_mask_of_wrong_shape_rejected(gate: Gate, extra: NDArray[np.bool_]) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [50, 60, 70]})
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=["unit"], extra_mask=extra)
    with pytest.raises(GateError):
        gate.suppressed(df, ["unit"], extra=extra)


def test_count_measure_is_masked_only_when_named(gate: Gate) -> None:
    df = pd.DataFrame(
        {
            "unit": ["A", "B", "C"],
            "n": [50, 60, 70],
            "events": [3, 40, 50],
            "mean_cost": [1.0, 2.0, 3.0],
        }
    )
    plain = _read(gate.write_table("plain", df, dims=["unit"]))
    # A limit, not a guarantee: an unnamed second count is written as is.
    assert plain["masked"].tolist() == [0, 0, 0]
    assert plain["events"].tolist() == [3.0, 40.0, 50.0]

    named = _read(gate.write_table("named", df, dims=["unit"], count_measures=["events"]))
    assert named["masked"].tolist() == [1, 1, 0]
    assert named.loc[named["masked"] == 1, ["n", "events", "mean_cost"]].isna().all().all()
    assert named.loc[2, "events"] == 50
    assert gate.suppressed(df, ["unit"], count_measures=["events"]).tolist() == [True, True, False]


def test_count_measures_enter_secondary_masking_by_their_own_values(gate: Gate) -> None:
    df = pd.DataFrame(
        {"unit": ["A", "B", "C", "D"], "n": [50, 55, 60, 70], "events": [3, 0, 20, 30]}
    )
    masked = gate.suppressed(df, ["unit"], count_measures=["events"])
    # The count column alone adds B, whose zero events would leave A's events open in the total.
    assert masked.tolist() == [True, True, True, False]
    table = _read(gate.write_table("t", df, dims=["unit"], count_measures=["events"]))
    assert table["masked"].tolist() == [1, 1, 1, 0]


def test_count_measure_line_takes_one_zero_partner_only_without_a_non_zero_one(
    gate: Gate,
) -> None:
    df = pd.DataFrame(
        {"unit": ["A", "B", "C", "D"], "n": [50, 55, 60, 65], "events": [3, np.nan, 0, 0]}
    )
    # The count column adds B, whose events are missing, so A's events stand alone in their
    # line. No row has events above zero, so the first zero joins, and only one.
    assert gate.suppressed(df, ["unit"], count_measures=["events"]).tolist() == [
        True,
        True,
        True,
        False,
    ]
    paired = pd.DataFrame({"unit": ["A", "B", "C"], "n": [50, 55, 60], "events": [3, 0, 0]})
    # The partner the count column adds has zero events and is enough for the events line.
    assert gate.suppressed(paired, ["unit"], count_measures=["events"]).tolist() == [
        True,
        True,
        False,
    ]


def test_count_measure_may_be_float_with_missing_values(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "events": [np.nan, 12.0]})
    path = gate.write_table("t", df, dims=["unit"], count_measures=("events",))
    assert path.read_text(encoding="utf-8").splitlines() == [
        "unit,n,events,masked",
        "A,50,,0",
        "B,60,12,0",
    ]


@pytest.mark.parametrize(
    "count_measures",
    ["events", ["absent"], ["unit"], ["n"], ["fraction"], ["negative"], ["infinite"]],
)
def test_bad_count_measures_rejected(gate: Gate, out: Path, count_measures: Sequence[str]) -> None:
    df = pd.DataFrame(
        {
            "unit": ["A", "B"],
            "n": [50, 60],
            "events": [20, 30],
            "fraction": [1.5, 20.0],
            "negative": [-1, 20],
            "infinite": [np.inf, 20.0],
        }
    )
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=["unit"], count_measures=count_measures)
    with pytest.raises(GateError):
        gate.suppressed(df, ["unit"], count_measures=count_measures)
    assert not out.exists()


def test_text_count_measure_rejected_where_the_table_is_not_validated(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "label": ["x", "y"]})
    with pytest.raises(GateError):
        gate.suppressed(df, ["unit"], count_measures=["label"])


@pytest.mark.parametrize(
    ("n", "share"),
    [(50, 6.0), (50, 94.0), (5000, 0.06), (70, 4.3)],
    ids=["count", "complement", "six-places", "rounded-by-the-step"],
)
def test_pct_share_pinning_a_small_count_is_refused(
    gate: Gate, out: Path, n: int, share: float
) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [n, 60], "rate_pct": [share, 50.0]})
    with pytest.raises(GateError, match="Share rate_pct ") as excinfo:
        gate.write_table("t", df, dims=["unit"], share_bases={"rate_pct": "n"})
    assert not any(character.isdigit() for character in str(excinfo.value))
    # The same share of a count measure in a row with a large count.
    wide = pd.DataFrame(
        {"unit": ["A", "B"], "n": [9000, 9000], "ret_n": [n, 60], "ret_share_pct": [share, 50.0]}
    )
    with pytest.raises(GateError, match="Share ret_share_pct "):
        gate.write_table(
            "w",
            wide,
            dims=["unit"],
            count_measures=["ret_n"],
            share_bases={"ret_share_pct": "ret_n"},
        )
    assert not out.exists()


def test_pct_shares_that_pin_no_small_count_are_written(gate: Gate) -> None:
    df = pd.DataFrame(
        {
            "unit": ["A", "B", "C", "D", "E"],
            "n": [3, 15, 200, 70, 20],
            "rate_pct": [100.0 / 3.0, 50.0, 10.0, np.nan, 0.0],
            "ci_low_pct": [10.0, 37.5, 6.123457, 2.512345, 100.0],
            "column_pct": [1.0, 12.0, 60.0, 7.0, 20.0],
        }
    )
    bases = {"rate_pct": "n", "ci_low_pct": "n"}
    table = _read(gate.write_table("t", df, dims=["unit"], share_bases=bases))
    # A masked row is written empty, so its share is not checked.
    assert table["masked"].tolist() == [1, 1, 0, 0, 0]
    assert table.loc[2:, "ci_low_pct"].tolist() == [6.123457, 2.512345, 100.0]
    # A limit, not a guarantee: a share without a named base is written as given, even where it
    # times the count of its row is a whole number below the threshold.
    assert table.loc[4, "column_pct"] == 20.0


@pytest.mark.parametrize(
    "share_bases",
    [
        {"absent_pct": "n"},
        {"mean_cost": "n"},
        {"events": "n"},
        {"rate_pct": "mean_cost"},
        {"rate_pct": "unit"},
        {"rate_pct": "absent"},
        {"rate_pct": "n", "big_pct": "n"},
        ["rate_pct"],
    ],
)
def test_bad_share_bases_rejected(gate: Gate, out: Path, share_bases: Mapping[str, str]) -> None:
    df = pd.DataFrame(
        {
            "unit": ["A", "B"],
            "n": [50, 60],
            "events": [20, 30],
            "mean_cost": [1.0, 2.0],
            "rate_pct": [40.0, 50.0],
            "big_pct": [120.0, 50.0],
        }
    )
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=["unit"], count_measures=["events"], share_bases=share_bases)
    assert not out.exists()


@pytest.mark.parametrize(
    "column",
    ["id", "patient_id", "id_visit", "Email", "date_of_birth", "first_name", "phone", "dob", "MRN"],
)
def test_default_identifier_columns_rejected(gate: Gate, out: Path, column: str) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], column: [1, 2]})
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=["unit"])
    assert not out.exists()


def test_forbidden_columns_come_from_instance(out: Path) -> None:
    custom = Gate(lambda: out, 10, forbidden_columns=re.compile(r"^secret_.*$"))
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "patient_id": [1, 2]})
    custom.write_table("t", df, dims=["unit"])
    with pytest.raises(GateError):
        custom.write_table("t", df.rename(columns={"patient_id": "secret_x"}), dims=["unit"])


def test_reserved_mask_column_rejected(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "masked": [0, 0]})
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=["unit"])


def test_repeated_and_non_text_column_names_rejected(gate: Gate) -> None:
    repeated = pd.DataFrame([["A", 50, 1.0]], columns=["unit", "n", "unit"])
    with pytest.raises(GateError):
        gate.write_table("t", repeated, dims=["n"])
    numbered = pd.DataFrame({"unit": ["A"], "n": [50], 3: [1.0]})
    with pytest.raises(GateError):
        gate.write_table("t", numbered, dims=["unit"])


@pytest.mark.parametrize(
    ("df", "dims"),
    [
        (pd.DataFrame({"unit": ["A", "B"], "cost": [1.0, 2.0]}), ["unit"]),
        (pd.DataFrame({"unit": ["A"], "n": [50.0]}), ["unit"]),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, None]}), ["unit"]),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, -1]}), ["unit"]),
        (
            pd.DataFrame({"a": ["x"], "b": ["x"], "c": ["x"], "d": ["x"], "n": [50]}),
            ["a", "b", "c", "d"],
        ),
        (pd.DataFrame({"unit": ["A", "A"], "n": [50, 60]}), ["unit"]),
        (pd.DataFrame({"n": [50, 60]}), []),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]}), ["unit", "unit"]),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]}), ["n"]),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]}), ["missing"]),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "note": ["x", "y"]}), ["unit"]),
        (pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "flag": [True, False]}), ["unit"]),
        (pd.DataFrame({"cost": [10.5, 11.5], "n": [50, 60]}), ["cost"]),
        (
            pd.DataFrame({"day": pd.to_datetime(["2020-01-01", "2020-01-02"]), "n": [50, 60]}),
            ["day"],
        ),
        (pd.DataFrame({"unit": ["x" * 121, "B"], "n": [50, 60]}), ["unit"]),
        (pd.DataFrame({"code": range(2001), "n": 50}), ["code"]),
    ],
)
def test_bad_tables_rejected(gate: Gate, out: Path, df: pd.DataFrame, dims: list[str]) -> None:
    with pytest.raises(GateError):
        gate.write_table("t", df, dims=dims)
    assert not out.exists()


@pytest.mark.parametrize("name", ["../escape", "/abs", "a/../b", "Upper", "a.csv", ""])
def test_unsafe_output_name_rejected(gate: Gate, name: str) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]})
    with pytest.raises(GateError):
        gate.write_table(name, df, dims=["unit"])


def _writers(gate: Gate) -> dict[str, tuple[str, Callable[[str], Path]]]:
    """Every output kind of the gate: file suffix and a write of valid synthetic content."""
    table = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]})
    model = ModelResult("m", n_obs=500, coefficients=[], metrics={})
    diff = {("visits", "age"): {"a": "int", "b": "int"}}
    return {
        "table": (".csv", lambda name: gate.write_table(name, table, dims=["unit"])),
        "model": (".json", lambda name: gate.write_model(name, model)),
        "schema": (".json", lambda name: gate.write_schema(name, [_profile()])),
        "checks": (".json", lambda name: gate.write_checks(name, [CheckResult("db", True)])),
        "counts": (".json", lambda name: gate.write_counts(name, {"files": 1})),
        "schema_diff": (".json", lambda name: gate.write_schema_diff(name, diff)),
    }


@pytest.mark.parametrize("kind", ["table", "model", "schema", "checks", "counts", "schema_diff"])
def test_link_on_the_path_cannot_lead_a_write_out_of_the_results_directory(
    gate: Gate, out: Path, tmp_path: Path, kind: str
) -> None:
    """A directory link, a deeper name under it, a file link and a dangling file link: each is
    refused before anything is written or created outside."""
    outside = tmp_path / "outside"
    outside.mkdir()
    out.mkdir()
    (out / "link").symlink_to(outside, target_is_directory=True)
    suffix, write = _writers(gate)[kind]
    (outside / f"kept{suffix}").write_text("before", encoding="utf-8")
    (out / f"kept{suffix}").symlink_to(outside / f"kept{suffix}")
    (out / f"dangling{suffix}").symlink_to(outside / f"new{suffix}")

    for name in ("link/result", "link/deeper/result", "kept", "dangling"):
        with pytest.raises(GateError, match="out of the results directory"):
            write(name)

    assert sorted(p.name for p in outside.iterdir()) == [f"kept{suffix}"]
    assert (outside / f"kept{suffix}").read_text(encoding="utf-8") == "before"
    assert gate.written() == []


def test_link_cannot_lead_the_run_manifest_out_of_the_results_directory(
    out: Path, tmp_path: Path
) -> None:
    """The manifest written after a step and the mark a gate below the floor sets on writing."""
    outside = tmp_path / "outside"
    outside.mkdir()
    out.mkdir()
    (out / "control").symlink_to(outside, target_is_directory=True)
    gate = Gate(lambda: out, 10)
    with pytest.warns(BelowFloorWarning):
        low = Gate(lambda: out, 5, allow_below_floor=True)
    table = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]})

    gate.write_table("t", table, dims=["unit"])
    with pytest.raises(GateError, match="out of the results directory"):
        gate.write_run_manifest("step", None, False, "2026-12-10T09:30:00")
    with pytest.raises(GateError, match="out of the results directory"):
        low.write_table("u", table, dims=["unit"])

    assert list(outside.iterdir()) == []


def test_results_directory_may_itself_be_a_link_and_links_inside_it_are_followed(
    tmp_path: Path,
) -> None:
    real = tmp_path / "real-results"
    (real / "sub").mkdir(parents=True)
    linked = tmp_path / "results"
    linked.symlink_to(real, target_is_directory=True)
    (real / "alias").symlink_to(real / "sub", target_is_directory=True)
    gate = Gate(lambda: linked, 10)

    for kind, (suffix, write) in _writers(gate).items():
        assert write(kind) == linked / f"{kind}{suffix}"
    assert gate.write_counts("alias/counters", {"files": 1}) == linked / "alias/counters.json"
    manifest = gate.write_run_manifest("step", None, False, "2026-12-10T09:30:00")

    assert (real / "sub" / "counters.json").is_file()
    assert manifest == linked / "control/runs.json"
    entries = json.loads((real / "control" / "runs.json").read_text(encoding="utf-8"))
    assert "alias/counters.json" in entries
    assert "table.csv" in entries


def test_error_message_names_columns_not_values(gate: Gate) -> None:
    df = pd.DataFrame({"unit": ["SECRET-A", "SECRET-A"], "n": [50, 60]})
    with pytest.raises(GateError) as excinfo:
        gate.write_table("t", df, dims=["unit"])
    assert "SECRET" not in str(excinfo.value)


@pytest.mark.parametrize(
    "column",
    ["1962-03-14", "2024", "share pct", "a.b", "za\u017c\u00f3\u0142\u0107", "x" * 65, "_1"],
)
def test_column_names_must_be_names(gate: Gate, out: Path, column: str) -> None:
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], column: [0.5, 0.25]})
    with pytest.raises(GateError) as excinfo:
        gate.write_table("t", df, dims=["unit"])
    assert column not in str(excinfo.value)
    assert not out.exists()
    for name in ("1b_benefit", "Mean_cost", "x" * 64):
        accepted = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], name: [0.5, 0.25]})
        assert gate.write_table("t", accepted, dims=["unit"]).is_file()


def test_too_many_columns_rejected(gate: Gate, out: Path) -> None:
    measures = {f"m{i}": [1.0, 2.0] for i in range(core.MAX_COLUMNS - 2)}
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], **measures})
    assert gate.write_table("t", df, dims=["unit"]).is_file()
    with pytest.raises(GateError):
        gate.write_table("t", df.assign(extra=[1.0, 2.0]), dims=["unit"])


# --- models ---------------------------------------------------------------------------------


def test_model_written(gate: Gate) -> None:
    result = ModelResult(
        model="logit_outcome",
        n_obs=1000,
        n_events=70,
        coefficients=[
            Coefficient("age", 0.0123456789, 0.01, 0.02, 0.001),
            Coefficient("const", -2.0),
        ],
        metrics={"auc": 0.8361234567, "brier": float("nan")},
    )
    payload = json.loads(gate.write_model("models/logit", result).read_text(encoding="utf-8"))
    assert payload["n_obs"] == 1000
    assert payload["metrics"] == {"auc": 0.836123, "brier": None}
    assert payload["coefficients"][0]["estimate"] == 0.012346
    assert payload["coefficients"][1]["ci_low"] is None


@pytest.mark.parametrize(
    "result",
    [
        ModelResult("m", n_obs=9, coefficients=[], metrics={}),
        ModelResult("m", n_obs=500, n_events=3, coefficients=[], metrics={}),
        ModelResult("m", n_obs=500, n_events=495, coefficients=[], metrics={}),
        ModelResult(
            "m",
            n_obs=5000,
            coefficients=[Coefficient(f"t{i}", 1.0) for i in range(501)],
            metrics={},
        ),
        ModelResult("m", n_obs=500, coefficients=[], metrics={"not an identifier": 1.0}),
        ModelResult("m", n_obs=500, coefficients=[], metrics={"1st": 1.0}),
        ModelResult("", n_obs=500, coefficients=[], metrics={}),
        ModelResult("m", n_obs=500, coefficients=[Coefficient("x" * 121, 1.0)], metrics={}),
    ],
)
def test_bad_models_rejected(gate: Gate, out: Path, result: ModelResult) -> None:
    with pytest.raises(GateError):
        gate.write_model("m", result)
    assert not out.exists()


@pytest.mark.parametrize(
    "term", ["patient_id=4711", "C(patient_id)[T.4711]", "id", "age:dob", "MRN=x", "dob"]
)
def test_coefficient_of_an_identifying_variable_is_refused(
    gate: Gate, out: Path, term: str
) -> None:
    result = ModelResult("m", n_obs=500, coefficients=[Coefficient(term, 1.0)], metrics={})
    with pytest.raises(GateError) as excinfo:
        gate.write_model("m", result)
    assert "4711" not in str(excinfo.value)
    assert not out.exists()


def test_level_of_a_coefficient_is_free_text(gate: Gate) -> None:
    terms = [
        "ward=id",
        "age_class=70+",
        "(sta\u0142a)",
        "p\u0142e\u0107_kobieta=tak",
        "C(ward)[T.a]",
        "year=2024",
        "month=2024-03",
        "period=2020-2025",
        "code=1234567",
        "group=A12 Surgery (A12-A34) [ref]",
        "ward=" + "a" * (core.MAX_LABEL_LEN - 5),
    ]
    result = ModelResult(
        "m", n_obs=500, coefficients=[Coefficient(t, 1.0) for t in terms], metrics={}
    )
    payload = json.loads(gate.write_model("m", result).read_text(encoding="utf-8"))
    # A limit, not a guarantee: the level after `=` or `[` is written as given, up to
    # `MAX_LABEL_LEN` characters for the whole term, unless it holds a full date or 8 digits in a
    # row (`test_term_with_a_full_date_or_eight_digits_is_refused`).
    assert [row["term"] for row in payload["coefficients"]] == terms


@pytest.mark.parametrize(
    "term",
    [
        "ward=Cardiology_born_1962-03-14",
        "C(day)[T.14.03.2024]",
        "admission=2024/3/14",
        "day=1.2.2024",
        "code=19620314",
        "record=123456789012",
        "born_1962-03-14",
        "x19620314",
    ],
)
def test_term_with_a_full_date_or_eight_digits_is_refused(gate: Gate, out: Path, term: str) -> None:
    # A refusal, not an empty term. A term without `=` or `[` is checked whole, so a dummy
    # named `born_1962-03-14` is refused like a level.
    result = ModelResult(
        "m",
        n_obs=500,
        coefficients=[Coefficient("age", 1.0), Coefficient(term, 1.0)],
        metrics={},
    )
    with pytest.raises(GateError) as excinfo:
        gate.write_model("m", result)
    assert "Coefficient 2" in str(excinfo.value)
    assert term not in str(excinfo.value)
    # A full date has its own type; 8 digits in a row, which no declared code can release, not.
    assert isinstance(excinfo.value, FullDateError) is (core._FULL_DATE.search(term) is not None)
    assert not out.exists()


@pytest.mark.parametrize(
    "name",
    [
        "x" * (core.MAX_LABEL_LEN + 1),
        "model \u2192 refit",
        "cost/day",
        "model\tA",
        "model [A]",
        "cost + age",
        "cost > 1000",
        "model 2024-03-14",
        "logit: outcome, 14.03.2024; estimate = odds ratio",
        "model 14.03.2024",
        "visits 19620314",
        "logit: outcome = 19620314",
        "12345678",
        "2024 (1)",
        "2024: 1, 2; = 3",
        "",
    ],
)
def test_model_name_outside_the_pattern_is_refused(gate: Gate, out: Path, name: str) -> None:
    # A refusal, not an empty name.
    result = ModelResult(name, n_obs=500, coefficients=[Coefficient("age", 1.0)], metrics={})
    with pytest.raises(GateError) as excinfo:
        gate.write_model("m", result)
    if name:
        assert name not in str(excinfo.value)
    assert not out.exists()


@pytest.mark.parametrize(
    "name",
    [
        "x" * core.MAX_LABEL_LEN,
        "logit_outcome",
        "logit: outcome; estimate = odds ratio",
        "GLM gamma log: cost, sensitivity (step 2): flag from 0 to 1; estimate = ratio of means",
        "GLM gamma (cost) without 2024",
        "Mod\u00e8le logit 30 jours - sensibilit\u00e9",
        "logit v1.2 (2020-2025)",
        "cost 1234567",
        "\u017b",
    ],
)
def test_model_name_on_the_pattern_is_written(gate: Gate, name: str) -> None:
    result = ModelResult(name, n_obs=500, coefficients=[Coefficient("age", 1.0)], metrics={})
    payload = json.loads(gate.write_model("m", result).read_text(encoding="utf-8"))
    assert payload["model"] == name


def test_underscore_date_in_a_term_and_digit_runs_in_counter_keys_and_result_names_pass(
    gate: Gate,
) -> None:
    """Limit: a date with underscores for separators is not a full date, so it passes in the
    level of a term, and counter keys and result names take 8 digits in a row, which a term may
    not hold (`test_term_with_a_full_date_or_eight_digits_is_refused`)."""
    result = ModelResult(
        model="visits",
        n_obs=100,
        coefficients=[Coefficient(term="ward=Cardiology_born_1962_03_14", estimate=0.5)],
        metrics={},
    )
    model = gate.write_model("model", result)
    counts = gate.write_counts("counters_19620314", {"born_19620314": 1})

    payload = json.loads(model.read_text(encoding="utf-8"))
    assert payload["coefficients"][0]["term"] == "ward=Cardiology_born_1962_03_14"
    assert counts.name == "counters_19620314.json"
    assert json.loads(counts.read_text(encoding="utf-8")) == {"born_19620314": 1}


# --- schema profiles ------------------------------------------------------------------------


def test_schema_written_with_range(gate: Gate) -> None:
    profiles = [_profile(), _profile("admission_month", value_range=("2020-01", "2025-06"))]
    rows = json.loads(gate.write_schema("profile/ranges", profiles).read_text(encoding="utf-8"))
    assert rows[0]["value_range"] == ["0", "101"]
    assert rows[0]["distinct_share"] == 0.06
    assert rows[1]["value_range"] == ["2020-01", "2025-06"]


def test_null_share_notes_come_from_instance(out: Path) -> None:
    custom = Gate(lambda: out, 10, null_share_notes=("few missing", "few filled"))
    plain: dict[str, object] = {
        "null_share": None,
        "detector_hits": {},
        "distinct_share": None,
        "value_range": None,
    }
    withheld = _profile(null_share_note="few missing", **plain)
    rows = json.loads(custom.write_schema("p", [withheld]).read_text(encoding="utf-8"))
    assert rows[0]["null_share_note"] == "few missing"
    default_note = _profile(null_share_note=core.DEFAULT_NULL_SHARE_NOTES[0], **plain)
    with pytest.raises(GateError):
        custom.write_schema("p", [default_note])


def test_small_row_count_of_a_profile_is_written_empty(gate: Gate) -> None:
    withheld: dict[str, object] = {
        "null_share": None,
        "null_share_note": core.DEFAULT_NULL_SHARE_NOTES[1],
        "detector_hits": {},
        "distinct_share": None,
        "value_range": None,
    }
    profiles = [_profile(n_rows=7, **withheld), _profile(n_rows=0, value_range=None), _profile()]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    assert [row["n_rows"] for row in rows] == [None, 0, 1500]


@pytest.mark.parametrize(
    ("distinct_share", "n_rows", "null_share"),
    [
        (2 / 1500, 1500, 0.0),
        (1 - 3 / 1500, 1500, 0.0),
        (1 / 1000, 2000, 0.5),
        (4 / 990, 1000, 0.01),
    ],
    ids=["few-values", "few-repeats", "share-of-the-filled-values", "rounded"],
)
def test_distinct_share_pinning_a_small_count_is_written_empty(
    gate: Gate, distinct_share: float, n_rows: int, null_share: float
) -> None:
    profile = _profile(distinct_share=distinct_share, n_rows=n_rows, null_share=null_share)
    rows = json.loads(gate.write_schema("p", [profile]).read_text(encoding="utf-8"))
    assert rows[0]["distinct_share"] is None
    # Not a refusal: the rest of the row is written.
    assert rows[0]["cardinality"] == "medium"
    assert rows[0]["null_share"] == null_share


def test_distinct_share_of_many_values_and_repeats_is_written(gate: Gate) -> None:
    shares = [1.0, 0.06, 10 / 1500, 1 - 10 / 1500]
    profiles = [_profile(distinct_share=share) for share in shares]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    assert [row["distinct_share"] for row in rows] == [round(share, 6) for share in shares]


@pytest.mark.parametrize(
    ("hit_share", "n_rows", "null_share"),
    [
        (1 - 1 / 1500, 1500, 0.0),
        (1 - 9 / 1500, 1500, 0.0),
        (1 - 3 / 1000, 2000, 0.5),
    ],
    ids=["rest-of-one", "rest-below-threshold", "rest-of-the-filled-values"],
)
def test_detector_hit_share_with_a_small_rest_is_written_empty(
    gate: Gate, hit_share: float, n_rows: int, null_share: float
) -> None:
    profile = _profile(
        detector_hits={"national_id": hit_share},
        n_rows=n_rows,
        null_share=null_share,
        value_range=None,
    )
    rows = json.loads(gate.write_schema("p", [profile]).read_text(encoding="utf-8"))
    assert rows[0]["detector_hits"] == {"national_id": None}
    # Not a refusal: the rest of the row is written.
    assert rows[0]["cardinality"] == "medium"
    assert rows[0]["null_share"] == null_share


def test_detector_hit_share_with_no_rest_or_a_large_one_is_written(gate: Gate) -> None:
    shares = [1.0, 1 - 10 / 1500, 0.5, 0.0]
    profiles = [
        _profile(detector_hits={"national_id": share}, value_range=None) for share in shares
    ]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    assert [row["detector_hits"] for row in rows] == [
        {"national_id": round(share, 6)} for share in shares
    ]


@pytest.mark.parametrize(
    "bad",
    [
        _profile(cardinality="unique"),
        _profile(cardinality="huge"),
        _profile(detector_hits={"national_id": 0.4}),
        _profile(detector_hits={"not id": 0.0}),
        _profile(detector_hits={"national_id": 1.5}),
        _profile(value_range=("2020-01-15", "2025-06-30")),
        _profile(value_range=("Smith", "Jones")),
        _profile(distinct_share=1.5),
        _profile(null_share=1.5),
        _profile(null_share=3 / 1500),
        _profile(null_share=1 - 3 / 1500),
        _profile(null_share=None),
        _profile(null_share=None, null_share_note="<min_n missing"),
        _profile(null_share_note="<min_n missing"),
        _profile(detector_hits={"national_id": 2 / 1500}, value_range=None),
        _profile(table=""),
    ],
)
def test_bad_schema_rejected(gate: Gate, out: Path, bad: ColumnProfile) -> None:
    with pytest.raises(GateError):
        gate.write_schema("profile/ranges", [bad])
    assert not out.exists()


@pytest.mark.parametrize(
    "profile",
    [
        _profile("patient_id"),
        _profile("PATIENT_ID", value_range=None),
        _profile("birth_date", dtype="date", value_range=("1930-01", "2024-12")),
        _profile("dob", value_range=("2020-01-15", "2025-06-30")),
        _profile("mrn", cardinality="unique", distinct_share=1.0),
        _profile(
            "id",
            null_share=None,
            null_share_note=core.DEFAULT_NULL_SHARE_NOTES[0],
            detector_hits={"national_id": None},
            distinct_share=0.5,
        ),
    ],
    ids=["range", "no-range", "month-range", "date-range", "unique", "withheld-null-share"],
)
def test_identifying_column_in_a_profile_keeps_its_entry_without_descriptive_values(
    gate: Gate, profile: ColumnProfile
) -> None:
    row = json.loads(gate.write_schema("p", [profile]).read_text(encoding="utf-8"))[0]
    # Written, not refused: the distinct share and the range are empty whatever the step passes.
    assert row["distinct_share"] is None
    assert row["value_range"] is None
    assert (row["table"], row["column"], row["dtype"]) == (
        profile.table,
        profile.column,
        profile.dtype,
    )
    assert row["n_rows"] == profile.n_rows
    assert row["null_share"] == profile.null_share
    assert row["null_share_note"] == profile.null_share_note
    assert row["cardinality"] == profile.cardinality
    assert row["detector_hits"] == dict(profile.detector_hits)


def test_column_with_another_name_keeps_its_descriptive_values(gate: Gate) -> None:
    profiles = [
        _profile("age"),
        _profile("ward_id_text", value_range=None),
        _profile("identity", value_range=None),
        _profile("admission_month", dtype="date", value_range=("2020-01", "2025-06")),
    ]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    assert [row["distinct_share"] for row in rows] == [0.06] * 4
    assert [row["value_range"] for row in rows] == [
        ["0", "101"],
        None,
        None,
        ["2020-01", "2025-06"],
    ]


# Table and column names outside and on the column pattern, for profiles and schema comparisons.
NOT_NAMES = [
    "1962-03-14",
    "2024",
    "varchar(255)",
    "int unsigned",
    "a.b",
    "za\u017c\u00f3\u0142\u0107",
    "x" * 65,
    "_1",
    "",
]
NAMES = ["1b_benefit", "Mean_cost", "x" * 64, "bigint", "decimal_16_2", "A"]
# Column types outside and on the type pattern, for profiles and schema comparisons. A list of
# values holds data, so `enum` and `set` with parentheses never pass.
NOT_TYPES = [
    "enum('A','B')",
    "set('A','B')",
    "ENUM('A')",
    "enum(1,2)",
    "Set(1)",
    "enum()",
    "varchar(123456)",
    "varchar(19620314)",
    "decimal(16,123456)",
    "decimal(1,2,3)",
    "varchar()",
    "varchar(max)",
    "varchar('A')",
    "varchar(50) A",
    "varchar(50)(50)",
    "int unsigned A",
    "int zerofill unsigned",
    "int  unsigned",
    "1962-03-14",
    "1962(3)",
    "2024 unsigned",
    "za\u017c\u00f3\u0142\u0107(5)",
    "x" * 65,
    "x" * 65 + "(5)",
    "int\n",
    "_1",
    "",
    # Names of several words outside the closed list, in another order or spelling, or with
    # something after them.
    "time with secret zone",
    "timestamp with time",
    "timestamp with zone",
    "timestamp time zone",
    "time with time zone with time zone",
    "date with time zone",
    "varchar(50) with time zone",
    "timestamp with time zone unsigned",
    "timestamp with time zone(6)",
    "timestamp(123456) with time zone",
    "timestamp with time zone 2024",
    "timestamp with local time zone",
    "double precision 1962",
    "double precision A",
    "double secret",
    "secret precision",
    "character varying(50) A",
    "character varying varying",
    "character varying(123456)",
    "national character varying(50)",
    "char varying(50)",
    "bit varying varying",
    "interval year to day",
    "interval year to month to day",
    "interval secret",
    "interval second second",
    "interval(3) second",
    "interval day to second(123456)",
    "DOUBLE PRECISION",
    "Double precision",
    "TIMESTAMP WITH TIME ZONE",
    "timestamp WITH TIME ZONE",
    "INTERVAL YEAR TO MONTH",
    "double  precision",
    "double precision ",
    " double precision",
    "double\tprecision",
    "timestamp(6)  with time zone",
    "character varying (50)",
    "character varying(50)[]",
    "with time zone",
]
TYPES = [
    "int",
    "date",
    "varchar(50)",
    "varchar(65535)",
    "char(1)",
    "decimal(16,2)",
    "decimal(10,2) unsigned",
    "int unsigned",
    "int(10) unsigned zerofill",
    "int zerofill",
    "enum",
    "set",
    "enumeration(5)",
    "x" * 64 + "(5)",
]
# Column types as MySQL writes them in `information_schema.columns.column_type`, after the type
# syntax of the MySQL 8.4 Reference Manual (13.1.1 numeric, 13.2.1 date and time, 13.3.1 string
# types), with the display widths of MySQL 5.7, the JSON type and spatial types. They passed the
# single-word pattern of types and are written unchanged now that the pattern also takes names of
# several words; a list of values stays refused (`NOT_TYPES`).
SINGLE_WORD_COLUMN_TYPES = [
    "bit(1)",
    "bit(64)",
    "tinyint",
    "tinyint(1)",
    "tinyint unsigned",
    "tinyint(3) unsigned zerofill",
    "smallint",
    "smallint(5) unsigned",
    "mediumint unsigned",
    "int",
    "int(11)",
    "int unsigned",
    "int(10) unsigned zerofill",
    "bigint",
    "bigint unsigned",
    "bigint(20) unsigned",
    "decimal(10,0)",
    "decimal(16,2) unsigned",
    "decimal(65,30) unsigned zerofill",
    "float",
    "float(7,4)",
    "float unsigned",
    "double",
    "double(10,2) unsigned",
    "double unsigned zerofill",
    "date",
    "datetime",
    "datetime(6)",
    "timestamp",
    "timestamp(3)",
    "time",
    "time(6)",
    "year",
    "year(4)",
    "char(0)",
    "char(255)",
    "varchar(5)",
    "varchar(21844)",
    "binary(16)",
    "varbinary(255)",
    "tinyblob",
    "blob",
    "mediumblob",
    "longblob",
    "tinytext",
    "text",
    "mediumtext",
    "longtext",
    "json",
    "geometry",
    "point",
    "geomcollection",
    "enum",
    "set",
]
# Every name and alias of the PostgreSQL 19 table "Data Types" (8.1) as `format_type` writes it,
# in lower case with single spaces, with a length or a precision where the table allows one, each
# interval field of section 8.5, and the multi-word name of MySQL `DOUBLE PRECISION[(M,D)]
# [UNSIGNED] [ZEROFILL]`. The names of several words are a closed list.
POSTGRESQL_TYPES = [
    "bigint",
    "int8",
    "bigserial",
    "serial8",
    "bit",
    "bit(5)",
    "bit varying",
    "bit varying(5)",
    "varbit(5)",
    "boolean",
    "bool",
    "box",
    "bytea",
    "character",
    "character(1)",
    "char(1)",
    "bpchar",
    "bpchar(5)",
    "character varying",
    "character varying(50)",
    "character varying(65535)",
    "varchar(50)",
    "cidr",
    "circle",
    "date",
    "double precision",
    "double precision(10,2) unsigned zerofill",
    "float",
    "float8",
    "inet",
    "integer",
    "int",
    "int4",
    "interval",
    "interval(3)",
    "interval year",
    "interval month",
    "interval day",
    "interval hour",
    "interval minute",
    "interval second",
    "interval second(3)",
    "interval year to month",
    "interval day to hour",
    "interval day to minute",
    "interval day to second",
    "interval day to second(6)",
    "interval hour to minute",
    "interval hour to second",
    "interval hour to second(0)",
    "interval minute to second",
    "interval minute to second(2)",
    "json",
    "jsonb",
    "line",
    "lseg",
    "macaddr",
    "macaddr8",
    "money",
    "numeric",
    "numeric(10,2)",
    "decimal(10,2)",
    "path",
    "pg_lsn",
    "pg_snapshot",
    "point",
    "polygon",
    "real",
    "float4",
    "smallint",
    "int2",
    "smallserial",
    "serial2",
    "serial",
    "serial4",
    "text",
    "time",
    "time(3)",
    "time without time zone",
    "time(6) without time zone",
    "time with time zone",
    "time(3) with time zone",
    "timetz",
    "timestamp",
    "timestamp(0)",
    "timestamp without time zone",
    "timestamp(6) without time zone",
    "timestamp with time zone",
    "timestamp(6) with time zone",
    "timestamptz",
    "tsquery",
    "tsvector",
    "txid_snapshot",
    "uuid",
    "xml",
]


@pytest.mark.parametrize("field", ["table", "column"])
@pytest.mark.parametrize("value", NOT_NAMES)
def test_profile_names_must_be_names(gate: Gate, out: Path, field: str, value: str) -> None:
    profile = _profile(value_range=None, **{field: value})
    with pytest.raises(GateError) as excinfo:
        gate.write_schema("p", [_profile(), profile])
    message = str(excinfo.value)
    assert "Profile entry 2" in message
    if value:
        assert value not in message
    assert not out.exists()


@pytest.mark.parametrize("field", ["table", "column", "dtype"])
def test_profile_names_on_the_pattern_are_written(gate: Gate, field: str) -> None:
    profiles = [_profile(value_range=None, **{field: name}) for name in NAMES]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    assert [row[field] for row in rows] == NAMES


@pytest.mark.parametrize("dtype", NOT_TYPES)
def test_profile_type_outside_the_pattern_is_refused(gate: Gate, out: Path, dtype: str) -> None:
    with pytest.raises(GateError) as excinfo:
        gate.write_schema("p", [_profile(), _profile(value_range=None, dtype=dtype)])
    message = str(excinfo.value)
    assert "Profile entry 2: the type name" in message
    if dtype:
        assert dtype not in message
    assert not out.exists()


def test_profile_types_on_the_pattern_are_written(gate: Gate) -> None:
    profiles = [_profile(value_range=None, dtype=dtype) for dtype in TYPES]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    assert [row["dtype"] for row in rows] == TYPES


def _types_written(gate: Gate, types: Sequence[str]) -> tuple[list[object], list[object]]:
    """The types a profile and a schema comparison write for `types`, in order."""
    profiles = [_profile(value_range=None, dtype=dtype) for dtype in types]
    rows = json.loads(gate.write_schema("p", profiles).read_text(encoding="utf-8"))
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("types", f"c{number}"): {"left": dtype, "right": dtype}
        for number, dtype in enumerate(types)
    }
    payload = json.loads(gate.write_schema_diff("d", columns).read_text(encoding="utf-8"))
    assert payload["same"] == len(columns)
    return [row["dtype"] for row in rows], [row["dtypes"]["right"] for row in payload["columns"]]


def test_single_word_column_types_are_written_unchanged_in_a_profile_and_a_comparison(
    gate: Gate,
) -> None:
    """The names of several words widen the pattern without changing a MySQL type's result."""
    expected = (SINGLE_WORD_COLUMN_TYPES, SINGLE_WORD_COLUMN_TYPES)
    assert _types_written(gate, SINGLE_WORD_COLUMN_TYPES) == expected


def test_postgresql_types_of_several_words_are_written_in_a_profile_and_a_comparison(
    gate: Gate,
) -> None:
    assert _types_written(gate, POSTGRESQL_TYPES) == (POSTGRESQL_TYPES, POSTGRESQL_TYPES)


# --- checks, counters, schema comparison ----------------------------------------------------


def test_checks_written_with_overall_result(gate: Gate, out: Path) -> None:
    checks = [CheckResult("a_ok", True), CheckResult("b_denied", False, 1142)]
    path = gate.write_checks("control/x", checks)
    assert path == out / "control" / "x.json"
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "passed": False,
        "checks": [
            {"check": "a_ok", "passed": True, "error_code": None},
            {"check": "b_denied", "passed": False, "error_code": 1142},
        ],
    }


@pytest.mark.parametrize(
    "checks",
    [
        [],
        [CheckResult("two words", True)],
        [CheckResult("a", True), CheckResult("a", False)],
        [CheckResult("a", 1)],  # type: ignore[arg-type]
        [CheckResult("a", False, True)],
        [CheckResult("a", False, 0)],
        [CheckResult("a", False, 100_000)],
        [CheckResult("a", False, "1045")],  # type: ignore[arg-type]
    ],
)
def test_bad_checks_rejected(gate: Gate, out: Path, checks: list[CheckResult]) -> None:
    with pytest.raises(GateError):
        gate.write_checks("control/x", checks)
    assert not out.exists()


def test_counts_written_sorted(gate: Gate) -> None:
    path = gate.write_counts("dumps/x", {"src.kind.insert": 3, "src.bytes": 0})
    assert list(json.loads(path.read_text(encoding="utf-8")).items()) == [
        ("src.bytes", 0),
        ("src.kind.insert", 3),
    ]
    # A part of a key may be a number, as a year folder in a file path; the key needs a letter.
    assert gate.write_counts("dumps/y", {"file.2024.bytes": 5}).is_file()


@pytest.mark.parametrize(
    "counts",
    [
        {},
        {"space in key": 1},
        {"a..b": 1},
        {"caf\xe9": 1},
        {"k": -1},
        {"k": True},
        {"k": 1.5},
        {"k" * 121: 1},
        {"19620314": 1},
        {"1962-03-14": 1},
    ],
)
def test_bad_counts_rejected(gate: Gate, out: Path, counts: dict[str, int]) -> None:
    with pytest.raises(GateError):
        gate.write_counts("dumps/x", counts)
    assert not out.exists()


def test_schema_diff_statuses(gate: Gate) -> None:
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "id"): {"left": "bigint", "right": "bigint"},
        ("visits", "cost"): {"left": "decimal(12,2)", "right": "double"},
        ("stays", "note"): {"left": None, "right": "text"},
    }
    payload = json.loads(gate.write_schema_diff("schema/diff", columns).read_text(encoding="utf-8"))
    assert (payload["same"], payload["type_differs"], payload["missing"]) == (1, 1, 1)
    assert [row["status"] for row in payload["columns"]] == ["same", "type_differs", "missing"]


@pytest.mark.parametrize(
    "columns",
    [
        {("visits", "id"): {}},
        {("visits", "id"): {"not a source": "int"}},
        {("visits", "id"): {"left": ""}},
        {("", "id"): {"left": "int"}},
        {("visits", "x" * 121): {"left": "int"}},
    ],
)
def test_bad_schema_diff_rejected(
    gate: Gate, out: Path, columns: dict[tuple[str, str], dict[str, str | None]]
) -> None:
    with pytest.raises(GateError):
        gate.write_schema_diff("schema/diff", columns)
    assert not out.exists()


@pytest.mark.parametrize("field", ["table", "column"])
@pytest.mark.parametrize("value", NOT_NAMES)
def test_schema_diff_names_must_be_names(gate: Gate, out: Path, field: str, value: str) -> None:
    pair = {"table": "visits", "column": "age", field: value}
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "id"): {"left": "int", "right": "int"},
        (pair["table"], pair["column"]): {"left": "int", "right": "int"},
    }
    with pytest.raises(GateError) as excinfo:
        gate.write_schema_diff("schema/diff", columns)
    message = str(excinfo.value)
    assert f"Comparison entry 2: the {field} name" in message
    if value:
        assert value not in message
    assert not out.exists()


@pytest.mark.parametrize("dtype", NOT_TYPES)
def test_schema_diff_type_outside_the_pattern_is_refused(gate: Gate, out: Path, dtype: str) -> None:
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "id"): {"left": "int", "right": "int"},
        ("visits", "kind"): {"left": "int", "right": dtype},
    }
    with pytest.raises(GateError) as excinfo:
        gate.write_schema_diff("schema/diff", columns)
    message = str(excinfo.value)
    assert "Comparison entry 2: the type name" in message
    if dtype:
        assert dtype not in message
    assert not out.exists()


def test_schema_diff_names_and_types_on_the_pattern_are_written(gate: Gate) -> None:
    columns: dict[tuple[str, str], dict[str, str | None]] = {}
    for name in NAMES:
        columns[(name, "age")] = {"left": "int", "right": "int"}
        columns[("visits", name)] = {"left": "int", "right": "int"}
    for number, dtype in enumerate(TYPES):
        columns[("types", f"c{number}")] = {"left": dtype, "right": dtype}
    payload = json.loads(gate.write_schema_diff("schema/diff", columns).read_text(encoding="utf-8"))
    assert [(row["table"], row["column"]) for row in payload["columns"]] == list(columns)
    assert [row["dtypes"] for row in payload["columns"]] == list(columns.values())
    assert payload["same"] == len(columns)


def test_schema_diff_tells_types_of_several_words_apart(gate: Gate) -> None:
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "admitted"): {
            "left": "timestamp with time zone",
            "right": "timestamp without time zone",
        },
        ("visits", "code"): {"left": "character varying(8)", "right": "character varying(9)"},
        ("visits", "cost"): {"left": "double precision", "right": "double precision"},
    }
    payload = json.loads(gate.write_schema_diff("schema/diff", columns).read_text(encoding="utf-8"))
    assert [row["status"] for row in payload["columns"]] == ["type_differs", "type_differs", "same"]
    assert [row["dtypes"] for row in payload["columns"]] == list(columns.values())


def test_declared_pair_with_equal_types_differs(gate: Gate) -> None:
    """Two lists of values behind `enum` are passed as `enum` alone; the step declares the pair."""
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "kind"): {"left": "enum", "right": "enum"},
        ("visits", "ward"): {"left": "enum", "right": "enum"},
    }
    path = gate.write_schema_diff("schema/diff", columns, differing={("visits", "kind")})
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert [row["status"] for row in payload["columns"]] == ["type_differs", "same"]
    assert (payload["same"], payload["type_differs"], payload["missing"]) == (1, 1, 0)
    assert payload["columns"][0]["dtypes"] == {"left": "enum", "right": "enum"}


def test_declared_pair_never_lowers_a_status(gate: Gate) -> None:
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "cost"): {"left": "decimal(12,2)", "right": "double"},
        ("visits", "kind"): {"left": "enum", "right": None},
        ("visits", "id"): {"left": "bigint", "right": "bigint"},
    }
    plain = json.loads(gate.write_schema_diff("schema/plain", columns).read_text(encoding="utf-8"))
    declared = json.loads(
        gate.write_schema_diff(
            "schema/declared", columns, differing=[("visits", "cost"), ("visits", "kind")]
        ).read_text(encoding="utf-8")
    )
    assert declared == plain
    assert [row["status"] for row in plain["columns"]] == ["type_differs", "missing", "same"]


@pytest.mark.parametrize(
    "pair",
    [
        ("visits", "other"),
        ("other", "kind"),
        ("kind", "visits"),
        ("visits",),
        ("visits", "kind", "x"),
        ["visits", "kind"],
        "visits",
        (1, 2),
        None,
    ],
)
def test_declared_pair_outside_the_comparison_is_refused(
    gate: Gate, out: Path, pair: object
) -> None:
    columns: dict[tuple[str, str], dict[str, str | None]] = {
        ("visits", "kind"): {"left": "enum", "right": "enum"},
    }
    with pytest.raises(GateError) as excinfo:
        gate.write_schema_diff(
            "schema/diff",
            columns,
            differing=[("visits", "kind"), pair],  # type: ignore[list-item]
        )
    message = str(excinfo.value)
    assert "Differing pair 2" in message
    assert "other" not in message and "visits" not in message
    assert not out.exists()


# --- run manifest ---------------------------------------------------------------------------


def test_run_manifest_records_each_written_file(gate: Gate, out: Path) -> None:
    assert gate.write_run_manifest("empty", "abc1234", False, "2026-01-02T03:04:05") is None
    assert not out.exists()
    table = gate.write_table("a", pd.DataFrame({"unit": ["A", "B"], "n": [50, 60]}), dims=["unit"])
    path = gate.write_run_manifest("first", "abc1234", False, "2026-01-02T03:04:05")
    assert path == out / "control" / "runs.json"
    gate.reset_written()
    counts = gate.write_counts("b", {"k": 1})
    gate.write_run_manifest("second", None, True, "2026-01-02T03:04:06")
    entries = json.loads(path.read_text(encoding="utf-8"))
    assert list(entries) == ["a.csv", "b.json"]
    assert entries["a.csv"] == {
        "step": "first",
        "commit": "abc1234",
        "code_dirty": False,
        "finished_at": "2026-01-02T03:04:05",
        "sha256": hashlib.sha256(table.read_bytes()).hexdigest(),
        core.THRESHOLD_KEY: 10,
    }
    assert entries["b.json"]["step"] == "second"
    assert entries["b.json"]["sha256"] == hashlib.sha256(counts.read_bytes()).hexdigest()
    assert path not in gate.written()


def test_run_manifest_name_comes_from_instance(out: Path) -> None:
    custom = Gate(lambda: out, 10, run_manifest="logs/manifest")
    custom.write_counts("c", {"k": 1})
    path = custom.write_run_manifest("s", None, False, "2026-01-02T03:04:05")
    assert path == out / "logs" / "manifest.json"


@pytest.mark.parametrize(
    ("step", "commit", "finished_at"),
    [
        ("two words", "abc1234", "2026-01-02T03:04:05"),
        ("1st", "abc1234", "2026-01-02T03:04:05"),
        ("step", "ABC1234", "2026-01-02T03:04:05"),
        ("step", "abc12", "2026-01-02T03:04:05"),
        ("step", "not-a-hash", "2026-01-02T03:04:05"),
        ("step", "abc1234", "2026-01-02 03:04:05"),
        ("step", "abc1234", "2026-01-02T03:04"),
        ("step", "abc1234", ""),
    ],
)
def test_bad_run_manifest_rejected(
    gate: Gate, out: Path, step: str, commit: str, finished_at: str
) -> None:
    gate.write_counts("c", {"k": 1})
    with pytest.raises(GateError):
        gate.write_run_manifest(step, commit, False, finished_at)
    assert not (out / "control").exists()


# --- below the floor ------------------------------------------------------------------------

BELOW_FLOOR_TEXT = (
    "Masking threshold `min_n` = 5 is below the floor of 10; "
    "counts from `min_n` up to the floor are not masked."
)


def _low_gate(out: Path, min_n: int = 5) -> Gate:
    with pytest.warns(BelowFloorWarning):
        return Gate(lambda: out, min_n, allow_below_floor=True)


def _deployment(root: Path, min_n: int = 10, allow_below_floor: bool = False) -> Deployment:
    return Deployment(
        root=root,
        databases=Databases(raw="example_raw", analytic="example_analytic"),
        compose=Compose(project="example", service="s", container="c"),
        workspace=Workspace(results="results", intermediate="intermediate", env_prefix="EXAMPLE"),
        min_n=min_n,
        closed=Closed(file_patterns=(), secret_files=(), shell_programs=()),
        local=None,
        local_file=root / "deployment.local.toml",
        allow_below_floor=allow_below_floor,
    )


def test_refusal_below_floor_names_the_switch(out: Path) -> None:
    with pytest.raises(GateError, match="at least 10; a lower value needs `allow_below_floor`"):
        Gate(lambda: out, 9)
    with pytest.raises(GateError, match=r"config key `\[masking\] allow_below_floor`"):
        Gate(lambda: out, 9)


@pytest.mark.parametrize("min_n", [1, 5, 9])
def test_switch_accepts_any_threshold_from_one_and_warns(min_n: int, out: Path) -> None:
    with pytest.warns(BelowFloorWarning) as caught:
        gate = Gate(lambda: out, min_n, allow_below_floor=True)
    assert gate.min_n == min_n
    assert gate.below_floor
    assert len(caught) == 1
    assert caught[0].filename == __file__


def test_warning_names_only_the_threshold_and_the_floor(out: Path) -> None:
    with pytest.warns(BelowFloorWarning) as caught:
        Gate(lambda: out, 5, allow_below_floor=True)
    assert str(caught[0].message) == BELOW_FLOOR_TEXT
    assert BELOW_FLOOR_TEXT.isascii()


@pytest.mark.parametrize("min_n", [0, -1, True, 5.0, "5"])
def test_switch_still_refuses_non_positive_and_non_integer(min_n: object, out: Path) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with pytest.raises(GateError, match="`min_n` must be an integer of at least 1$"):
            Gate(lambda: out, min_n, allow_below_floor=True)  # type: ignore[arg-type]


def test_switch_must_be_a_boolean(out: Path) -> None:
    with pytest.raises(GateError, match="allow_below_floor"):
        Gate(lambda: out, 5, allow_below_floor=1)  # type: ignore[arg-type]


@pytest.mark.parametrize("allow", [False, True])
def test_threshold_at_or_above_floor_does_not_warn(allow: bool, out: Path) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        gate = Gate(lambda: out, 10, allow_below_floor=allow)
    assert not gate.below_floor


def test_every_gate_below_floor_warns_under_the_default_filter(out: Path) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.resetwarnings()
        warnings.simplefilter("default")
        for _ in range(3):
            Gate(lambda: out, 5, allow_below_floor=True)
    assert [w.category for w in caught] == [BelowFloorWarning] * 3


def test_warning_can_be_turned_into_an_error(out: Path) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", BelowFloorWarning)
        with pytest.raises(BelowFloorWarning):
            Gate(lambda: out, 5, allow_below_floor=True)


def test_gate_below_floor_masks_only_below_its_threshold(out: Path) -> None:
    df = pd.DataFrame({"unit": ["A", "B", "C", "D"], "n": [3, 7, 50, 60]})
    result = _read(_low_gate(out).write_table("t", df, dims=["unit"]))
    # 3 is below min_n = 5; 7 is released by the threshold and masked only as the secondary cell.
    assert result["masked"].tolist() == [1, 1, 0, 0]
    assert result["n"].tolist()[2:] == [50, 60]
    df = pd.DataFrame({"unit": ["A", "B", "C"], "n": [5, 7, 50]})
    assert _read(_low_gate(out).write_table("u", df, dims=["unit"]))["masked"].tolist() == [0, 0, 0]


def test_run_manifest_marks_files_written_below_floor(out: Path) -> None:
    low = _low_gate(out)
    counts = low.write_counts("low", {"k": 1})
    path = low.write_run_manifest("first", "abc1234", False, "2026-01-02T03:04:05")
    assert path is not None
    assert json.loads(path.read_text(encoding="utf-8"))["low.json"] == {
        "step": "first",
        "commit": "abc1234",
        "code_dirty": False,
        "finished_at": "2026-01-02T03:04:05",
        "sha256": hashlib.sha256(counts.read_bytes()).hexdigest(),
        core.THRESHOLD_KEY: 5,
        core.BELOW_FLOOR_KEY: 5,
    }

    # A later run at the floor replaces its own entry and leaves the mark off.
    at_floor = Gate(lambda: out, 10)
    at_floor.write_counts("low", {"k": 2})
    at_floor.write_counts("other", {"k": 3})
    at_floor.write_run_manifest("second", None, True, "2026-01-02T03:04:06")
    entries = json.loads(path.read_text(encoding="utf-8"))
    assert core.BELOW_FLOOR_KEY not in entries["low.json"]
    assert core.BELOW_FLOOR_KEY not in entries["other.json"]


def _entries(out: Path, manifest: str = core.DEFAULT_RUN_MANIFEST) -> dict[str, dict[str, object]]:
    entries: dict[str, dict[str, object]] = json.loads(
        (out / f"{manifest}.json").read_text(encoding="utf-8")
    )
    return entries


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_gate_below_floor_marks_each_file_when_it_writes_it(out: Path) -> None:
    low = _low_gate(out)
    counts = low.write_counts("low", {"k": 1})
    assert _entries(out) == {
        "low.json": {"sha256": _digest(counts), core.THRESHOLD_KEY: 5, core.BELOW_FLOOR_KEY: 5}
    }
    # The mark does not depend on the written list of the instance.
    low.reset_written()
    assert low.write_run_manifest("later", None, False, "2026-01-02T03:04:05") is None
    assert _entries(out)["low.json"][core.BELOW_FLOOR_KEY] == 5


def test_gate_at_floor_does_not_touch_the_manifest_when_it_writes(gate: Gate, out: Path) -> None:
    gate.write_counts("c", {"k": 1})
    assert not (out / "control").exists()


def test_files_of_a_step_gate_below_floor_are_marked_in_the_runner_manifest(out: Path) -> None:
    runner = Gate(lambda: out, 20)
    runner.write_counts("runner", {"k": 1})
    own = _low_gate(out, 1).write_counts("own", {"k": 2})
    runner.write_run_manifest("step", "abc1234", False, "2026-01-02T03:04:05")
    entries = _entries(out)
    assert entries["own.json"] == {
        "step": "step",
        "commit": "abc1234",
        "code_dirty": False,
        "finished_at": "2026-01-02T03:04:05",
        "sha256": _digest(own),
        core.THRESHOLD_KEY: 1,
        core.BELOW_FLOOR_KEY: 1,
    }
    assert entries["runner.json"]["step"] == "step"
    assert entries["runner.json"][core.THRESHOLD_KEY] == 20
    assert core.BELOW_FLOOR_KEY not in entries["runner.json"]


def test_files_of_a_step_gate_from_the_floor_up_carry_its_threshold_in_the_runner_manifest(
    out: Path,
) -> None:
    """A step gate at 10 or 15 next to a runner gate at 12: no mark, but each threshold shows,
    also for a file the step gate rewrote after the runner and in a subdirectory it writes to."""
    runner = Gate(lambda: out, 12)
    runner.write_counts("runner", {"k": 1})
    runner.write_counts("shared", {"k": 1})
    Gate(lambda: out, 10).write_counts("at_floor", {"k": 2})
    Gate(lambda: out / "sub", 15).write_counts("deeper", {"k": 3})
    Gate(lambda: out, 15).write_counts("shared", {"k": 4})

    assert not (out / "control").exists()
    runner.write_run_manifest("step", "abc1234", False, "2026-01-02T03:04:05")
    entries = _entries(out)

    assert {key: entry[core.THRESHOLD_KEY] for key, entry in entries.items()} == {
        "at_floor.json": 10,
        "runner.json": 12,
        "shared.json": 15,
        "sub/deeper.json": 15,
    }
    assert all(entry["step"] == "step" for entry in entries.values())
    assert not [entry for entry in entries.values() if core.BELOW_FLOOR_KEY in entry]
    assert runner.written() == [out / "runner.json", out / "shared.json"]


def test_run_manifest_records_only_writes_after_the_last_reset(out: Path) -> None:
    """Files of an earlier step, of another results directory and files removed since stay out."""
    runner = Gate(lambda: out, 10)
    Gate(lambda: out, 15).write_counts("earlier", {"k": 1})
    runner.reset_written()
    Gate(lambda: out.parent / "elsewhere", 15).write_counts("elsewhere", {"k": 2})
    Gate(lambda: out, 15).write_counts("removed", {"k": 3}).unlink()
    assert runner.write_run_manifest("step", None, False, "2026-01-02T03:04:05") is None

    Gate(lambda: out, 15).write_counts("later", {"k": 4})
    runner.write_run_manifest("step", None, False, "2026-01-02T03:04:05")
    assert list(_entries(out)) == ["later.json"]


def test_entry_for_identical_bytes_keeps_the_lower_threshold_an_earlier_entry_recorded(
    out: Path,
) -> None:
    first = Gate(lambda: out, 10)
    first.write_counts("same", {"k": 1})
    first.write_counts("changed", {"k": 1})
    first.write_run_manifest("first", None, False, "2026-01-02T03:04:05")
    runner = Gate(lambda: out, 12)
    runner.write_counts("same", {"k": 1})
    runner.write_counts("changed", {"k": 2})
    runner.write_run_manifest("second", None, False, "2026-01-02T03:04:06")

    entries = _entries(out)
    assert entries["same.json"][core.THRESHOLD_KEY] == 10
    assert entries["same.json"]["step"] == "second"
    assert entries["changed.json"][core.THRESHOLD_KEY] == 12


def test_runner_entry_keeps_the_mark_of_a_file_a_gate_below_floor_rewrote(out: Path) -> None:
    runner = Gate(lambda: out, 10)
    runner.write_counts("shared", {"k": 1})
    _low_gate(out).write_counts("shared", {"k": 2})
    runner.write_run_manifest("step", "abc1234", False, "2026-01-02T03:04:05")
    entry = _entries(out)["shared.json"]
    assert entry["step"] == "step"
    assert entry[core.BELOW_FLOOR_KEY] == 5

    # The runner writes the file again at the floor: new bytes, no mark.
    runner.write_counts("shared", {"k": 3})
    runner.write_run_manifest("step", "abc1234", False, "2026-01-02T03:04:06")
    assert core.BELOW_FLOOR_KEY not in _entries(out)["shared.json"]


def test_mark_goes_to_the_manifest_the_gate_below_floor_knows(out: Path) -> None:
    with pytest.warns(BelowFloorWarning):
        own = Gate(lambda: out, 5, allow_below_floor=True, run_manifest="own/runs")
    own.write_counts("own", {"k": 1})
    assert _entries(out, "own/runs")["own.json"][core.BELOW_FLOOR_KEY] == 5
    assert not (out / "control").exists()


def test_run_manifest_at_floor_gives_the_threshold_and_no_mark(gate: Gate, out: Path) -> None:
    counts = gate.write_counts("c", {"k": 1})
    path = gate.write_run_manifest("step", "abc1234", False, "2026-01-02T03:04:05")
    assert path is not None
    digest = hashlib.sha256(counts.read_bytes()).hexdigest()
    assert (
        path.read_bytes()
        == (
            "{\n"
            '  "c.json": {\n'
            '    "step": "step",\n'
            '    "commit": "abc1234",\n'
            '    "code_dirty": false,\n'
            '    "finished_at": "2026-01-02T03:04:05",\n'
            f'    "sha256": "{digest}",\n'
            '    "min_n": 10\n'
            "  }\n"
            "}\n"
        ).encode()
    )


# --- from_deployment ------------------------------------------------------------------------


def test_from_deployment_takes_results_dir_and_threshold(tmp_path: Path) -> None:
    gate = Gate.from_deployment(_deployment(tmp_path, min_n=12))
    assert gate.min_n == 12
    assert gate.forbidden_columns is core.DEFAULT_FORBIDDEN_COLUMNS
    assert gate.null_share_notes == core.DEFAULT_NULL_SHARE_NOTES
    assert gate.run_manifest == core.DEFAULT_RUN_MANIFEST
    assert gate.write_counts("c", {"k": 1}) == tmp_path / "results" / "c.json"


def test_from_deployment_keeps_keyword_overrides(tmp_path: Path) -> None:
    pattern = re.compile("secret")
    gate = Gate.from_deployment(
        _deployment(tmp_path),
        forbidden_columns=pattern,
        null_share_notes=("few missing", "few values"),
        run_manifest="logs/manifest",
    )
    assert gate.forbidden_columns is pattern
    assert gate.null_share_notes == ("few missing", "few values")
    assert gate.run_manifest == "logs/manifest"


def test_from_deployment_adds_the_identifier_names_of_the_scan(tmp_path: Path) -> None:
    scan = Scan(id_fields=("pesel", "nr_*"))
    gate = Gate.from_deployment(replace(_deployment(tmp_path), scan=scan))
    for column in ("PESEL", "nr_karty", "patient_id"):
        df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], column: [1.0, 2.0]})
        with pytest.raises(GateError, match="Identifying columns"):
            gate.write_table("t", df, dims=["unit"])
    term = ModelResult("m", n_obs=500, coefficients=[Coefficient("nr_karty=7", 1.0)], metrics={})
    with pytest.raises(GateError, match="identifying variable"):
        gate.write_model("m", term)
    # A profile keeps the entry of such a column, without its distinct share and range.
    rows = json.loads(
        gate.write_schema("p", [_profile("pesel"), _profile("nr")]).read_text(encoding="utf-8")
    )
    assert [(row["distinct_share"], row["value_range"]) for row in rows] == [
        (None, None),
        (0.06, ["0", "101"]),
    ]
    df = pd.DataFrame({"unit": ["A", "B"], "n": [50, 60], "nr": [1.0, 2.0]})
    assert gate.write_table("t", df, dims=["unit"]).is_file()
    # The names add to a pattern given by the caller as well.
    custom = Gate.from_deployment(
        replace(_deployment(tmp_path), scan=scan), forbidden_columns=re.compile("secret")
    )
    assert custom.forbidden_columns.fullmatch("secret")
    assert custom.forbidden_columns.fullmatch("Nr_Karty")
    assert core._NAME_WILDCARD == deployment.NAME_WILDCARD


def test_from_deployment_takes_the_scan_names_of_a_loaded_config(tmp_path: Path) -> None:
    fixtures = Path(__file__).resolve().parent / "fixtures"
    loaded = load(fixtures / "deployment.toml", fixtures / "local.toml")
    assert loaded.scan.id_fields == ("record_no", "number_*")
    gate = Gate.from_deployment(loaded)
    assert gate.forbidden_columns.fullmatch("record_no")
    assert gate.forbidden_columns.fullmatch("number_of_card")
    assert not gate.forbidden_columns.fullmatch("number")


def test_from_deployment_takes_the_date_like_codes_of_a_loaded_config(tmp_path: Path) -> None:
    fixtures = Path(__file__).resolve().parent / "fixtures"
    loaded = load(fixtures / "deployment.toml", fixtures / "local.toml")
    assert loaded.date_like_codes == (deployment.DateLikeCode("procedure_code", "NN.NN.NNNN"),)
    gate = Gate.from_deployment(replace(loaded, root=tmp_path))
    assert gate.date_like_codes == {("procedure_code", "NN.NN.NNNN")}
    df = pd.DataFrame({"procedure_code": ["12.03.2024", "B"], "n": [40, 50]})
    assert gate.write_table("t", df, dims=["procedure_code"]).is_file()
    with pytest.raises(FullDateError):
        gate.write_table("t", df.rename(columns={"procedure_code": "day"}), dims=["day"])
    assert Gate.from_deployment(_deployment(tmp_path)).date_like_codes == frozenset()


@pytest.mark.parametrize("name", ["a b", "x", "*", "a**b", "pe*s*el", "pesel.*"])
def test_from_deployment_refuses_a_malformed_identifier_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(GateError, match="id_fields"):
        Gate.from_deployment(replace(_deployment(tmp_path), scan=Scan(id_fields=(name,))))


def test_from_deployment_defaults_to_the_current_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(deployment, "current", lambda: _deployment(tmp_path, min_n=11))
    gate = Gate.from_deployment()
    assert gate.min_n == 11
    assert gate.write_counts("c", {"k": 1}).parent == tmp_path / "results"


def test_from_deployment_follows_the_switch_of_the_deployment(tmp_path: Path) -> None:
    with pytest.raises(GateError, match="allow_below_floor"):
        Gate.from_deployment(_deployment(tmp_path, min_n=5))
    with pytest.warns(BelowFloorWarning):
        gate = Gate.from_deployment(_deployment(tmp_path, min_n=5, allow_below_floor=True))
    assert gate.min_n == 5


def test_from_deployment_returns_the_class_it_is_called_on(tmp_path: Path) -> None:
    class Custom(Gate):
        pass

    assert type(Custom.from_deployment(_deployment(tmp_path))) is Custom


def test_limit_a_masked_cell_in_a_line_of_one_cell_stays_without_a_partner(gate: Gate) -> None:
    """Limit: secondary masking takes a partner from the line of the masked cell only. Unit A
    has one year, so its small cell is the only cell of its line and stays without a partner
    under each rule; the file shows it masked, and the total of unit A is its count. A table of
    one row is a line of one cell too."""
    df = pd.DataFrame(
        {
            "unit": ["A", *(unit for unit in "BCD" for _ in range(3))],
            "year": [2020, *[2020, 2021, 2022] * 3],
            "n": [3, 40, 50, 60, 45, 55, 65, 70, 80, 90],
        }
    )
    dims = ["unit", "year"]
    masks = {rule: gate.suppressed(df, dims, rule=rule) for rule in RULES}
    written = _read(gate.write_table("one_cell_line", df, dims=dims))

    assert written["masked"].tolist() == [1, 1, 1, 0, 1, 1, 0, 0, 0, 0]
    assert all(mask.tolist() == written["masked"].astype(bool).tolist() for mask in masks.values())
    alone = written[written["unit"] == "A"]
    assert alone["masked"].tolist() == [1]
    assert bool(alone["n"].isna().all())
    for zeros_known in (True, False):
        assert _small_revealed(df, dims, masks["joined"], zeros_known) == {"A2020"}

    single = pd.DataFrame({"unit": ["A"], "n": [3]})
    table = _read(gate.write_table("one_row", single, dims=["unit"]))
    assert table["masked"].tolist() == [1]
    assert bool(table["n"].isna().all())
    assert all(gate.suppressed(single, ["unit"], rule=rule).tolist() == [True] for rule in RULES)
