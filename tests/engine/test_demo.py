"""Demo `python -m sci_analytics demo` and the synthetic episodes it runs on.

A run with `--out` writes under a pytest temporary directory; a run without it writes to a
temporary directory that the demo removes. One test runs the command in a new process from a
temporary working directory, with a deployment config path that does not exist.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType

import pandas as pd
import pytest

import sci_analytics
from sci_analytics import __main__ as cli
from sci_analytics import demo, sentinel, synthetic
from sci_analytics.deployment import CONFIG_ENV, LOCAL_CONFIG_ENV
from sci_analytics.gate import MASK_COLUMN

PACKAGE_PARENT = Path(sci_analytics.__file__).resolve().parent.parent
CSV = f"{demo.TABLE}.csv"
CELLS = len(synthetic.SITES) * len(synthetic.AGE_GROUPS)
TEMPORARY_LINE = f"        {CSV}: {CELLS} cells (in a temporary directory, removed after the run)"


def _files(directory: Path) -> dict[str, bytes]:
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def _status_lines(output: str) -> list[str]:
    return [line.split(":")[0] for line in output.splitlines() if line.startswith(("PASS", "FAIL"))]


# --------------------------------------------------------------------------------- synthetic


def test_synthetic_episodes_are_deterministic() -> None:
    episodes = synthetic.episodes()

    pd.testing.assert_frame_equal(episodes, synthetic.episodes())
    assert not episodes.equals(synthetic.episodes(seed=synthetic.SEED + 1))
    assert list(episodes.columns) == [
        synthetic.ID_COLUMN,
        synthetic.SITE_COLUMN,
        synthetic.AGE_COLUMN,
        synthetic.STAY_COLUMN,
    ]
    assert len(episodes) == sum(sum(sizes) for sizes in synthetic.CELL_SIZES.values())
    assert episodes[synthetic.ID_COLUMN].is_unique
    assert bool((episodes[synthetic.STAY_COLUMN] >= 1).all())


def test_synthetic_cell_sizes_put_cells_below_the_floor() -> None:
    sizes = [size for row in synthetic.CELL_SIZES.values() for size in row]

    assert all(len(row) == len(synthetic.AGE_GROUPS) for row in synthetic.CELL_SIZES.values())
    assert tuple(synthetic.CELL_SIZES) == synthetic.SITES
    assert any(0 < size < demo.MIN_N for size in sizes)
    assert 1000 <= sum(sizes) <= 10_000


# ------------------------------------------------------------------------------------ demo


def test_demo_exits_0_and_prints_pass_for_every_part(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert demo.main(["--out", str(tmp_path / "demo")]) == 0

    output = capsys.readouterr()
    lines = output.out.splitlines()
    assert _status_lines(output.out) == [
        "PASS  part 1",
        "PASS  part 2",
        "PASS  part 3a",
        "PASS  part 3b",
    ]
    assert lines[-1] == "Demo passed: parts 1, 2, 3a and 3b behaved as expected."
    assert f"{tmp_path / 'demo' / CSV}: {CELLS} cells" in output.out
    assert output.err == ""
    assert all(line.isascii() for line in lines)
    assert all(len(line) <= 100 for line in lines if str(tmp_path) not in line)


def test_written_table_is_masked_and_releases_no_count_below_min_n(tmp_path: Path) -> None:
    out = tmp_path / "demo"

    assert demo.main(["--out", str(out)]) == 0

    assert list(_files(out)) == [CSV]
    table = pd.read_csv(out / CSV)
    assert list(table.columns) == [*demo.DIMS, demo.COUNT, demo.MEASURE, MASK_COLUMN]
    assert len(table) == CELLS
    masked = table[MASK_COLUMN].to_numpy() == 1
    counts = demo.aggregate(synthetic.episodes())[demo.COUNT].to_numpy()
    below = (counts > 0) & (counts < demo.MIN_N)
    assert below.any()
    assert masked[below].all()
    assert masked.sum() > below.sum()
    assert bool(table.loc[masked, [demo.COUNT, demo.MEASURE]].isna().to_numpy().all())
    released = table.loc[~masked, demo.COUNT]
    assert bool(released.notna().all()) and bool((released >= demo.MIN_N).all())
    assert bool(table.loc[~masked, demo.MEASURE].notna().all())
    # Secondary masking: no site and no age group is left with exactly one masked cell.
    for dim in demo.DIMS:
        assert 1 not in set(table.loc[masked, dim].value_counts())


def test_gate_refuses_record_tables_and_sentinel_flags_only_the_bad_step(tmp_path: Path) -> None:
    out = tmp_path / "demo"

    report = demo.run(out)

    parts = {part.number: part for part in report.parts}
    assert list(parts) == ["1", "2", "3a", "3b"] and report.passed
    identifying, not_cells = parts["3a"].details
    assert identifying.startswith("identifying column: GateError: Identifying columns")
    assert synthetic.ID_COLUMN in identifying
    assert not_cells.startswith("rows that are not cells: GateError: Rows are not cells")
    assert not list(out.glob(f"{demo.RECORDS}*"))
    flagged = parts["3b"].details
    assert sorted(flagged) == sentinel.check_source(demo.BAD_STEP, demo.BAD_STEP_FILE)
    assert [int(line.split(":")[1]) for line in flagged] == [7, 8, 9, 10]
    assert {line.rsplit(": ", 1)[-1] for line in flagged} >= {".to_csv()", "open() for writing"}
    assert sentinel.check_source(demo.step_source(), demo.STEP_FILE) == []


def test_second_run_writes_identical_bytes(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"

    assert demo.main(["--out", str(first)]) == 0
    before = _files(first)
    assert demo.main(["--out", str(first)]) == 0
    assert demo.main(["--out", str(second)]) == 0

    assert _files(first) == before == _files(second)


def test_a_part_that_misbehaves_prints_fail_and_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    large = {site: tuple(size + 100 for size in row) for site, row in synthetic.CELL_SIZES.items()}
    monkeypatch.setattr(synthetic, "CELL_SIZES", large)

    assert demo.main(["--out", str(tmp_path / "demo")]) == demo.EXIT_FAILED

    output = capsys.readouterr().out
    assert _status_lines(output) == [
        "PASS  part 1",
        "FAIL  part 2",
        "PASS  part 3a",
        "PASS  part 3b",
    ]
    assert output.splitlines()[-1] == "Demo failed: part 2 did not behave as expected."


def test_usage_errors_exit_2_and_help_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert demo.main(["--bogus"]) == demo.EXIT_USAGE
    assert "usage: python -m sci_analytics demo" in capsys.readouterr().err
    assert demo.main(["--help"]) == 0
    assert "--out DIR" in capsys.readouterr().out


@pytest.mark.parametrize("module", [demo, synthetic])
def test_demo_imports_only_stdlib_numpy_pandas_and_the_package(module: ModuleType) -> None:
    """The demo reads no deployment config: from the package only the gate, the sentinel and
    the synthetic data."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            names.add(node.module)
            if node.module == "sci_analytics":
                names.update(f"sci_analytics.{alias.name}" for alias in node.names)
    top = {name.split(".")[0] for name in names}
    package = {name for name in names if name.startswith("sci_analytics.")}

    assert top - set(sys.stdlib_module_names) <= {"numpy", "pandas", "sci_analytics"}
    assert package <= {"sci_analytics.gate", "sci_analytics.sentinel", "sci_analytics.synthetic"}


# ------------------------------------------------------------------------------ one command


def test_dispatcher_runs_the_demo_without_a_deployment_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "missing.toml"))
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(tmp_path / "missing.local.toml"))
    monkeypatch.chdir(tmp_path)

    assert cli.main([demo.COMMAND]) == 0

    output = capsys.readouterr()
    assert list(tmp_path.iterdir()) == []
    assert TEMPORARY_LINE in output.out.splitlines()
    assert output.err == ""


def test_default_run_leaves_nothing_and_prints_the_same_lines_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    work, temporary = tmp_path / "work", tmp_path / "temporary"
    work.mkdir()
    temporary.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))

    outputs: list[str] = []
    for _ in range(2):
        assert demo.main([]) == 0
        outputs.append(capsys.readouterr().out)

    assert outputs[0] == outputs[1]
    assert TEMPORARY_LINE in outputs[0].splitlines()
    assert all(len(line) <= 100 for line in outputs[0].splitlines())
    assert demo.TEMPORARY_PREFIX not in outputs[0] and str(tmp_path) not in outputs[0]
    assert list(work.iterdir()) == [] and list(temporary.iterdir()) == []


def test_out_keeps_the_table_in_the_named_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    assert demo.main(["--out", "kept"]) == 0

    assert list(_files(tmp_path)) == [f"kept/{CSV}"]
    assert f"        kept/{CSV}: {CELLS} cells\n" in capsys.readouterr().out


def test_one_command_runs_the_demo_in_a_new_process(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SCI_ANALYTICS_", "PYTHON"))}
    env["PYTHONPATH"] = str(PACKAGE_PARENT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env[CONFIG_ENV] = str(tmp_path / "missing.toml")

    result = subprocess.run(
        [sys.executable, "-m", "sci_analytics", demo.COMMAND],
        capture_output=True,
        cwd=tmp_path,
        env=env,
        text=True,
        timeout=300,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[-1].startswith("Demo passed")
    assert TEMPORARY_LINE in result.stdout.splitlines()
    assert list(tmp_path.iterdir()) == []
