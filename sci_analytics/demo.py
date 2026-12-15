"""Demo on synthetic data: `python -m sci_analytics demo [--out DIR]`.

Runs without a deployment config, a database or a network connection. Without `--out` the table
goes to a temporary directory that is removed after the run, so nothing stays in the working
directory; `--out DIR` keeps it in DIR. The sentinel files of part 3b always go to a temporary
directory that is removed afterwards. Three parts:

1. An analysis step aggregates synthetic episodes of care by site and age group and writes the
   table through the gate.
2. In the written file the cells below `min_n` are masked, secondary masking masks more, and no
   released count is below `min_n`.
3. Attempts to release record-level data fail: (a) the gate refuses a table with an identifying
   column and a table whose rows are records, not cells; (b) the sentinel flags a step that writes
   a file past the gate. The bad step exists only as text here and is checked in a temporary
   directory, next to the source of the step that ran in part 1.

Each part prints PASS or FAIL and the exit code is 0 only when every part passes. The output names
files and columns and counts episodes and cells, never values of the rows; a table in a temporary
directory is named by its file name only. It writes no time and no commit, so a second run prints
the same lines and writes the same bytes. The step is called directly with a `Gate`; there is no
runner.
"""

from __future__ import annotations

import argparse
import inspect
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from sci_analytics import sentinel, synthetic
from sci_analytics.gate import MASK_COLUMN, Gate, GateError

COMMAND = "demo"
TEMPORARY_PREFIX = "sci-analytics-demo-"
EXIT_FAILED = 1
EXIT_USAGE = 2
MIN_N = 10
TABLE = "episodes_by_site_and_age"
RECORDS = "episode_records"
DIMS = (synthetic.SITE_COLUMN, synthetic.AGE_COLUMN)
COUNT = "n"
MEASURE = "mean_stay_days"
# Rows of the record table offered to the gate as if they were cells; more rows than cells, so a
# dimension combination must repeat.
RECORD_SAMPLE = 50
STEP_FILE = "episodes_step.py"
BAD_STEP_FILE = "bad_step.py"
BAD_STEP = '''\
"""A step that writes episode rows itself instead of going through the gate."""

import pandas as pd


def save_rows(episodes: pd.DataFrame) -> None:
    episodes.to_csv("episodes.csv", index=False)
    with open("episodes.txt", "w", encoding="utf-8") as handle:
        handle.write(episodes.to_string())
    print(episodes.head())
'''
FILE_WRITES = sentinel.FILE_WRITES | {".to_csv()"}


@dataclass(frozen=True)
class Part:
    number: str
    title: str
    passed: bool
    details: tuple[str, ...]


@dataclass(frozen=True)
class Report:
    episodes: int
    parts: tuple[Part, ...]

    @property
    def passed(self) -> bool:
        return all(part.passed for part in self.parts)


def aggregate(episodes: pd.DataFrame) -> pd.DataFrame:
    """Number of episodes and mean length of stay per site and age group."""
    return (
        episodes.groupby(list(DIMS), sort=True)
        .agg(
            n=(synthetic.STAY_COLUMN, "size"),
            mean_stay_days=(synthetic.STAY_COLUMN, "mean"),
        )
        .reset_index()
    )


def episodes_by_site_and_age(episodes: pd.DataFrame, gate: Gate) -> Path:
    """Analysis step: the aggregate leaves only through the gate."""
    return gate.write_table(TABLE, aggregate(episodes), dims=DIMS, n_col=COUNT)


def step_source() -> str:
    """Source of the step that runs in part 1, as the sentinel sees it."""
    return "\n\n".join(inspect.getsource(f) for f in (aggregate, episodes_by_site_and_age))


def _step_part(
    gate: Gate, episodes: pd.DataFrame, out_dir: Path, temporary: bool
) -> tuple[Part, Path | None]:
    title = "a step wrote its table through the gate"
    try:
        path = episodes_by_site_and_age(episodes, gate)
    except GateError as error:
        return Part("1", title, False, (f"GateError: {error}",)), None
    cells = len(pd.read_csv(path))
    passed = gate.written() == [path] and path.is_file()
    detail = f"{path}: {cells} cells"
    if temporary:
        where = "in a temporary directory, removed after the run"
        detail = f"{path.relative_to(out_dir).as_posix()}: {cells} cells ({where})"
    return Part("1", title, passed, (detail,)), path


def _masking_part(gate: Gate, episodes: pd.DataFrame, path: Path | None) -> Part:
    title = "cells below min_n are masked, with secondary masking"
    if path is None:
        return Part("2", title, False, ("no table was written",))
    table = aggregate(episodes)
    written = pd.read_csv(path)
    masked = written[MASK_COLUMN].to_numpy() == 1
    below = int(((table[COUNT] > 0) & (table[COUNT] < gate.min_n)).sum())
    secondary = int(masked.sum()) - below
    released = written.loc[~masked, COUNT]
    blank = bool(written.loc[masked, [COUNT, MEASURE]].isna().to_numpy().all())
    as_gate = bool((masked == gate.suppressed(table, DIMS, COUNT)).all())
    floor = bool(released.notna().all() and (released >= gate.min_n).all())
    total = f"{int(masked.sum())} of {len(written)} cells masked"
    details = (
        f"{total}: {below} below min_n, {secondary} by secondary masking",
        f"every released count is at least {gate.min_n}"
        if floor
        else f"a released count is below {gate.min_n}",
    )
    passed = below > 0 and secondary > 0 and blank and as_gate and floor
    return Part("2", title, passed, details)


def _refusal_part(gate: Gate, episodes: pd.DataFrame, out_dir: Path) -> Part:
    before = gate.written()
    rows = episodes.assign(n=1)
    attempts = (
        ("identifying column", rows),
        ("rows that are not cells", rows.drop(columns=synthetic.ID_COLUMN).head(RECORD_SAMPLE)),
    )
    refused = 0
    details: list[str] = []
    for label, frame in attempts:
        try:
            gate.write_table(RECORDS, frame, dims=DIMS, n_col=COUNT)
        except GateError as error:
            refused += 1
            details.append(f"{label}: GateError: {error}")
        else:
            details.append(f"{label}: written")
    nothing_written = gate.written() == before and not any(out_dir.glob(f"{RECORDS}.*"))
    passed = refused == len(attempts) and nothing_written
    return Part("3a", "the gate refuses record-level tables", passed, tuple(details))


def _place(violation: str) -> tuple[str, int]:
    """File and line of a sentinel violation `file:line: description`, for sorting by line."""
    file, line, _ = violation.split(":", 2)
    return file, int(line)


def _sentinel_part() -> Part:
    with tempfile.TemporaryDirectory(prefix=TEMPORARY_PREFIX) as directory:
        package = Path(directory)
        (package / STEP_FILE).write_text(step_source(), encoding="utf-8")
        (package / BAD_STEP_FILE).write_text(BAD_STEP, encoding="utf-8")
        found = sorted(sentinel.violations(package), key=_place)
    flagged = {line.split(":", 1)[0] for line in found}
    writes = [line for line in found if line.rsplit(": ", 1)[-1] in FILE_WRITES]
    passed = flagged == {BAD_STEP_FILE} and bool(writes)
    title = "the sentinel flags a step that writes past the gate"
    return Part("3b", title, passed, tuple(found) or ("no violation found",))


def run(out_dir: Path, *, temporary: bool = False) -> Report:
    """Runs the three parts on synthetic episodes; the gate writes under `out_dir`. With
    `temporary` the report names the table relative to `out_dir`, which the caller removes."""
    episodes = synthetic.episodes()
    gate = Gate(lambda: out_dir, MIN_N)
    step, path = _step_part(gate, episodes, out_dir, temporary)
    parts = (
        step,
        _masking_part(gate, episodes, path),
        _refusal_part(gate, episodes, out_dir),
        _sentinel_part(),
    )
    return Report(len(episodes), parts)


def render(report: Report) -> str:
    sites = ", ".join(synthetic.SITES)
    data = f"{report.episodes} episodes of care at sites {sites}"
    lines = [f"Demo on synthetic data: {data}; min_n = {MIN_N}."]
    for part in report.parts:
        lines.append(f"{'PASS' if part.passed else 'FAIL'}  part {part.number}: {part.title}")
        lines.extend(f"        {detail}" for detail in part.details)
    if report.passed:
        lines.append("Demo passed: parts 1, 2, 3a and 3b behaved as expected.")
    else:
        failed = ", ".join(part.number for part in report.parts if not part.passed)
        lines.append(f"Demo failed: part {failed} did not behave as expected.")
    return "\n".join(lines) + "\n"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=f"python -m {__package__} {COMMAND}",
        description="Gate, masking and refusals on synthetic data, without a config.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        metavar="DIR",
        help="directory that keeps the demo results (default: a temporary directory, removed "
        "after the run)",
    )
    return parser


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exit_:
        return 0 if exit_.code in (0, None) else EXIT_USAGE
    try:
        if args.out is not None:
            report = run(args.out)
        else:
            with tempfile.TemporaryDirectory(prefix=TEMPORARY_PREFIX) as directory:
                report = run(Path(directory), temporary=True)
    except OSError as error:
        sys.stderr.write(f"Demo error: a file could not be read or written ({error})\n")
        return EXIT_FAILED
    sys.stdout.write(render(report))
    return 0 if report.passed else EXIT_FAILED
