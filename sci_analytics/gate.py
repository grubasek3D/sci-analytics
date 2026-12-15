"""Gate: the intended way to write results.

Output types: an aggregate table, a model result, schema metadata, environment check results,
technical counters and a schema comparison. Charts are drawn only from tables that are already
in the results directory, so they have no input here. Error messages name columns, never values.

The caller passes the configuration to `Gate`: the results directory (as a function, so it can
change between calls), the masking threshold `min_n` and optionally the pattern of identifying
column names, the notes for a withheld null share, the name of the run manifest and the codes of
the deployment that look like dates (`date_like_codes`). `Gate.from_deployment()` takes the
directory, the threshold and the codes from the deployment config. The limits below are module
constants read at call time.

A full date in a table label or in a model term stops the write with `FullDateError`, a subclass
of `GateError`; its message names the dimension or the coefficient and the shape of the date, with
digits as `N`.

`min_n` below `MIN_N_FLOOR` is refused unless `allow_below_floor` is true. A gate below the floor
raises `BelowFloorWarning` (class in `sci_analytics.deployment`) each time it is built and marks
every file it writes in its run manifest at once (limits in `Gate.write_run_manifest`). Every
entry a run manifest writes holds the `min_n` of the gate that wrote the file, also from 10 up.

At import time the module imports nothing from the engine; `from_deployment` and the warning
import `sci_analytics.deployment` when they run.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Self, get_args

import numpy as np
import pandas as pd
from numpy.typing import NDArray

if TYPE_CHECKING:
    from sci_analytics.deployment import Deployment

MIN_N_FLOOR = 10
# Manifest entry key that holds `min_n` of a gate that ran below the floor.
BELOW_FLOOR_KEY = "min_n_below_floor"
# Manifest entry key that holds `min_n` of the gate that wrote the file, at any threshold.
THRESHOLD_KEY = "min_n"
MAX_DIMS = 3
MAX_ROWS = 2000
MAX_COLUMNS = 64
MAX_LABEL_LEN = 120
MAX_TERMS = 500
MAX_ERROR_CODE = 99_999
# Shapes of full dates a refusal lists for one dimension.
MAX_SHAPES = 5
MASK_COLUMN = "masked"

DEFAULT_FORBIDDEN_COLUMNS = re.compile(
    r"^(id|id_.*|.*_id|name|surname|first_name|last_name|full_name|address|street|postal_code"
    r"|zip_?code|phone|e?mail|birth.*|date_of_birth|dob|ssn|national_id|passport.*|patient.*"
    r"|mrn)$",
    re.IGNORECASE,
)
DEFAULT_NULL_SHARE_NOTES = ("<min_n missing", "<min_n values")
DEFAULT_RUN_MANIFEST = "control/runs"

_NAME = re.compile(r"^[a-z0-9_]+(/[a-z0-9_]+)*$")
_COUNT_KEY = re.compile(r"^[A-Za-z0-9_$-]+(\.[A-Za-z0-9_$-]+)*$")
# A counter key names something, so a key without a letter (a date, a number from the data) is
# refused. Parts of a key may be numbers: keys built from file paths hold year folders.
_COUNT_KEY_WORD = re.compile(r"[A-Za-z]")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# A column name names a measure, so a pivoted table cannot put a date, a number or free text in
# its headers. A leading digit is allowed, as in database names such as `1b_benefit`. The table
# and column names of a schema profile follow the same pattern.
_COLUMN_PATTERN = r"(?=[A-Za-z0-9_]*[A-Za-z])[A-Za-z0-9_]{1,64}"
_COLUMN = re.compile(rf"^{_COLUMN_PATTERN}$")
# The type of a profiled column: a name, or a type name of several SQL keywords from a closed list
# (`_TYPE_WORDS`), then at most a length, or a precision and a scale, and the words `unsigned` and
# `zerofill`. `time` and `timestamp` may also take a precision and then `with time zone` or
# `without time zone`, and `interval` one of its fields (`_INTERVAL_FIELDS`) and then a precision.
# The lists follow the PostgreSQL table "Data Types" and its interval fields; the words are written
# in lower case with single spaces, as the catalogs of MySQL and PostgreSQL give them. Five digits
# per number hold the longest length MySQL declares, and a longer run of digits in the parentheses
# is refused. A type with a list of values (`enum(...)`, `set(...)`) never matches: the list holds
# values of the data.
_TYPE_WORDS = ("character varying", "bit varying", "double precision")
_INTERVAL_FIELDS = (
    "year",
    "month",
    "day",
    "hour",
    "minute",
    "second",
    "year to month",
    "day to hour",
    "day to minute",
    "day to second",
    "hour to minute",
    "hour to second",
    "minute to second",
)
_TYPE_PRECISION = r"(?:\([0-9]{1,5}\))?"
_TYPE = re.compile(
    rf"(?!(?i:enum|set)\()(?:(?:{'|'.join(_TYPE_WORDS)}|{_COLUMN_PATTERN})"
    r"(?:\([0-9]{1,5}(?:,[0-9]{1,5})?\))?(?: unsigned)?(?: zerofill)?"
    rf"|(?:time|timestamp){_TYPE_PRECISION} with(?:out)? time zone"
    rf"|interval (?:{'|'.join(_INTERVAL_FIELDS)}){_TYPE_PRECISION})"
)
# The variable part of a model term ends at `=` or `[`: `age_class=70+`, `C(ward)[T.a]`.
_TERM_LEVEL = re.compile(r"[=\[]")
_WORD = re.compile(r"\w+")
# A full date: a day from 1 to 31, a month from 1 to 12 and a year from 1900 to 2099, year first
# with `-` or `/` (`2026-03-14`, `2026/3/14`), or year last with `.`, `/` or `-` and the day and
# the month in either order (`14.03.2026`, `3/14/2026`). No digit touches it, and no separator with
# a digit follows it, so a code that goes on (`5.51.01.0003056`) is not a date. A group of digits
# before it does not stop a match: in a range of dates the last one is found. One pattern serves
# table labels, model names and model terms.
_DAY = r"(?:0?[1-9]|[12][0-9]|3[01])"
_MONTH = r"(?:0?[1-9]|1[0-2])"
_YEAR = r"(?:19|20)[0-9]{2}"
_FULL_DATE = re.compile(
    rf"(?<![0-9])(?:{_YEAR}-{_MONTH}-{_DAY}|{_YEAR}/{_MONTH}/{_DAY}"
    rf"|(?:{_DAY}[./-]{_MONTH}|{_MONTH}[./-]{_DAY})[./-]{_YEAR})(?![0-9])(?![./-][0-9])"
)
# Groups of digits joined by single separators of a date: a full date widens to its whole run
# before its shape is compared with the codes of the deployment.
_DIGIT_RUN = re.compile(r"[0-9]+(?:[./-][0-9]+)*")
_SHAPE_DIGIT = re.compile(r"[0-9]")
# The shape of a code that looks like a date: `N` for each digit, groups joined by `.`, `/` or `-`,
# at least three groups, as a full date has.
_CODE_SHAPE = re.compile(r"N+(?:[./-]N+){2,}")
# Eight digits in a row hold a date without separators or a record number.
_LONG_DIGITS = re.compile(r"[0-9]{8,}")
# A model name: letters of any script, ASCII digits, spaces and these marks, with a letter.
_MODEL_NAME_DIGITS = frozenset("0123456789")
_MODEL_NAME_MARKS = frozenset(" _-.():;,=")
# An identifier name of the scan (`[scan] id_fields`): ASCII letters, digits and `_`, with one
# `*` (`NAME_WILDCARD` of `sci_analytics.deployment`) for a name part, as the config loader checks.
_NAME_WILDCARD = "*"
_ID_FIELD = re.compile(r"^[A-Za-z0-9_]*\*?[A-Za-z0-9_]*$")

Cardinality = Literal["constant", "low", "medium", "high", "unique"]
# Secondary masking rule of `Gate.suppressed`; `write_table` always uses "joined".
SecondaryRule = Literal["joined", "nonzero", "zero_partners"]
_CARDINALITIES: frozenset[str] = frozenset({"constant", "low", "medium", "high", "unique"})
# A range is made of single-record values, so it leaves only as a number or a month and only
# for a column that does not look like an identifier.
_RANGE_VALUE = re.compile(r"^(-?[0-9]{1,15}(\.[0-9]{1,6})?|[0-9]{4}-(0[1-9]|1[0-2]))$")
RANGE_MAX_DETECTOR_HIT = 0.01
_SHARE_HALF_STEP = 5e-7  # shares leave with 6 decimal places (`_number`)
# A percentage in a report has one decimal place, rounded once from the exact value. A record
# with 6 places allows that; with 2 places one case in ten is ambiguous.
PCT_SUFFIX = "_pct"
PCT_DECIMALS = 6

_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
_RUN_TIME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$")


class GateError(ValueError):
    """The result breaks a gate rule and was not written."""


class FullDateError(GateError):
    """A table label or a model term holds a full date, and the result was not written.

    A runner that shows only the exception type still tells which rule stopped the step. The
    message names the dimension or the coefficient and the shape of each date, digits as `N`,
    never the value. The label may be a date or a code of the deployment; only the user knows
    which, so the assistant asks before anything changes. A code is declared with its column and
    its shape in `[masking] date_like_codes`; a date is grouped to a month, or a step that needs
    it names its dimension in `date_dims` of `Gate.write_table`.
    """


@dataclass(frozen=True)
class Coefficient:
    term: str
    estimate: float
    ci_low: float | None = None
    ci_high: float | None = None
    p_value: float | None = None


@dataclass(frozen=True)
class ModelResult:
    model: str
    n_obs: int
    coefficients: Sequence[Coefficient]
    metrics: Mapping[str, float]
    n_events: int | None = None


@dataclass(frozen=True)
class ColumnProfile:
    table: str
    column: str
    dtype: str
    n_rows: int
    null_share: float | None
    cardinality: Cardinality
    detector_hits: Mapping[str, float | None]
    distinct_share: float | None = None
    value_range: tuple[str, str] | None = None
    null_share_note: str | None = None


@dataclass(frozen=True)
class CheckResult:
    """Result of an environment check: name, pass or fail and optionally a server error number."""

    name: str
    passed: bool
    error_code: int | None = None


def _number(value: float | None) -> float | None:
    if value is None or not math.isfinite(value):
        return None
    return round(float(value), 6)


def _shown_places(value: float, places: int) -> int:
    """Decimal places a value rounded to `places` shows without trailing zeros."""
    tolerance = 0.5 * 10.0**-places
    for shown in range(places):
        if abs(round(value, shown) - value) < tolerance:
            return shown
    return places


def _label(value: str, what: str) -> str:
    if not value or len(value) > MAX_LABEL_LEN:
        raise GateError(f"{what}: empty or longer than {MAX_LABEL_LEN} characters")
    return value


def _dated(value: str) -> bool:
    """`value` holds a full date or a run of 8 or more digits."""
    return bool(_FULL_DATE.search(value) or _LONG_DIGITS.search(value))


def _date_shapes(
    text: str,
    codes: Collection[tuple[str, str]],
    columns: Collection[str] = (),
    start: int = 0,
) -> list[str]:
    """Shapes of the full dates in `text` that are not codes, digits as `N`, each widened to its
    whole run of digits and separators (`_DIGIT_RUN`).

    A run whose shape `codes` declares for one of `columns` is a code, not a date, when its date
    starts at `start` or later.
    """
    runs = list(_DIGIT_RUN.finditer(text))
    shapes: list[str] = []
    for match in _FULL_DATE.finditer(text):
        run = next(run for run in runs if run.start() <= match.start() < run.end())
        shape = _SHAPE_DIGIT.sub("N", run.group())
        declared = match.start() >= start and any((column, shape) in codes for column in columns)
        if not declared and shape not in shapes:
            shapes.append(shape)
    return shapes


def _date_like_codes(codes: Collection[tuple[str, str]]) -> frozenset[tuple[str, str]]:
    """The codes of a deployment that look like dates, as (column, shape) pairs. The column is a
    name on the column pattern, without a wildcard; the shape is `N` for each digit, in at least
    three groups joined by `.`, `/` or `-`. A malformed entry stops the gate from being built."""
    if isinstance(codes, str):
        raise GateError("`date_like_codes` must be a collection of (column, shape) pairs")
    pairs: set[tuple[str, str]] = set()
    for number, entry in enumerate(codes, start=1):
        if not (
            isinstance(entry, tuple)
            and len(entry) == 2
            and all(isinstance(part, str) for part in entry)
        ):
            raise GateError(f"`date_like_codes` entry {number} is not a (column, shape) pair")
        column, shape = entry
        _name(column, f"`date_like_codes` entry {number}: the column")
        if len(shape) > MAX_LABEL_LEN or not _CODE_SHAPE.fullmatch(shape):
            raise GateError(
                f"`date_like_codes` entry {number}: the shape is N for each digit, in at least"
                " three groups joined by . / or -"
            )
        pairs.add((column, shape))
    return frozenset(pairs)


def _name(value: str, what: str) -> str:
    """A name on the column pattern (`_COLUMN`). The error does not quote the value."""
    if not isinstance(value, str) or not _COLUMN.fullmatch(value):
        raise GateError(
            f"{what} is not a name: up to 64 ASCII letters, digits and underscores, with a letter"
        )
    return value


def _type_name(value: str, what: str) -> str:
    """A column type on the type pattern (`_TYPE`). The error does not quote the value."""
    if not isinstance(value, str) or not _TYPE.fullmatch(value):
        raise GateError(
            f"{what} is not a type name: a name or a type name of several SQL keywords from the"
            " list of the gate, then one or two numbers of up to 5 digits in parentheses,"
            " `unsigned` and `zerofill`, or a time type with its time zone, or an interval with"
            " its fields; a type with a list of values is passed as `enum` or `set` alone"
        )
    return value


def _model_name(value: str) -> str:
    """A model name: up to `MAX_LABEL_LEN` letters of any script, ASCII digits, spaces and
    `_ - . ( ) : ; , =`, with a letter, without a full date and without 8 or more digits in a
    row."""
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= MAX_LABEL_LEN
        or not all(
            char.isalpha() or char in _MODEL_NAME_DIGITS or char in _MODEL_NAME_MARKS
            for char in value
        )
        or not any(char.isalpha() for char in value)
        or _dated(value)
    ):
        raise GateError(
            f"Model name: up to {MAX_LABEL_LEN} letters, digits, spaces and _ - . ( ) : ; , =,"
            " with a letter, without a full date or 8 digits in a row"
        )
    return value


def _with_names(pattern: re.Pattern[str], names: Sequence[str]) -> re.Pattern[str]:
    """`pattern` with identifier names added, `*` standing for a name part, in any case.

    The names add to the pattern and never replace it, so a deployment cannot release a name
    the pattern forbids. A malformed name stops the gate from being built.
    """
    if not names:
        return pattern
    for name in names:
        fixed = str(name).replace(_NAME_WILDCARD, "")
        if not isinstance(name, str) or not _ID_FIELD.fullmatch(name) or len(fixed) < 2:
            raise GateError(
                "`[scan] id_fields`: a name is ASCII letters, digits and _, with at most one * "
                "and at least two fixed characters"
            )
    added = "|".join(r"\w+".join(map(re.escape, name.split(_NAME_WILDCARD))) for name in names)
    return re.compile(f"(?:{pattern.pattern})|(?i:{added})", pattern.flags)


def _distinct_share(profile: ColumnProfile) -> float | None:
    share = profile.distinct_share
    if share is not None and not 0.0 <= share <= 1.0:
        raise GateError("Distinct share outside 0-1")
    return _number(share)


def _dump(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _threshold(previous: object, digest: str, min_n: int) -> int:
    """`min_n` for a manifest entry: that of the gate that wrote the file last, or a lower one an
    earlier entry recorded for the same bytes (threshold or below-floor mark), since those bytes
    left a gate at that threshold too."""
    if isinstance(previous, dict) and previous.get("sha256") == digest:
        for key in (THRESHOLD_KEY, BELOW_FLOOR_KEY):
            value = previous.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value < min_n:
                min_n = value
    return min_n


def _key(file: Path, root: Path) -> str | None:
    """Manifest key of `file`: its path relative to the results directory `root`, first as
    written, then resolved; `None` for a file outside it."""
    try:
        return file.relative_to(root).as_posix()
    except ValueError:
        pass
    try:
        return file.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError, RuntimeError):
        return None


# Writes of every gate of this process, in order: (sequence number, file, `min_n` of the gate).
# A run manifest records what any gate wrote into its results directory since the last
# `reset_written` of the gate that writes the manifest, so the files of a gate that a step built
# itself get an entry with that gate's threshold.
_SEQUENCE = itertools.count()
_WRITES: list[tuple[int, Path, int]] = []


class Gate:
    """Writes results under `out_dir()` and records the written files for the run manifest."""

    def __init__(
        self,
        out_dir: Callable[[], Path],
        min_n: int,
        *,
        forbidden_columns: re.Pattern[str] = DEFAULT_FORBIDDEN_COLUMNS,
        null_share_notes: tuple[str, str] = DEFAULT_NULL_SHARE_NOTES,
        run_manifest: str = DEFAULT_RUN_MANIFEST,
        allow_below_floor: bool = False,
        date_like_codes: Collection[tuple[str, str]] = (),
    ) -> None:
        """`date_like_codes`: (column, shape) pairs of codes that look like dates, digits as `N`
        (`[masking] date_like_codes` of the deployment config). In a label of that column, and in
        the level of a model term of that variable, a full date whose run of digits and
        separators has that shape is a code, not a date. A model name gets no such exception."""
        if not isinstance(allow_below_floor, bool):
            raise GateError("`allow_below_floor` must be true or false")
        lowest = 1 if allow_below_floor else MIN_N_FLOOR
        if isinstance(min_n, bool) or not isinstance(min_n, int) or min_n < lowest:
            hint = (
                ""
                if allow_below_floor
                else "; a lower value needs `allow_below_floor` "
                "(config key `[masking] allow_below_floor`)"
            )
            raise GateError(f"`min_n` must be an integer of at least {lowest}{hint}")
        if len(null_share_notes) != 2 or not all(
            isinstance(note, str) and note for note in null_share_notes
        ):
            raise GateError("`null_share_notes` must be two non-empty texts")
        if not _NAME.fullmatch(run_manifest):
            raise GateError("Run manifest name: lowercase letters, digits, underscores and slashes")
        self._out_dir = out_dir
        self.min_n = min_n
        self.forbidden_columns = forbidden_columns
        self.null_share_notes = null_share_notes
        self.run_manifest = run_manifest
        self.date_like_codes = _date_like_codes(date_like_codes)
        self._written: list[Path] = []
        self._since = next(_SEQUENCE)
        if self.below_floor:
            from sci_analytics.deployment import warn_below_floor

            warn_below_floor(min_n, stacklevel=2)

    @classmethod
    def from_deployment(
        cls,
        deployment: Deployment | None = None,
        *,
        forbidden_columns: re.Pattern[str] = DEFAULT_FORBIDDEN_COLUMNS,
        null_share_notes: tuple[str, str] = DEFAULT_NULL_SHARE_NOTES,
        run_manifest: str = DEFAULT_RUN_MANIFEST,
    ) -> Self:
        """Gate of a deployment: its results directory, `min_n`, `allow_below_floor` and the codes
        that look like dates (`[masking] date_like_codes`).

        Without an argument the deployment is the current one (`deployment.current()`).
        The identifier names of the deployment's scan (`[scan] id_fields`, such as `pesel`) are
        added to `forbidden_columns`, never put in its place (`_with_names`).
        """
        if deployment is None:
            from sci_analytics.deployment import current

            deployment = current()
        results_dir = deployment.results_dir
        return cls(
            lambda: results_dir,
            deployment.min_n,
            forbidden_columns=_with_names(forbidden_columns, deployment.scan.id_fields),
            null_share_notes=null_share_notes,
            run_manifest=run_manifest,
            allow_below_floor=deployment.allow_below_floor,
            date_like_codes=deployment.date_like_codes,
        )

    @property
    def below_floor(self) -> bool:
        return self.min_n < MIN_N_FLOOR

    def written(self) -> list[Path]:
        """Files written by the gate since the last `reset_written`."""
        return list(self._written)

    def reset_written(self) -> None:
        """Empties `written()`; the next run manifest records only later writes of any gate."""
        self._written.clear()
        self._since = next(_SEQUENCE)

    def _target(self, name: str, suffix: str) -> Path:
        """Path of an output under the results directory; every write and the manifest go here.

        The resolved path must stay in the resolved results directory, so a link to a file or a
        directory on the way cannot lead a write outside, while the results directory itself may
        be a link. The check runs before any directory is created and again after. Limits: a link
        swapped in between the check and the write, and a hard link, are not seen.
        """
        if not _NAME.fullmatch(name):
            raise GateError("Output name: lowercase letters, digits, underscores and slashes only")
        root = self._out_dir()
        path = root / f"{name}{suffix}"
        self._check_inside(root, path, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._check_inside(root, path, name)
        return path

    @staticmethod
    def _check_inside(root: Path, path: Path, name: str) -> None:
        try:
            inside = path.resolve().is_relative_to(root.resolve())
        except (OSError, RuntimeError) as error:  # a link loop
            raise GateError(f"Output {name}: its path cannot be resolved") from error
        if not inside:
            raise GateError(f"Output {name}: a link leads its path out of the results directory")

    def _record(self, path: Path) -> Path:
        self._written.append(path)
        _WRITES.append((next(_SEQUENCE), path, self.min_n))
        if self.below_floor:
            self._mark_below_floor(path)
        return path

    def _manifest(self) -> tuple[Path, dict[str, dict[str, object]]]:
        path = self._target(self.run_manifest, ".json")
        entries: dict[str, dict[str, object]] = {}
        if path.exists():
            entries = json.loads(path.read_text(encoding="utf-8"))
        return path, entries

    def _mark_below_floor(self, file: Path) -> None:
        """Marks `file` in the run manifest when it is written, not when `write_run_manifest` runs.

        The entry holds only the SHA-256 and `min_n`, under both keys; step, commit and time come
        from a later `write_run_manifest`. A gate at or above the floor never touches the manifest
        when it writes; its threshold reaches the manifest through `write_run_manifest`.
        """
        path, entries = self._manifest()
        entries[file.relative_to(self._out_dir()).as_posix()] = {
            "sha256": _sha256(file),
            THRESHOLD_KEY: self.min_n,
            BELOW_FLOOR_KEY: self.min_n,
        }
        _dump(path, dict(sorted(entries.items())))

    def _validate_table(self, df: pd.DataFrame, dims: list[str], n_col: str) -> list[str]:
        columns = list(df.columns)
        if not all(isinstance(column, str) for column in columns):
            raise GateError("Column names must be text")
        if len(columns) > MAX_COLUMNS:
            raise GateError(f"Too many columns: {len(columns)} > {MAX_COLUMNS}")
        unnamed = sum(not _COLUMN.fullmatch(column) for column in columns)
        if unnamed:
            raise GateError(
                f"{unnamed} column names are not names: up to 64 ASCII letters, digits and"
                " underscores, with a letter"
            )
        if len(set(columns)) != len(columns):
            raise GateError("Repeated column names")
        forbidden = [column for column in columns if self.forbidden_columns.fullmatch(column)]
        if forbidden:
            raise GateError(f"Identifying columns: {forbidden}")
        if n_col not in columns:
            raise GateError(f"Count column {n_col} is missing")
        if MASK_COLUMN in columns:
            raise GateError(f"Column {MASK_COLUMN} is reserved for the gate")
        if len(set(dims)) != len(dims) or n_col in dims:
            raise GateError("Dimensions must be distinct columns other than the count")
        missing = [dim for dim in dims if dim not in columns]
        if missing:
            raise GateError(f"Dimension columns are missing: {missing}")
        if len(dims) > MAX_DIMS:
            raise GateError(f"Too many grouping dimensions: {len(dims)} > {MAX_DIMS}")
        if len(df) > MAX_ROWS:
            raise GateError(f"Too many rows: {len(df)} > {MAX_ROWS}")
        if dims and bool(df.duplicated(subset=dims).any()):
            raise GateError("Rows are not cells: a dimension combination repeats")
        if not dims and len(df) > 1:
            raise GateError("A table without dimensions may have one row")

        counts = df[n_col]
        if not pd.api.types.is_integer_dtype(counts.dtype) or bool(counts.isna().any()):
            raise GateError(f"Column {n_col} must be integer and without missing values")
        if bool((counts < 0).any()):
            raise GateError(f"Column {n_col} has negative values")

        for dim in dims:
            dtype = df[dim].dtype
            if pd.api.types.is_datetime64_any_dtype(dtype) or pd.api.types.is_float_dtype(dtype):
                raise GateError(f"Dimension {dim}: group dates and real numbers first")
            if not pd.api.types.is_numeric_dtype(dtype) and len(df) > 0:
                longest = int(df[dim].astype("string").str.len().fillna(0).max())
                if longest > MAX_LABEL_LEN:
                    raise GateError(
                        f"Dimension {dim}: labels longer than {MAX_LABEL_LEN} characters"
                    )

        measures = [column for column in columns if column not in dims and column != n_col]
        for measure in measures:
            dtype = df[measure].dtype
            if pd.api.types.is_bool_dtype(dtype) or not pd.api.types.is_numeric_dtype(dtype):
                raise GateError(f"Measure {measure} must be numeric")
        return measures

    def _count_measures(
        self, df: pd.DataFrame, dims: list[str], n_col: str, count_measures: Sequence[str]
    ) -> list[str]:
        """Measures the step names as counts: numeric, whole and non-negative where present."""
        if isinstance(count_measures, str):
            raise GateError("`count_measures` must be a sequence of column names")
        names = list(dict.fromkeys(count_measures))
        for name in names:
            if name not in df.columns or name in dims or name == n_col:
                raise GateError(f"Count measure {name} must be a measure column")
            dtype = df[name].dtype
            if pd.api.types.is_bool_dtype(dtype) or not pd.api.types.is_numeric_dtype(dtype):
                raise GateError(f"Count measure {name} must be numeric")
            values = df[name].to_numpy(dtype=np.float64, na_value=np.nan)
            present = values[~np.isnan(values)]
            if not (np.isfinite(present).all() and (present >= 0).all()) or bool(
                (present != np.floor(present)).any()
            ):
                raise GateError(f"Count measure {name} must hold whole non-negative numbers")
        return names

    def _suppress(
        self,
        df: pd.DataFrame,
        dims: list[str],
        n_col: str,
        extra: NDArray[np.bool_] | None = None,
        count_measures: Sequence[str] = (),
        *,
        rule: SecondaryRule = "joined",
    ) -> NDArray[np.bool_]:
        """Primary masking (0 < n < min_n), cells named by the step (`extra`) and secondary masking.

        A count measure from 1 to min_n - 1 masks its row like a small `n`.

        Secondary, rule "zero_partners": if exactly one masked cell along some dimension holds a
        count, the marginal total would reveal it, so the smallest other cell above zero is
        masked too, or a zero cell when the line has none above zero. A masked cell holds a
        count when it is above zero or, in the count column, a zero the step masks. A zero
        masked as a partner holds none: it stands in for no partner above zero in its other
        lines, and in the count column a line where it is the only masked cell gives it a
        partner of its own. Each count measure repeats this with its own values; there only
        cells above zero hold a count.

        Rule "nonzero": partners above zero only, and in the count column every masked cell
        counts; a cell among zeros can stay the only masked one in its line.

        Rule "joined": the masks of both rules, joined and closed by "zero_partners" with every
        masked zero holding a count. It holds every cell either rule masks, so from the visible
        cells and the line totals, with the zeros known or not, it reveals no cell that either
        rule alone keeps hidden.
        """
        if rule not in get_args(SecondaryRule):
            raise GateError("Unknown secondary masking rule")
        counts = df[n_col].to_numpy(dtype=np.int64)
        masked: NDArray[np.bool_] = (counts > 0) & (counts < self.min_n)
        measured = [df[name].to_numpy(dtype=np.float64, na_value=np.nan) for name in count_measures]
        for values in measured:
            masked = masked | ((values > 0) & (values < self.min_n))
        none = np.zeros(len(df), dtype=bool)
        held = none
        if extra is not None:
            if extra.shape != (len(df),):
                raise GateError("The extra mask must have one value per row")
            masked = masked | extra
            held = np.asarray(extra, dtype=bool) & (counts == 0)
        groupings: list[NDArray[np.int64]] = []
        for dim in dims:
            others = [other for other in dims if other != dim]
            if others:
                group_numbers = df.groupby(others, dropna=False, sort=False).ngroup()
                groupings.append(np.asarray(group_numbers, dtype=np.int64))
            else:
                groupings.append(np.zeros(len(df), dtype=np.int64))

        def close(
            start: NDArray[np.bool_], holds: NDArray[np.bool_], zero_partners: bool
        ) -> NDArray[np.bool_]:
            closed = start.copy()
            # Values, zeros that hold a count, and whether a lone masked zero takes a partner.
            lines = [(counts.astype(np.float64), holds, True)]
            lines.extend((measure, none, False) for measure in measured)
            changed = True
            while changed:
                changed = False
                for values, held_zeros, lone_zero in lines:
                    for codes in groupings:
                        for group in np.unique(codes[closed]):
                            rows = np.flatnonzero(codes == group)
                            here, zero = closed[rows], values[rows] == 0
                            holding = int((here & ((values[rows] > 0) | held_zeros[rows])).sum())
                            alone = lone_zero and holding == 0 and int(here.sum()) == 1
                            if holding != 1 and not alone:
                                continue
                            candidates = rows[~here & (values[rows] > 0)]
                            partnered = bool((here & zero & ~held_zeros[rows]).any())
                            if not candidates.size and zero_partners and (alone or not partnered):
                                candidates = rows[~here & zero]
                            if candidates.size:
                                closed[candidates[int(np.argmin(values[candidates]))]] = True
                                changed = True
            return closed

        every = np.ones(len(df), dtype=bool)
        if rule == "nonzero":
            return close(masked, every, False)
        with_zeros = close(masked, held, True)
        if rule == "zero_partners":
            return with_zeros
        joined = close(masked, every, False) | with_zeros
        return close(joined, joined & (counts == 0), True)

    def suppressed(
        self,
        df: pd.DataFrame,
        dims: Sequence[str],
        n_col: str = "n",
        extra: NDArray[np.bool_] | None = None,
        count_measures: Sequence[str] = (),
        *,
        rule: SecondaryRule = "joined",
    ) -> NDArray[np.bool_]:
        """Cells that `write_table` masks in this table (primary and secondary masking).

        For steps that derive values from cells (for example a year-over-year change) and must
        skip them where the cell does not leave the gate. `rule` other than "joined" gives one
        of the two masks the joined rule is built from (`_suppress`), for a caller that builds
        its own mask the same way; `write_table` masks by "joined" whatever the caller passes.
        """
        dim_list = list(dims)
        counted = self._count_measures(df, dim_list, n_col, count_measures)
        return self._suppress(df, dim_list, n_col, extra, counted, rule=rule)

    def _share_bases(
        self,
        measures: list[str],
        n_col: str,
        counted: list[str],
        share_bases: Mapping[str, str] | None,
    ) -> dict[str, str]:
        """Shares the step names with the count they are a share of: `n_col` or a count measure."""
        if share_bases is None:
            return {}
        if not isinstance(share_bases, Mapping):
            raise GateError("`share_bases` must map share columns to count columns")
        for share, base in share_bases.items():
            if share not in measures or share in counted or not share.endswith(PCT_SUFFIX):
                raise GateError(f"Share {share} must be a `{PCT_SUFFIX}` measure, not a count")
            if base != n_col and base not in counted:
                raise GateError(f"Base of share {share} must be the count or a count measure")
        return dict(share_bases)

    def _check_shares(
        self, measure: str, shares: NDArray[np.float64], bases: NDArray[np.float64], places: int
    ) -> None:
        """A share of a visible row must not pin a count from 1 to min_n - 1 in its base.

        Like the null share: the share and its complement, read at the precision written and at
        the precision its digits show, since a share rounded by the step shows fewer places.
        """
        for share, base in zip(shares, bases, strict=True):
            if math.isnan(share) or not math.isfinite(base):
                continue
            if not 0.0 <= share <= 100.0:
                raise GateError(f"Share {measure} outside 0-100")
            for shown in {places, _shown_places(float(share), places)}:
                half_step = 0.5 * 10.0**-shown / 100.0
                fraction = float(share) / 100.0
                if self._pinned_small(fraction, int(base), half_step) or self._pinned_small(
                    1.0 - fraction, int(base), half_step
                ):
                    raise GateError(
                        f"Share {measure} with its base determines a count below the threshold"
                    )

    def _refuse_dates(self, labels: pd.Series, dim: str, masked: bool) -> None:
        """`FullDateError` when a text label in `labels` holds a full date that is not a code of
        `dim`. The message gives the dimension and the shapes of the dates, never a label."""
        texts = labels.dropna().astype("string")
        shapes: set[str] = set()
        for text in dict.fromkeys(texts[texts.str.contains(_FULL_DATE)]):
            shapes.update(_date_shapes(str(text), self.date_like_codes, (dim,)))
        if not shapes:
            return
        shown = sorted(shapes)
        listed = ", ".join(shown[:MAX_SHAPES]) + (", ..." if len(shown) > MAX_SHAPES else "")
        row, remedy = (
            ("a masked row", "write the label empty (`mask_labels`)")
            if masked
            else ("a visible row", "name the dimension in `date_dims`")
        )
        raise FullDateError(
            f"Dimension {dim}: {row} has a full date in its label, shape {listed}. If it is a"
            " code, declare the column and the shape in `[masking] date_like_codes`; if it is a"
            f" date, group it to a month or {remedy}"
        )

    def write_table(
        self,
        name: str,
        df: pd.DataFrame,
        *,
        dims: Sequence[str],
        n_col: str = "n",
        decimals: int = 2,
        extra_mask: NDArray[np.bool_] | None = None,
        count_measures: Sequence[str] = (),
        share_bases: Mapping[str, str] | None = None,
        mask_labels: Sequence[str] = (),
        date_dims: Sequence[str] = (),
    ) -> Path:
        """Writes an aggregate table: one row is one cell with count `n_col`.

        `extra_mask` names cells the step wants masked despite a large count, because their
        difference from another published number would give a number from 1 to min_n - 1. They
        enter secondary masking like small cells, so the gate may mask more, never less.

        A masked row keeps its labels. `mask_labels` names dimensions whose labels a masked row
        writes empty, for a dimension so fine that a label can be the value of a few records.

        A text label that holds a full date (`_FULL_DATE`) is refused with `FullDateError`, in a
        visible row and in a masked one. `date_dims` names dimensions whose full dates a visible
        row may write, for a step that needs them, such as the validity dates of a public
        catalogue. A masked row is refused also in such a dimension, unless its label is written
        empty (`mask_labels`). A full date whose run of digits and separators has a shape the
        gate's `date_like_codes` declare for that dimension is a code, not a date, in any row. A
        dimension of a date type is refused in any case.

        `count_measures` names measures that hold a second count, for example events in a row of
        hospitalizations. Such a measure is masked like `n_col`: a value from 1 to min_n - 1
        masks its row, and it enters secondary masking. It is written as an integer.

        `share_bases` maps a percentage (`*_pct`) to the count it is a share of: `n_col` or a
        count measure. In a visible row the gate refuses the table when the share, with its base,
        determines a count from 1 to min_n - 1 (`_check_shares`). Other percentages, for example
        a share of a line total, are not checked.

        Measures are rounded to `decimals` places, percentages (`*_pct`) to at least
        `PCT_DECIMALS`.
        """
        dim_list = list(dims)
        measures = self._validate_table(df, dim_list, n_col)
        counted = self._count_measures(df, dim_list, n_col, count_measures)
        bases = self._share_bases(measures, n_col, counted, share_bases)
        if isinstance(mask_labels, str) or any(dim not in dim_list for dim in mask_labels):
            raise GateError("`mask_labels` must be a sequence of dimension columns")
        if isinstance(date_dims, str) or any(dim not in dim_list for dim in date_dims):
            raise GateError("`date_dims` must be a sequence of dimension columns")
        extra = None if extra_mask is None else np.asarray(extra_mask, dtype=bool)
        masked = self._suppress(df, dim_list, n_col, extra, counted)

        out = df.reset_index(drop=True).copy()
        for dim in dim_list:
            if pd.api.types.is_numeric_dtype(out[dim].dtype):
                continue
            if dim not in mask_labels:
                self._refuse_dates(out.loc[masked, dim], dim, masked=True)
            if dim not in date_dims:
                self._refuse_dates(out.loc[~masked, dim], dim, masked=False)
        for dim in dict.fromkeys(mask_labels):
            out[dim] = out[dim].astype(object).mask(masked, "")
        totals = {
            base: out[base].to_numpy(dtype=np.float64, na_value=np.nan)
            for base in set(bases.values())
        }
        out[n_col] = out[n_col].astype("Int64").mask(masked)
        for measure in measures:
            if measure in counted:
                out[measure] = out[measure].astype("Int64").mask(masked)
                continue
            places = max(decimals, PCT_DECIMALS) if measure.endswith(PCT_SUFFIX) else decimals
            out[measure] = out[measure].astype("float64").round(places).mask(masked)
            if measure in bases:
                shares = out[measure].to_numpy(dtype=np.float64, na_value=np.nan)
                self._check_shares(measure, shares, totals[bases[measure]], places)
        out[MASK_COLUMN] = masked.astype(np.int64)
        path = self._target(name, ".csv")
        out.to_csv(path, index=False)
        return self._record(path)

    def write_model(self, name: str, result: ModelResult) -> Path:
        """Writes model coefficients and metrics. A model on fewer than min_n observations fails.

        So does a coefficient whose variable (the term before `=` or `[`) holds a name on the
        identifying pattern, such as a model with the patient as a variable. The level after it
        is text of up to `MAX_LABEL_LEN` characters for the whole term, like a table label, but a
        term with a full date (`FullDateError`) or 8 or more digits in a row is refused, in its
        level or anywhere else. In the level, a full date of a shape `date_like_codes` declares
        for a word of the variable is a code. The model name follows `_model_name`, without code
        exceptions. A name or a term outside these rules is a refusal, not an empty field.
        """
        if result.n_obs < self.min_n:
            raise GateError(f"Model on fewer than {self.min_n} observations")
        if result.n_events is not None and (
            result.n_events < self.min_n or result.n_obs - result.n_events < self.min_n
        ):
            raise GateError(
                f"Fewer than {self.min_n} events or fewer than {self.min_n} observations"
                " without an event"
            )
        if len(result.coefficients) > MAX_TERMS:
            raise GateError(f"Too many coefficients: {len(result.coefficients)} > {MAX_TERMS}")
        for key in result.metrics:
            if not _IDENTIFIER.fullmatch(key):
                raise GateError("A metric name must be an identifier")
        model = _model_name(result.model)
        for number, coefficient in enumerate(result.coefficients, start=1):
            term = str(coefficient.term)
            variable = _TERM_LEVEL.split(term, maxsplit=1)[0]
            words = _WORD.findall(variable)
            named = [word for word in words if self.forbidden_columns.fullmatch(word)]
            if named:
                raise GateError(f"Coefficient of an identifying variable: {named[0]}")
            shapes = _date_shapes(term, self.date_like_codes, words, len(variable))
            if shapes:
                raise FullDateError(
                    f"Coefficient {number}: its term holds a full date, shape"
                    f" {', '.join(sorted(shapes))}. If it is a code, declare the variable and"
                    " the shape in `[masking] date_like_codes`; if it is a date, group it to a"
                    " month"
                )
            if _LONG_DIGITS.search(term):
                raise GateError(f"Coefficient {number}: its term holds 8 or more digits in a row")
        payload = {
            "model": model,
            "n_obs": int(result.n_obs),
            "n_events": None if result.n_events is None else int(result.n_events),
            "metrics": {key: _number(value) for key, value in result.metrics.items()},
            "coefficients": [
                {
                    "term": _label(coefficient.term, "Coefficient name"),
                    "estimate": _number(coefficient.estimate),
                    "ci_low": _number(coefficient.ci_low),
                    "ci_high": _number(coefficient.ci_high),
                    "p_value": _number(coefficient.p_value),
                }
                for coefficient in result.coefficients
            ],
        }
        path = self._target(name, ".json")
        _dump(path, payload)
        return self._record(path)

    def _value_range(self, profile: ColumnProfile) -> list[str] | None:
        """Min-max range of a column, or a refusal when the column looks identifying.

        A column with an identifying name never gets here with a range: `write_schema` writes
        its range empty first.
        """
        if profile.value_range is None:
            return None
        if profile.cardinality == "unique":
            raise GateError(f"Range for a column with unique values: {profile.column}")
        if any(
            share is not None and share >= RANGE_MAX_DETECTOR_HIT
            for share in profile.detector_hits.values()
        ):
            raise GateError(f"Range for a column with detector hits: {profile.column}")
        low, high = profile.value_range
        if not (isinstance(low, str) and isinstance(high, str)) or not (
            _RANGE_VALUE.fullmatch(low) and _RANGE_VALUE.fullmatch(high)
        ):
            raise GateError(f"Range of column {profile.column}: only numbers or months YYYY-MM")
        return [low, high]

    def _pinned_small(self, share: float, total: int, half_step: float = _SHARE_HALF_STEP) -> bool:
        """The share (6 places by default) determines a count from 1 to min_n - 1 in `total`."""
        low = max(0.0, share - half_step) * total
        high = (share + half_step) * total
        candidates = range(math.ceil(low - 1e-9), math.floor(high + 1e-9) + 1)
        return len(candidates) == 1 and 0 < candidates[0] < self.min_n

    def _check_small_counts(self, profile: ColumnProfile, null_share: float | None) -> None:
        """Shares must not determine a count of nulls, values or hits from 1 to min_n - 1."""
        if null_share is None:
            if profile.null_share_note not in self.null_share_notes:
                raise GateError("A withheld null share needs a note from `null_share_notes`")
            if (
                profile.distinct_share is not None
                or profile.value_range is not None
                or any(share is not None for share in profile.detector_hits.values())
            ):
                raise GateError("Column with few nulls or values: no shares and no range")
            return
        if profile.null_share_note is not None:
            raise GateError("A note for a withheld null share, but the share is present")
        if self._pinned_small(null_share, profile.n_rows) or self._pinned_small(
            1.0 - null_share, profile.n_rows
        ):
            raise GateError("The null share determines a count below the threshold")
        filled = round(profile.n_rows * (1.0 - null_share))
        for share in profile.detector_hits.values():
            if share is not None and self._pinned_small(share, filled):
                raise GateError("A detector hit share determines a count below the threshold")

    def _shown_distinct_share(
        self, profile: ColumnProfile, null_share: float | None
    ) -> float | None:
        """The distinct share as written, or nothing when it pins down a small count.

        The share is of the filled values. With them it gives the number of distinct values and
        the number of values that repeat an earlier one; when either is from 1 to min_n - 1 the
        share is written empty. Unlike the null share this needs no note from the step: the
        cardinality class still says how many values there are.
        """
        share = _distinct_share(profile)
        if share is None or null_share is None:
            return share
        filled = round(profile.n_rows * (1.0 - null_share))
        if self._pinned_small(share, filled) or self._pinned_small(1.0 - share, filled):
            return None
        return share

    def _shown_detector_share(
        self, profile: ColumnProfile, null_share: float | None, share: float | None
    ) -> float | None:
        """A detector hit share as written, or nothing when its rest pins down a small count.

        The rest is the filled values without a hit. A rest of 1 to min_n - 1 values is written
        empty, not refused: the other fields of the row stay. A small count of hits is refused
        earlier, in `_check_small_counts`.
        """
        if share is None:
            return None
        if null_share is not None:
            filled = round(profile.n_rows * (1.0 - null_share))
            if self._pinned_small(1.0 - share, filled):
                return None
        return _number(share)

    def write_schema(self, name: str, columns: Sequence[ColumnProfile]) -> Path:
        """Writes a schema profile: names, types, counts and shares.

        The table and column names follow the column pattern of tables (`_COLUMN`), the type
        follows `_TYPE`; a name outside its pattern is refused. A type with a list of values is
        refused too, so a step passes `enum` or `set` alone.

        A column whose name is on the identifying pattern keeps its entry without descriptive
        values: its distinct share and range are written empty, whatever the step passes, and the
        other fields stay.

        The only value from the data is the min-max range, allowed by `_value_range`. The null
        share is withheld (with a note) when it would determine 1 to min_n - 1 nulls or values.
        A row count from 1 to min_n - 1 is written empty, like a small count in a table, and so
        is a distinct share that pins down such a count (`_shown_distinct_share`) and a detector
        hit share whose rest pins down one (`_shown_detector_share`).
        """
        if len(columns) > MAX_ROWS:
            raise GateError(f"Too many columns in the profile: {len(columns)} > {MAX_ROWS}")
        rows: list[dict[str, object]] = []
        for number, profile in enumerate(columns, start=1):
            table = _name(profile.table, f"Profile entry {number}: the table name")
            column = _name(profile.column, f"Profile entry {number}: the column name")
            dtype = _type_name(profile.dtype, f"Profile entry {number}: the type name")
            if self.forbidden_columns.fullmatch(column):
                profile = replace(profile, distinct_share=None, value_range=None)
            if profile.cardinality not in _CARDINALITIES:
                raise GateError("Unknown cardinality class")
            null_share = None if profile.null_share is None else _number(profile.null_share)
            if profile.null_share is not None and not 0.0 <= profile.null_share <= 1.0:
                raise GateError("Null share outside 0-1")
            self._check_small_counts(profile, null_share)
            hits: dict[str, float | None] = {}
            for detector, share in profile.detector_hits.items():
                if not _IDENTIFIER.fullmatch(detector):
                    raise GateError("A detector name must be an identifier")
                if share is not None and not 0.0 <= share <= 1.0:
                    raise GateError("Detector hit share outside 0-1")
                hits[detector] = self._shown_detector_share(profile, null_share, share)
            rows.append(
                {
                    "table": table,
                    "column": column,
                    "dtype": dtype,
                    "n_rows": None if 0 < profile.n_rows < self.min_n else int(profile.n_rows),
                    "null_share": null_share,
                    "null_share_note": profile.null_share_note,
                    "cardinality": profile.cardinality,
                    "distinct_share": self._shown_distinct_share(profile, null_share),
                    "detector_hits": hits,
                    "value_range": self._value_range(profile),
                }
            )
        path = self._target(name, ".json")
        _dump(path, rows)
        return self._record(path)

    def write_checks(self, name: str, checks: Sequence[CheckResult]) -> Path:
        """Writes check results: names, pass or fail and error numbers. Server messages stay out."""
        if not checks:
            raise GateError("No checks")
        if len(checks) > MAX_ROWS:
            raise GateError(f"Too many checks: {len(checks)} > {MAX_ROWS}")
        names = [check.name for check in checks]
        if len(set(names)) != len(names):
            raise GateError("Repeated check names")
        rows: list[dict[str, object]] = []
        for check in checks:
            if not _IDENTIFIER.fullmatch(check.name):
                raise GateError("A check name must be an identifier")
            if not isinstance(check.passed, bool):
                raise GateError("A check result must be true or false")
            code = check.error_code
            if code is not None and (
                isinstance(code, bool)
                or not isinstance(code, int)
                or not 0 < code <= MAX_ERROR_CODE
            ):
                raise GateError("An error number must be a positive integer")
            rows.append({"check": check.name, "passed": check.passed, "error_code": code})
        payload = {"passed": all(check.passed for check in checks), "checks": rows}
        path = self._target(name, ".json")
        _dump(path, payload)
        return self._record(path)

    def write_counts(self, name: str, counts: Mapping[str, int]) -> Path:
        """Writes technical counters without masking: SQL statements, tables, file sizes.

        Not for counts of people or events in groups; those go through `write_table`.
        """
        if not counts:
            raise GateError("No counters")
        if len(counts) > MAX_ROWS:
            raise GateError(f"Too many counters: {len(counts)} > {MAX_ROWS}")
        for key, value in counts.items():
            if (
                not isinstance(key, str)
                or len(key) > MAX_LABEL_LEN
                or not _COUNT_KEY.fullmatch(key)
                or not _COUNT_KEY_WORD.search(key)
            ):
                raise GateError(
                    "Counter key: ASCII letters, digits, _ $ - and dots, with at least one letter"
                )
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise GateError("A counter must be a non-negative integer")
        payload = dict(sorted(counts.items()))
        path = self._target(name, ".json")
        _dump(path, payload)
        return self._record(path)

    def write_schema_diff(
        self,
        name: str,
        columns: Mapping[tuple[str, str], Mapping[str, str | None]],
        *,
        differing: Collection[tuple[str, str]] = (),
    ) -> Path:
        """Writes a schema comparison: the type of each (table, column) pair in each source.

        A source without the column has no type. Only names and types leave. As in `write_schema`,
        the table and column names follow the column pattern of tables (`_COLUMN`) and each type
        follows `_TYPE`; a name or a type outside its pattern is refused, and the error gives the
        entry number, not the value. A type with a list of values is refused too, so a step passes
        `enum` or `set` alone.

        The gate computes the status `same`, `type_differs` or `missing` from the types it is
        given. A pair in `differing` differs in the sources although its types as passed are
        equal, as two lists of values behind `enum`: its status `same` becomes `type_differs`.
        `differing` never lowers a status, and a pair that is not in `columns` is refused.
        """
        if len(columns) > MAX_ROWS:
            raise GateError(f"Too many columns in the comparison: {len(columns)} > {MAX_ROWS}")
        declared: set[tuple[str, str]] = set()
        for number, pair in enumerate(differing, start=1):
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not all(isinstance(part, str) for part in pair)
                or pair not in columns
            ):
                raise GateError(
                    f"Differing pair {number} is not a (table, column) pair of the comparison"
                )
            declared.add(pair)
        rows: list[dict[str, object]] = []
        for number, (pair, dtypes) in enumerate(columns.items(), start=1):
            table, column = pair
            entry = f"Comparison entry {number}"
            table = _name(table, f"{entry}: the table name")
            column = _name(column, f"{entry}: the column name")
            if not dtypes:
                raise GateError("Comparison without sources")
            types: dict[str, str | None] = {}
            for source, dtype in dtypes.items():
                if not _IDENTIFIER.fullmatch(source):
                    raise GateError("A source name must be an identifier")
                if dtype is not None:
                    dtype = _type_name(dtype, f"{entry}: the type name")
                types[source] = dtype
            present = {dtype for dtype in types.values() if dtype is not None}
            if None in types.values():
                status = "missing"
            elif len(present) > 1 or pair in declared:
                status = "type_differs"
            else:
                status = "same"
            rows.append({"table": table, "column": column, "status": status, "dtypes": types})
        payload = {
            "same": sum(row["status"] == "same" for row in rows),
            "type_differs": sum(row["status"] == "type_differs" for row in rows),
            "missing": sum(row["status"] == "missing" for row in rows),
            "columns": rows,
        }
        path = self._target(name, ".json")
        _dump(path, payload)
        return self._record(path)

    def write_run_manifest(
        self, step: str, commit: str | None, dirty: bool, finished_at: str
    ) -> Path | None:
        """Adds to the run manifest which step and which code wrote each file.

        The entry key is the file path relative to the results directory. The entry holds the step
        name, the code commit, the uncommitted-changes flag, the finish time and the SHA-256 of the
        file, computed from the aggregate that passed the gate, and the threshold (`THRESHOLD_KEY`,
        `min_n`) of the gate that wrote the file. The manifest holds no data.

        The files are those any gate of this process wrote into this results directory since the
        last `reset_written` of this instance (or since it was built), its own and those of a gate
        a step built itself, each with the `min_n` of the gate that wrote it last. A file that no
        longer exists is left out. Without such files nothing is written and the result is `None`.

        The below-floor mark (`BELOW_FLOOR_KEY`, the same `min_n`) stays on every entry whose
        threshold is below the floor. A gate below the floor also marks each file in its own
        manifest at the moment of writing, so the mark holds when no run manifest follows and
        survives `reset_written`. An entry keeps a lower threshold an earlier entry recorded for
        the same bytes: identical bytes written again at the floor keep the mark.

        Limits: a gate of another process, or one that writes into another results directory,
        leaves no entry here; the manifest does not hold the configured threshold, so a reader
        compares `min_n` with it. A file written without the gate has no entry. The sentinel rule
        against a `Gate` built in step code covers the rest.
        """
        if not _IDENTIFIER.fullmatch(step):
            raise GateError("Step name in the manifest: ASCII letters, digits and underscores")
        if commit is not None and not _COMMIT.fullmatch(commit):
            raise GateError("The commit in the manifest must be a hexadecimal hash")
        if not _RUN_TIME.fullmatch(finished_at):
            raise GateError("Time in the manifest: YYYY-MM-DDTHH:MM:SS")
        root = self._out_dir()
        latest: dict[str, tuple[Path, int]] = {}
        for number, file, min_n in _WRITES:
            key = _key(file, root) if number > self._since else None
            if key is not None:
                latest[key] = (file, min_n)
        files = {key: value for key, value in latest.items() if value[0].is_file()}
        if not files:
            return None
        path, entries = self._manifest()
        for key, (file, min_n) in files.items():
            digest = _sha256(file)
            threshold = _threshold(entries.get(key), digest, min_n)
            entry: dict[str, object] = {
                "step": step,
                "commit": commit,
                "code_dirty": dirty,
                "finished_at": finished_at,
                "sha256": digest,
                THRESHOLD_KEY: threshold,
            }
            if threshold < MIN_N_FLOOR:
                entry[BELOW_FLOOR_KEY] = threshold
            entries[key] = entry
        _dump(path, dict(sorted(entries.items())))
        return path
