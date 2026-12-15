"""Building blocks for the runner of a deployment: run one step so that its output and its
exception stay in the intermediate directory, and say outside only what failed and where.

An exception text of a step can quote a value from the data: a parser names the cell it could not
read, a database driver repeats the row it refused. `run_step` therefore runs the step with
standard output and standard error silenced at the level of the file descriptors, also for
child processes, and sends both to a log file in `logs` under the intermediate directory of the
deployment config. A failing step gets its full trace in that file. The caller gets only
`StepRun.error` from `describe`: exception types and places in the code, never a message, a note,
an argument or a value of a frame.

Rules of `describe`:

- type: the exception class under its qualified name only when its module holds the class under
  that name (a class statement or an import). A class built at run time under a computed name,
  for example `type(value, (ValueError,), {})`, is reported as `subclass of` its nearest base that
  passes the same test. Limit: a computed class that the code also stores in its module under the
  computed name passes;
- place: the last frame of the traceback in an existing file under the workspace root, outside a
  virtual environment, as `path:line in function`; a function name that is not a Python name
  shows as `?`. Without such a frame the place is `outside the workspace code`;
- chain: the cause (`from`) or, unless suppressed, the context, as Python prints them, up to
  `MAX_CHAIN` exceptions; a cycle ends the chain;
- group: the distinct descriptions of its exceptions in brackets, up to `MAX_PARTS`, nested
  groups up to `MAX_DEPTH`; no count.

Whether a deployment's runner uses this module is the deployment's decision. The module writes
nothing but the log file.
"""

from __future__ import annotations

import os
import re
import sys
import traceback
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TextIO

from sci_analytics.deployment import Deployment

TRACE_SUBDIR = "logs"
OUTSIDE = "outside the workspace code"
UNNAMED = "?"
MAX_CHAIN = 5
MAX_PARTS = 5
MAX_DEPTH = 3
LOG_MODE = 0o600
DIR_MODE = 0o700
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_STEP_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
# Names the compiler gives to code without a `def` name.
_CODE_NAMES = frozenset(
    {"<module>", "<lambda>", "<listcomp>", "<dictcomp>", "<setcomp>", "<genexpr>"}
)
# Directory names of installed packages: their frames are library code, not workspace code.
_LIBRARY_DIRS = frozenset({".venv", "venv", "site-packages", "dist-packages"})


class StepRunError(RuntimeError):
    """The step was not started: bad step name or unusable trace directory."""


@dataclass(frozen=True)
class StepRun:
    """`error`: `describe` of the exception, `None` when the step finished. `log`: file with the
    step's output and full trace, `None` when the trace was discarded."""

    name: str
    error: str | None
    log: Path | None

    @property
    def ok(self) -> bool:
        return self.error is None


def trace_dir(d: Deployment) -> Path:
    """Directory of step logs: `logs` in the intermediate directory of the config."""
    return d.intermediate_dir / TRACE_SUBDIR


def _named_in_code(cls: type) -> bool:
    """The module of the class holds it under its qualified name. The lookup reads namespaces
    directly, so no module `__getattr__` runs."""
    module_name, qualname = cls.__module__, cls.__qualname__
    module = sys.modules.get(module_name) if isinstance(module_name, str) else None
    if module is None or not isinstance(qualname, str):
        return False
    owner: object = module
    for part in qualname.split("."):
        namespace = getattr(owner, "__dict__", None)
        if not _NAME.fullmatch(part) or not isinstance(namespace, Mapping):
            return False
        owner = namespace.get(part)
    return owner is cls


def _type(error: BaseException) -> str:
    cls = type(error)
    for number, candidate in enumerate(cls.__mro__):
        if _named_in_code(candidate):
            name = candidate.__qualname__
            return name if number == 0 else f"subclass of {name}"
    return "exception of an unnamed class"


def _function(name: str) -> str:
    return name if _NAME.fullmatch(name) or name in _CODE_NAMES else UNNAMED


def _place(error: BaseException, root: Path) -> str:
    place = OUTSIDE
    for frame in traceback.extract_tb(error.__traceback__):
        path = Path(frame.filename)
        if not path.is_absolute():
            continue
        path = path.resolve()
        if not path.is_relative_to(root) or not path.is_file():
            continue
        relative = path.relative_to(root)
        if _LIBRARY_DIRS.intersection(relative.parts):
            continue
        place = f"{relative.as_posix()}:{frame.lineno} in {_function(frame.name)}"
    return place


def _single(error: BaseException, root: Path, depth: int) -> str:
    text = f"{_type(error)} ({_place(error, root)})"
    if not isinstance(error, BaseExceptionGroup):
        return text
    if depth >= MAX_DEPTH:
        return f"{text} [...]"
    parts: list[str] = []
    for inner in error.exceptions:
        part = _single(inner, root, depth + 1)
        if part not in parts:
            parts.append(part)
    shown = "; ".join(parts[:MAX_PARTS]) + ("; ..." if len(parts) > MAX_PARTS else "")
    return f"{text} [{shown}]"


def describe(error: BaseException, root: Path) -> str:
    """Exception types and places in the workspace code under `root`, outermost first.

    `from` links a cause, `during` a context the exception was raised in.
    """
    root = root.resolve()
    parts: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = error
    link = ""
    while current is not None and id(current) not in seen:
        if len(parts) == MAX_CHAIN:
            parts.append(f"{link}...")
            break
        seen.add(id(current))
        parts.append(f"{link}{_single(current, root, 0)}")
        if current.__cause__ is not None:
            current, link = current.__cause__, "from "
        elif current.__context__ is not None and not current.__suppress_context__:
            current, link = current.__context__, "during "
        else:
            current = None
    return " ".join(parts)


def _open_log(directory: Path, name: str, now: datetime) -> tuple[Path, int]:
    """New log file that no earlier run wrote; a second run in the same second gets a suffix."""
    stem = f"{name}-{now:%Y%m%dT%H%M%S}"
    for number in range(1, 1000):
        path = directory / (f"{stem}.log" if number == 1 else f"{stem}-{number}.log")
        try:
            return path, os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, LOG_MODE)
        except FileExistsError:
            continue
    raise StepRunError(f"too many logs of step {name} in one second")


@contextmanager
def _silenced(descriptor: int) -> Iterator[TextIO]:
    """Standard output and error of this process and its children go to `descriptor`."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved_out, saved_err = os.dup(1), os.dup(2)
    with open(descriptor, "w", encoding="utf-8") as log:
        os.dup2(log.fileno(), 1)
        os.dup2(log.fileno(), 2)
        try:
            with redirect_stdout(log), redirect_stderr(log):
                yield log
        finally:
            # The buffers of the original streams are emptied while the descriptors still point
            # at the log.
            for stream in (sys.__stdout__, sys.__stderr__):
                if stream is not None:
                    stream.flush()
            log.flush()
            os.dup2(saved_out, 1)
            os.dup2(saved_err, 2)
            os.close(saved_out)
            os.close(saved_err)


def _log_target(
    d: Deployment, name: str, keep_trace: bool, now: datetime
) -> tuple[Path | None, int]:
    if not keep_trace:
        return None, os.open(os.devnull, os.O_WRONLY)
    intermediate = d.intermediate_dir
    if not intermediate.is_dir():
        raise StepRunError(
            f"intermediate directory {intermediate} does not exist (a closed vault?); the step did "
            "not run, and its trace is never written elsewhere"
        )
    directory = trace_dir(d)
    resolved, results = directory.resolve(), d.results_dir.resolve()
    if resolved == results or resolved.is_relative_to(results):
        raise StepRunError(
            f"trace directory {directory} lies in the results directory {d.results_dir}; the "
            "step did not run"
        )
    directory.mkdir(mode=DIR_MODE, exist_ok=True)
    return _open_log(directory, name, now)


def run_step(
    d: Deployment,
    name: str,
    step: Callable[[], object],
    *,
    keep_trace: bool = True,
    now: Callable[[], datetime] = datetime.now,
) -> StepRun:
    """Runs `step` silenced; its output and full trace go to a new log in `trace_dir(d)`.

    `keep_trace` false sends both to the null device: for a step that runs while the
    intermediate directory is closed. Every exception of the step, `SystemExit` too, ends in
    `StepRun.error`; `KeyboardInterrupt` goes on after the streams are restored. `StepRunError`
    before the start: a step name that is not a plain file name part, a missing intermediate
    directory or a trace directory in the results directory.
    """
    if not _STEP_NAME.fullmatch(name) or ".." in name:
        raise StepRunError("step name must be letters, digits, `_`, `.` and `-`, without `..`")
    log, descriptor = _log_target(d, name, keep_trace, now())
    error: str | None = None
    with _silenced(descriptor) as stream:
        try:
            step()
        except KeyboardInterrupt:
            raise
        except BaseException as exc:  # noqa: BLE001 - SystemExit too: its text would reach stderr
            traceback.print_exception(exc, file=stream)
            error = describe(exc, d.root)
    return StepRun(name, error, log)
