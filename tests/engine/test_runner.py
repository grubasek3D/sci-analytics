"""Runner building blocks: a failing step says only what failed and where; its output and full
trace stay in the intermediate directory. Steps are synthetic, in a module written under a
temporary workspace root; every value they carry is the marker, which must never leave the log.
"""

from __future__ import annotations

import importlib.util
import itertools
import shutil
import sys
from datetime import datetime
from pathlib import Path
from types import ModuleType

import pytest

from sci_analytics import runner
from sci_analytics.deployment import Deployment, load

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MARKER = "value-7f3a"
# A class name a step could compute from a record: a valid Python name, the worst case.
COMPUTED_NAME = "Patient_Smith_1962"
STEP_FILE = "steps/sample.py"

STEPS = f'''"""Synthetic steps for the runner tests."""

import os
import subprocess
import sys

MARKER = {MARKER!r}


class StepError(ValueError):
    pass


def fail():
    value = MARKER
    raise ValueError(f"bad cell {{value}}")


def fail_named():
    raise StepError(MARKER)  # named


def chained():
    try:
        fail()
    except ValueError as error:
        raise KeyError(MARKER) from error  # chained


def during():
    try:
        fail()
    except ValueError:
        raise KeyError(MARKER)  # during


def suppressed():
    try:
        fail()
    except ValueError:
        raise KeyError(MARKER) from None  # suppressed


def computed(name):
    raise type(name, (ValueError,), {{}})(MARKER)  # computed


def stored(name):
    cls = type(name, (ValueError,), {{}})
    globals()[name] = cls
    raise cls(MARKER)  # stored


def local_class():
    class Local(LookupError):
        pass

    raise Local(MARKER)  # local


def group():
    errors = []
    for _ in range(3):
        try:
            fail()
        except ValueError as error:
            errors.append(error)
    try:
        fail_named()
    except StepError as error:
        errors.append(error)
    inner = ExceptionGroup(MARKER, [KeyError(MARKER)])
    raise ExceptionGroup(MARKER, [*errors, inner])  # group


def noted():
    error = ValueError(MARKER)
    error.add_note(MARKER)
    raise error  # noted


def leave():
    raise SystemExit(MARKER)  # leave


def interrupt():
    raise KeyboardInterrupt  # interrupt


def dated(out):
    import pandas as pd

    from sci_analytics.gate import Gate

    table = pd.DataFrame({{"day": [MARKER + " 2019-07-23", "B"], "n": [40, 50]}})
    Gate(lambda: out, 10).write_table("t", table, dims=["day"])  # dated


def chatty():
    print(MARKER)
    sys.stderr.write(MARKER + "\\n")
    os.write(1, (MARKER + "\\n").encode())
    subprocess.run([sys.executable, "-c", f"print({{MARKER!r}})"], check=True)
'''


def _line(fragment: str) -> int:
    """Line of the step module that holds `fragment`; the fragment must be unique."""
    lines = [n for n, text in enumerate(STEPS.splitlines(), start=1) if fragment in text]
    assert len(lines) == 1, fragment
    return lines[0]


def _at(fragment: str, function: str) -> str:
    return f"{STEP_FILE}:{_line(fragment)} in {function}"


FAIL = f"ValueError ({_at('bad cell', 'fail')})"


@pytest.fixture
def d(tmp_path: Path) -> Deployment:
    """Workspace in `tmp_path/repo` with an intermediate directory and no local config."""
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copy(FIXTURES / "deployment.toml", root / "deployment.toml")
    (root / "intermediate").mkdir()
    return load(root / "deployment.toml", root / "deployment.local.toml")


@pytest.fixture
def steps(d: Deployment, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The step module, imported from the workspace like a step package module."""
    path = d.root / STEP_FILE
    path.parent.mkdir()
    path.write_text(STEPS, encoding="utf-8")
    name = f"runner_steps_{d.root.parent.name}"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    return module


def _log(run: runner.StepRun) -> str:
    assert run.log is not None
    return run.log.read_text(encoding="utf-8")


# ---------------------------------------------------------------------- output and the log


def test_failing_step_reports_only_type_and_place(
    d: Deployment, steps: ModuleType, capfd: pytest.CaptureFixture[str]
) -> None:
    run = runner.run_step(d, "count", steps.fail)

    assert run.error == FAIL
    assert not run.ok
    assert run.log is not None
    assert run.log.parent == runner.trace_dir(d) == d.intermediate_dir / "logs"
    assert run.log.stat().st_mode & 0o777 == 0o600
    text = _log(run)
    assert "Traceback" in text
    assert f"bad cell {MARKER}" in text
    captured = capfd.readouterr()
    assert MARKER not in captured.out + captured.err


def test_full_date_refusal_shows_its_type_and_place_and_keeps_its_message_in_the_log(
    d: Deployment, steps: ModuleType, capfd: pytest.CaptureFixture[str]
) -> None:
    """The type tells the assistant which gate rule stopped the step; the message, with the
    dimension and the shape of the date, is left for the user in the full trace."""
    run = runner.run_step(d, "dated", lambda: steps.dated(d.root / "results"))

    assert run.error == f"FullDateError ({_at('# dated', 'dated')})"
    text = _log(run)
    assert "FullDateError: Dimension day: a visible row has a full date in its label" in text
    assert "shape NNNN-NN-NN." in text
    assert MARKER not in text
    captured = capfd.readouterr()
    assert MARKER not in captured.out + captured.err
    assert not (d.root / "results").exists()


def test_step_output_goes_to_the_log_not_to_the_terminal(
    d: Deployment, steps: ModuleType, capfd: pytest.CaptureFixture[str]
) -> None:
    """`print`, `sys.stderr`, a direct write to descriptor 1 and a child process."""
    run = runner.run_step(d, "chatty", steps.chatty)

    captured = capfd.readouterr()
    assert run.ok
    assert MARKER not in captured.out + captured.err
    assert _log(run).count(MARKER) == 4
    print("after")
    assert capfd.readouterr().out == "after\n"


def test_successful_step_leaves_an_empty_log(d: Deployment) -> None:
    run = runner.run_step(d, "quiet", lambda: None)

    assert run == runner.StepRun("quiet", None, run.log)
    assert _log(run) == ""


def test_notes_and_the_text_of_system_exit_stay_in_the_log(
    d: Deployment, steps: ModuleType, capfd: pytest.CaptureFixture[str]
) -> None:
    noted = runner.run_step(d, "noted", steps.noted)
    left = runner.run_step(d, "leave", steps.leave)

    assert noted.error == f"ValueError ({_at('# noted', 'noted')})"
    assert left.error == f"SystemExit ({_at('# leave', 'leave')})"
    assert _log(noted).count(MARKER) == 2
    assert MARKER in _log(left)
    captured = capfd.readouterr()
    assert MARKER not in captured.out + captured.err


def test_discarded_trace_writes_no_file(
    d: Deployment, steps: ModuleType, capfd: pytest.CaptureFixture[str]
) -> None:
    """For a step that runs while the intermediate directory is closed."""
    d.intermediate_dir.rmdir()

    run = runner.run_step(d, "closed", steps.chatty, keep_trace=False)
    failed = runner.run_step(d, "closed", steps.fail, keep_trace=False)

    assert run == runner.StepRun("closed", None, None)
    assert failed == runner.StepRun("closed", FAIL, None)
    assert not d.intermediate_dir.exists()
    captured = capfd.readouterr()
    assert MARKER not in captured.out + captured.err


def test_second_run_in_the_same_second_gets_its_own_log(d: Deployment) -> None:
    moment = datetime(2026, 12, 10, 9, 30, 0)

    first = runner.run_step(d, "count", lambda: None, now=lambda: moment)
    second = runner.run_step(d, "count", lambda: None, now=lambda: moment)

    assert first.log is not None and second.log is not None
    assert (first.log.name, second.log.name) == (
        "count-20261210T093000.log",
        "count-20261210T093000-2.log",
    )


def test_keyboard_interrupt_goes_on_with_the_streams_restored(
    d: Deployment, steps: ModuleType, capfd: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(KeyboardInterrupt):
        runner.run_step(d, "stop", steps.interrupt)

    print("after")
    assert capfd.readouterr().out == "after\n"


# ----------------------------------------------------------------- refusals before the start


def test_missing_intermediate_directory_stops_before_the_step(
    d: Deployment, tmp_path: Path
) -> None:
    """A missing directory and a link to a closed vault: the step does not run, and nothing is
    created in their place."""
    called: list[int] = []
    d.intermediate_dir.rmdir()

    with pytest.raises(runner.StepRunError, match="does not exist"):
        runner.run_step(d, "count", lambda: called.append(1))
    d.intermediate_dir.symlink_to(tmp_path / "closed-vault")
    with pytest.raises(runner.StepRunError, match="does not exist"):
        runner.run_step(d, "count", lambda: called.append(1))

    assert called == []
    assert not (tmp_path / "closed-vault").exists()


def test_trace_directory_in_the_results_directory_is_refused(d: Deployment) -> None:
    called: list[int] = []
    results = d.results_dir / "private"
    results.mkdir(parents=True)
    d.intermediate_dir.rmdir()
    d.intermediate_dir.symlink_to(results)

    with pytest.raises(runner.StepRunError, match="results directory"):
        runner.run_step(d, "count", lambda: called.append(1))

    assert called == []
    assert list(results.iterdir()) == []


@pytest.mark.parametrize("name", ["", "../x", "a/b", "a..b", ".hidden", "-x", "x y", "x\ny"])
def test_step_name_that_is_not_a_plain_file_name_part_is_refused(d: Deployment, name: str) -> None:
    with pytest.raises(runner.StepRunError, match="step name"):
        runner.run_step(d, name, lambda: None)

    assert not runner.trace_dir(d).exists()


# ---------------------------------------------------------------------- chains and groups


def test_chain_gives_each_type_and_place_as_python_links_them(
    d: Deployment, steps: ModuleType
) -> None:
    expected = {
        steps.chained: f"KeyError ({_at('# chained', 'chained')}) from {FAIL}",
        steps.during: f"KeyError ({_at('# during', 'during')}) during {FAIL}",
        steps.suppressed: f"KeyError ({_at('# suppressed', 'suppressed')})",
    }

    for step, description in expected.items():
        run = runner.run_step(d, "chain", step)
        assert run.error == description
        assert MARKER in _log(run)


def test_long_and_circular_chains_end(d: Deployment) -> None:
    outside = "(outside the workspace code)"
    first, second = ValueError(MARKER), KeyError(MARKER)
    first.__context__, second.__context__ = second, first
    errors = [ValueError(MARKER) for _ in range(runner.MAX_CHAIN + 2)]
    for error, cause in itertools.pairwise(errors):
        error.__cause__ = cause

    assert runner.describe(first, d.root) == f"ValueError {outside} during KeyError {outside}"
    assert runner.describe(errors[0], d.root) == " from ".join(
        [f"ValueError {outside}"] * runner.MAX_CHAIN + ["..."]
    )


def test_group_lists_the_distinct_inner_descriptions_without_messages_or_counts(
    d: Deployment, steps: ModuleType
) -> None:
    run = runner.run_step(d, "group", steps.group)

    named = f"StepError ({_at('# named', 'fail_named')})"
    inner = "ExceptionGroup (outside the workspace code) [KeyError (outside the workspace code)]"
    assert run.error == f"ExceptionGroup ({_at('# group', 'group')}) [{FAIL}; {named}; {inner}]"
    assert MARKER in _log(run)


def test_wide_and_deep_groups_are_cut(d: Deployment) -> None:
    kinds = (ValueError, KeyError, TypeError, OSError, IndexError, LookupError, RuntimeError)
    wide = ExceptionGroup(MARKER, [kind(MARKER) for kind in kinds])
    deep: Exception = ValueError(MARKER)
    for _ in range(runner.MAX_DEPTH + 1):
        deep = ExceptionGroup(MARKER, [deep])

    text = runner.describe(wide, d.root)
    assert text.count("(outside the workspace code)") == runner.MAX_PARTS + 1
    assert text.endswith("; ...]")
    assert runner.describe(deep, d.root).endswith("[...]]]]")
    assert MARKER not in text


# ------------------------------------------------------------------ type names and places


def test_class_with_a_computed_name_is_reported_by_its_named_base(
    d: Deployment, steps: ModuleType
) -> None:
    computed = runner.run_step(d, "computed", lambda: steps.computed(COMPUTED_NAME))
    spaced = runner.run_step(d, "computed", lambda: steps.computed(f"{COMPUTED_NAME} x"))
    local = runner.run_step(d, "local", steps.local_class)
    named = runner.run_step(d, "named", steps.fail_named)
    posing = type("x", (ValueError,), {"__module__": "builtins", "__qualname__": "ValueError"})

    place = _at("# computed", "computed")
    assert computed.error == f"subclass of ValueError ({place})"
    assert spaced.error == f"subclass of ValueError ({place})"
    assert local.error == f"subclass of LookupError ({_at('# local', 'local_class')})"
    assert named.error == f"StepError ({_at('# named', 'fail_named')})"
    assert runner.describe(posing(), d.root).startswith("subclass of ValueError (")
    assert COMPUTED_NAME in _log(computed)


def test_computed_class_stored_in_its_module_under_its_name_shows_the_name(
    d: Deployment, steps: ModuleType
) -> None:
    """Limit: such a class looks like a class statement to the check."""
    run = runner.run_step(d, "stored", lambda: steps.stored(COMPUTED_NAME))

    assert run.error == f"{COMPUTED_NAME} ({_at('# stored', 'stored')})"


def test_function_name_that_is_not_a_python_name_is_hidden(
    d: Deployment, steps: ModuleType
) -> None:
    steps.fail.__code__ = steps.fail.__code__.replace(co_name=f"{MARKER} x")

    run = runner.run_step(d, "renamed", steps.fail)

    assert run.error == f"ValueError ({STEP_FILE}:{_line('bad cell')} in {runner.UNNAMED})"


def test_frames_outside_the_workspace_or_in_a_virtual_environment_give_no_place(
    d: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    library = d.root / ".venv" / "lib" / "helper.py"
    library.parent.mkdir(parents=True)
    library.write_text(f"def boom():\n    raise ValueError({MARKER!r})\n", encoding="utf-8")
    spec = importlib.util.spec_from_file_location("runner_helper", library)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "runner_helper", helper)
    spec.loader.exec_module(helper)

    def step() -> None:
        int(f"not a number {MARKER}")

    for name, function in (("outside", step), ("library", helper.boom)):
        run = runner.run_step(d, name, function)
        assert run.error == f"ValueError ({runner.OUTSIDE})", name
