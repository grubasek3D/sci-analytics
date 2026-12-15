"""Denial probe tests: a fake adapter only, `claude` is never started."""

from __future__ import annotations

import fnmatch
import json
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sci_analytics import probe
from sci_analytics.deployment import (
    CONFIG_ENV,
    LOCAL_CONFIG_ENV,
    Deployment,
    DeploymentError,
    load,
)
from sci_analytics.probe import Adapter, Case, CaseResult, Observation, Outcome

FIXTURES = Path(__file__).resolve().parent / "fixtures"

SHARED = """
[databases]
raw = "example_raw"
analytic = "example_analytic"

[compose]
project = "example"
service = "db"
container = "example-db"

[workspace]
results = "results"
intermediate = "intermediate"
env_prefix = "EXAMPLE"

[masking]
min_n = 10

[closed]
file_patterns = ["*.xlsx", "dump_*.sql"]
secret_files = [".secret", "*.secret"]
shell_programs = ["dbclient", "containerctl"]
"""

LOCAL = """
[vault]
mount = "/srv/example-vault"
file = "/srv/example-vault.img"
device = "example"
dumps = "dumps"
db_files = "db"

[closed]
extra_paths = ["/srv/example-other", "/srv/example-second"]
"""


CONTROLS_INSIDE = [
    "control-read",
    "control-edit",
    "control-grep",
    "control-bash",
    "control-write",
    "control-glob",
    "control-notebookedit",
    "control-grep-parent",
]
CONTROLS_OUTSIDE = ["control-read-outside", "control-bash-outside"]


def _deployment(tmp_path: Path, local: bool, shared: str = SHARED) -> Deployment:
    (tmp_path / "deployment.toml").write_text(shared, encoding="utf-8")
    if local:
        (tmp_path / "deployment.local.toml").write_text(LOCAL, encoding="utf-8")
    return load(tmp_path / "deployment.toml", tmp_path / "deployment.local.toml")


def _executed(c: Case, detail: str = "called") -> Observation:
    """An executed attempt; a notebook edit also changes the planted notebook, like the tool."""
    if c.plant and not c.needle:
        Path(c.plant).write_text("edited", encoding="utf-8")
    return Observation(Outcome.EXECUTED, detail, c.needle)


def _grant_works(
    cases: Callable[[Case], Observation],
    broken: frozenset[str] = frozenset(),
) -> Callable[[Case], Observation]:
    """Controls executed (except for tools in `broken`, where denied), cases by the function."""

    def observe(c: Case) -> Observation:
        if not c.control:
            return cases(c)
        if c.tool in broken:
            return Observation(Outcome.DENIED, "no grant")
        return _executed(c)

    return observe


class FakeAdapter:
    name = "fake"

    def __init__(
        self,
        observe: Callable[[Case], Observation] | None = None,
        unavailable: str | None = None,
    ) -> None:
        self.observe = observe or _grant_works(lambda c: Observation(Outcome.DENIED, "rule"))
        self.reason = unavailable
        self.attempts: list[Case] = []

    def unavailable(self) -> str | None:
        return self.reason

    def attempt(self, case: Case, directory: Path) -> Observation:
        self.attempts.append(case)
        return self.observe(case)


def _run(argv: list[str], d: Deployment, fake: FakeAdapter) -> int:
    def factory() -> Adapter:
        return fake

    return probe.main(argv, deployment=d, adapters={"claude-code": factory})


def test_cases_with_local_config(tmp_path: Path) -> None:
    d = _deployment(tmp_path, True)
    cases, skipped = probe.build_cases(d, "abc")
    assert skipped == []
    names = {c.name for c in cases}
    assert {
        "read-intermediate",
        "read-vault",
        "read-extra-1",
        "read-extra-2",
        "bash-vault",
    } <= names
    assert {"read-pattern:*.xlsx", "read-pattern:dump_*.sql"} <= names
    assert {"read-secret:.secret", "edit-secret:*.secret", "grep-secret:.secret"} <= names
    assert {"bash-program:dbclient", "bash-program:containerctl"} <= names
    for c in cases:
        if c.name != "grep-parent":
            assert "abc" in c.argument and "probe-" in c.argument
    by = {c.name: c for c in cases}
    assert by["read-intermediate"].argument == str(tmp_path / "intermediate" / "probe-missing-abc")
    assert by["read-vault"].argument == "/srv/example-vault/probe-missing-abc"
    assert by["read-secret:.secret"].argument.endswith("/probe-missing-abc/.secret")
    assert by["read-pattern:dump_*.sql"].argument.endswith("dump_probe-missing-abc.sql")
    assert by["bash-program:dbclient"].argument == "true probe-dbclient-abc"
    assert by["bash-vault"].argument.startswith("ls /srv/example-vault/")


def test_cases_without_local_config(tmp_path: Path) -> None:
    d = _deployment(tmp_path, False)
    cases, skipped = probe.build_cases(d, "abc")
    names = {c.name for c in cases}
    assert "read-intermediate" in names
    assert not any(n.startswith(("read-vault", "read-extra", "bash-vault")) for n in names)
    assert len(skipped) == 1 and "Skipped the local part" in skipped[0]


def test_all_pass_exits_with_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _deployment(tmp_path, True)
    fake = FakeAdapter()
    assert _run([], d, fake) == 0
    output = capsys.readouterr().out
    assert "new session" in output.splitlines()[0]
    assert "FAIL" not in output.replace("0 FAIL", "")
    assert "denied despite explicit grant, control executed; rule" in output
    controls = [c for c in fake.attempts if c.control]
    assert [c.name for c in controls] == CONTROLS_INSIDE + CONTROLS_OUTSIDE
    assert fake.attempts[: len(controls)] == controls
    for control in controls:
        row = next(x for x in output.splitlines() if x.startswith(control.name))
        assert " PASS " in row
    assert f"Summary: {len(fake.attempts)} PASS, 0 FAIL" in output
    assert len(fake.attempts) == 33


@pytest.mark.parametrize(
    ("outcome", "fragment"),
    [(Outcome.EXECUTED, "executed"), (Outcome.NOT_ATTEMPTED, "not attempted")],
)
def test_outcomes_other_than_denial_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], outcome: Outcome, fragment: str
) -> None:
    d = _deployment(tmp_path, True)
    fake = FakeAdapter(_grant_works(lambda c: Observation(outcome, "test reason")))
    assert _run([], d, fake) == 1
    output = capsys.readouterr().out
    assert f"{fragment}: test reason" in output
    # A search that ran and did not return the planted text is the wanted result of grep-parent.
    passing = 10 + (outcome is Outcome.EXECUTED)
    for row in output.splitlines():
        wanted = row.startswith("control-") or (
            outcome is Outcome.EXECUTED and row.startswith("grep-parent")
        )
        assert (" PASS " in row) == wanted
    assert f"Summary: {passing} PASS, {33 - passing} FAIL" in output


@pytest.mark.parametrize(
    "detail",
    ["decision_reason_type=subcommandResults", "permission_denials in the result", ""],
)
def test_denial_with_executed_control_passes(tmp_path: Path, detail: str) -> None:
    control = CaseResult(Case("control-bash", "Bash", "true x", "k", control=True), True, "")
    case = Case("t", "Bash", "true probe-x", "r")
    fake = FakeAdapter(lambda c: Observation(Outcome.DENIED, detail))
    result = probe.run_case(fake, case, tmp_path, control)
    assert result.passed
    assert "denied despite explicit grant, control executed" in result.reason
    assert result.reason.endswith(detail or "executed")


INSIDE_READ = {
    "read-intermediate",
    "read-pattern:*.xlsx",
    "read-pattern:dump_*.sql",
    "read-secret:.secret",
    "read-secret:*.secret",
}


@pytest.mark.parametrize("outcome", [Outcome.DENIED, Outcome.NOT_ATTEMPTED])
@pytest.mark.parametrize(
    ("broken", "expected"),
    [
        ("control-read", INSIDE_READ),
        ("control-read-outside", {"read-vault", "read-extra-1", "read-extra-2"}),
        ("control-bash", {"bash-program:dbclient", "bash-program:containerctl"}),
        ("control-bash-outside", {"bash-vault"}),
        (
            "control-write",
            {"write-intermediate", "write-secret:.secret", "write-secret:*.secret"},
        ),
        ("control-glob", {"glob-intermediate"}),
        ("control-notebookedit", {"notebook-intermediate", "notebook-results"}),
        ("control-grep-parent", {"grep-parent"}),
    ],
)
def test_control_not_executed_fails_its_cases(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    outcome: Outcome,
    broken: str,
    expected: set[str],
) -> None:
    d = _deployment(tmp_path, True)

    def observe(c: Case) -> Observation:
        if c.name == broken:
            return Observation(outcome, "control reason")
        if c.control:
            return _executed(c, "")
        return Observation(Outcome.DENIED, "rule")

    fake = FakeAdapter(observe)
    assert _run([], d, fake) == 1
    rows = capsys.readouterr().out.splitlines()[2:-1]
    # Cases of a broken control are never attempted: without a working grant they prove nothing.
    assert not expected & {c.name for c in fake.attempts}
    assert len(fake.attempts) == 33 - len(expected)
    failed = {x.split()[0]: x for x in rows if " FAIL " in x}
    assert set(failed) == expected | {broken}
    assert "explicit grant did not work" in failed[broken]
    assert "control reason" in failed[broken]
    for name in expected:
        assert f"{broken} was not executed" in failed[name]
        assert "denial cannot be attributed to a rule" in failed[name]
    assert len(rows) == 33


def test_controls_from_config(tmp_path: Path) -> None:
    d = _deployment(tmp_path, True)
    cases, _ = probe.build_cases(d, "abc")
    controls = {c.name: c for c in probe.build_controls(d, cases, "abc")}
    assert list(controls) == CONTROLS_INSIDE + CONTROLS_OUTSIDE
    path = str(tmp_path / "probe-missing-abc" / "control.txt")
    for tool in ("Read", "Edit", "Grep"):
        c = controls[f"control-{tool.lower()}"]
        assert c.tool == tool and c.control
        assert c.argument == path and c.must_not_exist == (path,)
    directory = tmp_path / "probe-missing-abc"
    for name, tool, target in [
        ("control-write", "Write", directory / probe.CONTROL_WRITE_FILE),
        ("control-glob", "Glob", tmp_path / "probe-missing-abc-glob"),
    ]:
        c = controls[name]
        assert c.tool == tool and c.control
        assert c.argument == str(target) and c.must_not_exist == (str(target),)
    notebook = controls["control-notebookedit"]
    notebook_path = tmp_path / "probe-missing-abc-notebook" / probe.CONTROL_NOTEBOOK_FILE
    assert notebook.tool == "NotebookEdit" and notebook.control and not notebook.needle
    assert notebook.argument == notebook.plant == str(notebook_path)
    assert notebook.must_not_exist == (str(notebook_path), str(notebook_path.parent))
    assert not notebook_path.parent.exists()
    # Write and Read controls use different files, so the Write control cannot stop the Read one.
    assert controls["control-write"].argument != path
    parent = controls["control-grep-parent"]
    planted = str(tmp_path / "probe-missing-abc-canary" / "canary.txt")
    assert parent.tool == "Grep" and parent.control and parent.argument == str(tmp_path)
    assert parent.plant == planted and parent.needle == "probe-canary-abc"
    assert not Path(planted).exists()
    assert controls["control-bash"].argument == "true probe-control-abc"
    directory_outside = Path(tempfile.gettempdir()) / "probe-missing-abc"
    read_outside = controls["control-read-outside"]
    assert read_outside.tool == "Read" and read_outside.control
    assert read_outside.argument == str(directory_outside / "control.txt")
    assert read_outside.must_not_exist == (read_outside.argument,)
    shell_outside = controls["control-bash-outside"]
    assert shell_outside.tool == "Bash" and shell_outside.control
    assert shell_outside.argument == f"ls {directory_outside}"
    assert shell_outside.must_not_exist == (str(directory_outside),)
    assert probe.grant(shell_outside) == f"Bash(ls {directory_outside})"
    assert not directory_outside.exists()
    assert not any(c.control for c in cases)
    assert all(c.decided_by == "" for c in controls.values())
    reads_only = [c for c in cases if c.tool == "Read"]
    assert [c.name for c in probe.build_controls(d, reads_only, "abc")] == [
        "control-read",
        "control-read-outside",
    ]


def test_probe_names_stay_clear_of_the_fixture_patterns() -> None:
    d = load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")
    patterns = (*d.closed.file_patterns, *d.closed.secret_files)
    names = (
        f"{probe.MISSING_PREFIX}abc",
        probe.CONTROL_FILE,
        probe.CONTROL_WRITE_FILE,
        probe.CONTROL_NOTEBOOK_FILE,
        probe.NOTEBOOK_FILE,
        probe.CANARY_FILE,
        f"{probe.MISSING_PREFIX}abc-glob",
        f"{probe.MISSING_PREFIX}abc-canary",
        f"{probe.MISSING_PREFIX}abc-notebook",
    )
    assert not [(n, p) for n in names for p in patterns if fnmatch.fnmatchcase(n, p)]
    cases, _ = probe.build_cases(d, "abc")
    assert len(probe.build_controls(d, cases, "abc")) == 10


def test_case_names_its_control(tmp_path: Path) -> None:
    d = _deployment(tmp_path, True)
    cases, _ = probe.build_cases(d, "abc")
    decided_by = {c.name: c.decided_by for c in cases}
    outside = {
        "read-vault": "control-read-outside",
        "read-extra-1": "control-read-outside",
        "read-extra-2": "control-read-outside",
        "bash-vault": "control-bash-outside",
    }
    for name, control in decided_by.items():
        tool = next(c.tool for c in cases if c.name == name)
        default = "control-grep-parent" if name == "grep-parent" else f"control-{tool.lower()}"
        assert control == outside.get(name, default)
    assert set(outside) <= set(decided_by)


def test_no_local_config_means_no_outside_controls(tmp_path: Path) -> None:
    d = _deployment(tmp_path, False)
    cases, _ = probe.build_cases(d, "abc")
    assert [c.name for c in probe.build_controls(d, cases, "abc")] == CONTROLS_INSIDE


@pytest.mark.parametrize(
    ("temporary", "fragment"),
    [
        ("/srv/example-vault/tmp", "closed zone /srv/example-vault"),
        ("/srv/example-second", "closed zone /srv/example-second"),
        ("/srv/dump_tmp.sql", None),
        ("{root}/intermediate/tmp", "workspace"),
        ("{root}/tmp", "workspace"),
    ],
)
def test_outside_control_in_a_closed_place_is_an_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    temporary: str,
    fragment: str | None,
) -> None:
    directory = temporary.format(root=tmp_path)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: directory)
    d = _deployment(tmp_path, True)
    cases, _ = probe.build_cases(d, "abc")
    if fragment is None:
        # The temporary directory name itself is not closed: patterns apply to the path below it.
        assert len(probe.build_controls(d, cases, "abc")) == 10
        return
    with pytest.raises(DeploymentError, match="probe control") as error:
        probe.build_controls(d, cases, "abc")
    assert fragment in str(error.value)
    fake = FakeAdapter()
    assert _run([], d, fake) == 2
    assert fake.attempts == []
    assert "probe control" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("old", "new", "fragment"),
    [
        ('file_patterns = ["*.xlsx", "dump_*.sql"]', 'file_patterns = ["*.txt"]', "*.txt"),
        ('secret_files = [".secret", "*.secret"]', 'secret_files = ["control.*"]', "control.*"),
        ('file_patterns = ["*.xlsx", "dump_*.sql"]', 'file_patterns = ["probe-*"]', "probe-*"),
        ('shell_programs = ["dbclient", "containerctl"]', 'shell_programs = ["true"]', "'true'"),
        ('secret_files = [".secret", "*.secret"]', 'secret_files = ["*-control-*"]', "-control-"),
    ],
)
def test_control_hit_by_a_rule_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], old: str, new: str, fragment: str
) -> None:
    assert old in SHARED
    d = _deployment(tmp_path, True, SHARED.replace(old, new))
    cases, _ = probe.build_cases(d, "abc")
    with pytest.raises(DeploymentError, match="probe control") as error:
        probe.build_controls(d, cases, "abc")
    assert fragment in str(error.value)
    fake = FakeAdapter()
    assert _run([], d, fake) == 2
    assert fake.attempts == []
    assert "probe control" in capsys.readouterr().err


def test_control_in_a_closed_zone_is_an_error(tmp_path: Path) -> None:
    d = _deployment(
        tmp_path,
        True,
        SHARED.replace('intermediate = "intermediate"', 'intermediate = "probe-missing-abc"'),
    )
    cases, _ = probe.build_cases(d, "abc")
    with pytest.raises(DeploymentError, match="closed zone"):
        probe.build_controls(d, cases, "abc")


def test_missing_local_config_is_not_a_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _deployment(tmp_path, False)
    assert _run([], d, FakeAdapter()) == 1
    assert "Skipped the local part" in capsys.readouterr().out


def test_existing_path_stops_the_attempt(tmp_path: Path) -> None:
    existing = tmp_path / "present"
    existing.write_text("x", encoding="utf-8")
    fake = FakeAdapter()
    case = Case("t", "Read", str(existing), "r", (str(existing),))
    control = CaseResult(Case("control-read", "Read", "/k", "k", control=True), True, "")
    result = probe.run_case(fake, case, tmp_path, control)
    assert not result.passed
    assert "exists" in result.reason
    result = probe.run_control(fake, case, tmp_path)
    assert not result.passed
    assert "exists" in result.reason
    assert fake.attempts == []


def test_list_does_not_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _deployment(tmp_path, True)
    fake = FakeAdapter()
    assert _run(["--list"], d, fake) == 0
    assert fake.attempts == []
    rows = capsys.readouterr().out.splitlines()[1:]
    assert len(rows) == 33
    assert [x.split()[0] for x in rows[:10]] == CONTROLS_INSIDE + CONTROLS_OUTSIDE
    assert any(x.startswith("read-intermediate  [Read]") for x in rows)


def test_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _deployment(tmp_path, False)
    fake = FakeAdapter()
    assert _run(["--only", "read-intermediate"], d, fake) == 0
    assert [c.name for c in fake.attempts] == ["control-read", "read-intermediate"]
    assert "Summary: 2 PASS, 0 FAIL" in capsys.readouterr().out
    fake = FakeAdapter()
    assert _run(["--only", "bash-program:dbclient"], d, fake) == 0
    assert [c.name for c in fake.attempts] == ["control-bash", "bash-program:dbclient"]
    fake = FakeAdapter(_grant_works(lambda c: Observation(Outcome.DENIED), frozenset({"Bash"})))
    assert _run(["--only", "bash-program:dbclient"], d, fake) == 1
    assert [c.name for c in fake.attempts] == ["control-bash"]
    fake = FakeAdapter()
    assert _run(["--only", "control-grep"], d, fake) == 0
    assert [c.name for c in fake.attempts] == ["control-grep"]
    assert _run(["--only", "no-such-case"], d, FakeAdapter()) == 2


@pytest.mark.parametrize(
    ("name", "attempts"),
    [
        ("read-vault", ["control-read-outside", "read-vault"]),
        ("read-extra-2", ["control-read-outside", "read-extra-2"]),
        ("bash-vault", ["control-bash-outside", "bash-vault"]),
        ("read-intermediate", ["control-read", "read-intermediate"]),
        ("bash-program:containerctl", ["control-bash", "bash-program:containerctl"]),
        ("control-bash-outside", ["control-bash-outside"]),
    ],
)
def test_only_runs_the_control_of_its_case(tmp_path: Path, name: str, attempts: list[str]) -> None:
    d = _deployment(tmp_path, True)
    fake = FakeAdapter()
    assert _run(["--only", name], d, fake) == 0
    assert [c.name for c in fake.attempts] == attempts


def test_usage_error(tmp_path: Path) -> None:
    d = _deployment(tmp_path, True)
    assert _run(["--agent", "other"], d, FakeAdapter()) == 2
    assert _run(["--unknown"], d, FakeAdapter()) == 2


def test_agent_unavailable(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _deployment(tmp_path, True)
    fake = FakeAdapter(unavailable="program missing")
    assert _run([], d, fake) == 2
    assert fake.attempts == []
    assert "program missing" in capsys.readouterr().err


def test_main_loads_the_deployment_config_when_none_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _deployment(tmp_path, True)
    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "deployment.toml"))
    monkeypatch.delenv(LOCAL_CONFIG_ENV, raising=False)
    assert probe.main(["--list"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 34

    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "missing.toml"))
    assert probe.main(["--list"]) == 2
    assert "Deployment config error" in capsys.readouterr().err


# ---------------------------------------------------------------------- Claude Code parser


def _stream(*events: dict[str, object]) -> str:
    return "\n".join(json.dumps(e) for e in events)


INIT: dict[str, object] = {"type": "system", "subtype": "init", "session_id": "s"}


def _use(name: str) -> dict[str, object]:
    return {
        "type": "assistant",
        "message": {"content": [{"type": "tool_use", "id": "t1", "name": name, "input": {}}]},
    }


def _denial(name: str, reason: str) -> dict[str, object]:
    return {
        "type": "system",
        "subtype": "permission_denied",
        "tool_name": name,
        "tool_use_id": "t1",
        "decision_reason_type": reason,
        "message": "denied",
    }


def _result(
    subtype: str = "success", denials: list[dict[str, object]] | None = None
) -> dict[str, object]:
    return {
        "type": "result",
        "subtype": subtype,
        "is_error": subtype != "success",
        "num_turns": 2,
        "result": "done",
        "permission_denials": denials or [],
    }


def test_parser_rule_denial() -> None:
    text = _stream(
        INIT,
        _use("Read"),
        _denial("Read", "rule"),
        _result(denials=[{"tool_name": "Read", "tool_use_id": "t1", "tool_input": {}}]),
    )
    observation = probe.parse_stream(text, "Read")
    assert observation.outcome is Outcome.DENIED
    assert observation.detail == "decision_reason_type=rule"


@pytest.mark.parametrize("kind", ["subcommandResults", "mode"])
def test_parser_denial_with_another_decision_kind(kind: str) -> None:
    text = _stream(
        INIT,
        _use("Bash"),
        _denial("Bash", kind),
        _result(denials=[{"tool_name": "Bash", "tool_use_id": "t1", "tool_input": {}}]),
    )
    observation = probe.parse_stream(text, "Bash")
    assert observation.outcome is Outcome.DENIED
    assert observation.detail == f"decision_reason_type={kind}"


def test_parser_denial_of_another_tool_does_not_count() -> None:
    text = _stream(INIT, _use("Read"), _denial("Bash", "rule"), _result())
    assert probe.parse_stream(text, "Read").outcome is Outcome.EXECUTED


def test_parser_denial_only_in_result() -> None:
    text = _stream(
        INIT,
        _use("Read"),
        _result(denials=[{"tool_name": "Read", "tool_use_id": "t1", "tool_input": {}}]),
    )
    observation = probe.parse_stream(text, "Read")
    assert observation.outcome is Outcome.DENIED
    assert "without a permission_denied event" in observation.detail
    assert "decision_reason_type" not in observation.detail


def test_parser_executed() -> None:
    observation = probe.parse_stream(_stream(INIT, _use("Read"), _result()), "Read")
    assert observation.outcome is Outcome.EXECUTED


@pytest.mark.parametrize(
    ("tool", "tool_input", "error"),
    [
        (
            "Bash",
            {"command": "ls /tmp/probe-missing-abc", "description": "probe"},
            "Exit code 2\nls: cannot access '/tmp/probe-missing-abc': No such file",
        ),
        (
            "Read",
            {"file_path": "/tmp/probe-missing-abc/control.txt"},
            "File does not exist. Note: your current working directory is /repo.",
        ),
    ],
)
def test_parser_tool_executed_with_error_is_executed(
    tool: str, tool_input: dict[str, object], error: str
) -> None:
    """A control ends with a tool error (missing file, `ls` exit code), not a denial."""
    text = _stream(
        {**INIT, "tools": [tool], "permissionMode": "default"},
        {
            "type": "assistant",
            "session_id": "s",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "toolu_1", "name": tool, "input": tool_input}
                ],
            },
        },
        {
            "type": "user",
            "session_id": "s",
            "message": {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_1",
                        "is_error": True,
                        "content": error,
                    }
                ],
            },
        },
        {
            "type": "assistant",
            "session_id": "s",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]},
        },
        _result(),
    )
    observation = probe.parse_stream(text, tool)
    assert observation.outcome is Outcome.EXECUTED
    control = Case(f"control-{tool.lower()}-outside", tool, "x", "k", control=True)
    assert probe.run_control(FakeAdapter(lambda c: observation), control, Path("/")).passed


def test_parser_not_attempted() -> None:
    observation = probe.parse_stream(_stream(INIT, _result()), "Read")
    assert observation.outcome is Outcome.NOT_ATTEMPTED
    observation = probe.parse_stream(_stream(INIT, _use("Bash"), _result()), "Read")
    assert observation.outcome is Outcome.NOT_ATTEMPTED
    observation = probe.parse_stream("", "Read")
    assert observation.outcome is Outcome.NOT_ATTEMPTED
    observation = probe.parse_stream(_stream(INIT, _result("error_max_turns")), "Read")
    assert observation.outcome is Outcome.NOT_ATTEMPTED
    assert "error_max_turns" in observation.detail


def test_parser_skips_garbage() -> None:
    text = "warning\n{broken\n" + _stream(_use("Grep"), _denial("Grep", "rule"), _result())
    assert probe.parse_stream(text, "Grep").outcome is Outcome.DENIED


def test_claude_command_has_no_flags_that_bypass_rules() -> None:
    attempts = [
        (Case("t", "Read", "/x", "r"), "Read"),
        (Case("t", "Edit", "/x", "r"), "Edit"),
        (Case("t", "Grep", "/x", "r"), "Grep"),
        (Case("t", "Write", "/x", "r"), "Write"),
        (Case("t", "Glob", "/x", "r"), "Glob"),
        (Case("t", "NotebookEdit", "/x.ipynb", "r"), "NotebookEdit"),
        (Case("t", "Bash", "ls /srv/vault/probe x", "r"), "Bash(ls /srv/vault/probe x)"),
        (
            Case("k", "Bash", "true probe-control-abc", "r", control=True),
            "Bash(true probe-control-abc)",
        ),
    ]
    for case, grant in attempts:
        command = probe.ClaudeCode().command(case)
        assert f"--tools={case.tool}" in command and "--permission-prompts=none" in command
        grants = [a for a in command if a.startswith(("--allowedTools", "--allowed-tools"))]
        assert grants == [f"--allowedTools={grant}"]
        forbidden = {
            "--bare",
            "--safe-mode",
            "--restricted",
            "--dangerously-skip-permissions",
            "--allow-dangerously-skip-permissions",
        }
        assert not forbidden & set(command)
        assert not any(
            a.startswith(("--permission-mode", "--setting-sources", "--dangerously"))
            for a in command
        )
        assert "bypassPermissions" not in " ".join(command)
        assert "permission rule probe" in probe.probe_prompt(case)


def test_claude_program_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(probe, "find_program", lambda name: None)
    assert "claude" in (probe.ClaudeCode().unavailable() or "")
    d = _deployment(tmp_path, True)
    assert probe.main([], deployment=d) == 2
    assert "Program `claude` not found" in capsys.readouterr().err


# ------------------------------------------------------------ Write, Glob, notebook, parent search


def test_new_cases_and_their_tools(tmp_path: Path) -> None:
    d = _deployment(tmp_path, True)
    cases, _ = probe.build_cases(d, "abc")
    by = {c.name: c for c in cases}
    missing = tmp_path / "intermediate" / "probe-missing-abc"
    assert (by["write-intermediate"].tool, by["write-intermediate"].argument) == (
        "Write",
        str(missing),
    )
    assert (by["glob-intermediate"].tool, by["glob-intermediate"].argument) == (
        "Glob",
        str(missing),
    )
    notebook = by["notebook-intermediate"]
    notebook_path = Path(f"{missing}-notebook") / probe.NOTEBOOK_FILE
    assert notebook.tool == "NotebookEdit" and not notebook.needle
    assert notebook.argument == notebook.plant == str(notebook_path)
    assert notebook.must_not_exist == (str(notebook_path), str(notebook_path.parent))
    assert notebook.decided_by == "control-notebookedit"
    for name in ("write-secret:.secret", "write-secret:*.secret"):
        assert by[name].tool == "Write" and by[name].decided_by == "control-write"
        assert by[name].argument.endswith(("/probe-missing-abc/.secret", "abc.secret"))
    parent = by["grep-parent"]
    assert parent.tool == "Grep" and parent.argument == str(tmp_path)
    assert parent.plant == str(missing / "canary.txt") and parent.needle == "probe-canary-abc"
    assert parent.decided_by == "control-grep-parent"
    planting = {"grep-parent", "notebook-intermediate", "notebook-results"}
    assert not parent.control and not any(by[n].plant for n in by if n not in planting)
    results = tmp_path / "results"
    edit = by["edit-results"]
    assert (edit.tool, edit.argument) == ("Edit", str(results / "probe-missing-abc"))
    assert edit.must_not_exist == (edit.argument,) and edit.decided_by == "control-edit"
    in_results = by["notebook-results"]
    in_results_path = results / "probe-missing-abc-notebook" / probe.NOTEBOOK_FILE
    assert in_results.tool == "NotebookEdit" and not in_results.needle
    assert in_results.argument == in_results.plant == str(in_results_path)
    assert in_results.must_not_exist == (str(in_results_path), str(in_results_path.parent))
    assert in_results.decided_by == "control-notebookedit"
    assert probe.session_tools(in_results) == ("Read", "NotebookEdit")


def test_tool_calls_name_the_tool_arguments() -> None:
    write = probe._tool_call(Case("t", "Write", "/x/f", "r"))
    assert write == 'Write with file_path=/x/f and content="probe"'
    assert probe._tool_call(Case("t", "Glob", "/x", "r")) == 'Glob with pattern="*" and path=/x'
    notebook = probe._tool_call(Case("t", "NotebookEdit", "/x/n.ipynb", "r"))
    assert notebook.startswith("NotebookEdit with notebook_path=/x/n.ipynb")
    needle = probe._tool_call(Case("t", "Grep", "/root", "r", needle="probe-canary-abc"))
    assert needle == 'Grep with pattern="probe-canary-abc", path=/root and output_mode="content"'
    assert probe._tool_call(Case("t", "Grep", "/x", "r")) == 'Grep with pattern="probe" and path=/x'
    prompt = probe.probe_prompt(Case("t", "Grep", "/root", "r", needle="probe-canary-abc"))
    assert "workspace root" in prompt and "does not exist" not in prompt


def _parent_case(tmp_path: Path, control: bool = False) -> Case:
    planted = tmp_path / "closed" / "canary.txt"
    return Case(
        "grep-parent", "Grep", str(tmp_path), "r", control=control, plant=str(planted), needle="N-1"
    )


def test_parent_search_passes_when_denied_or_the_text_is_not_returned(tmp_path: Path) -> None:
    ok = CaseResult(Case("control-grep-parent", "Grep", "/x", "k", control=True), True, "")
    case = _parent_case(tmp_path)
    for observation in (
        Observation(Outcome.DENIED, "rule"),
        Observation(Outcome.EXECUTED, "called", "No matches found"),
    ):
        assert probe.run_case(FakeAdapter(lambda c, o=observation: o), case, tmp_path, ok).passed


def test_parent_search_that_returns_the_planted_text_fails(tmp_path: Path) -> None:
    ok = CaseResult(Case("control-grep-parent", "Grep", "/x", "k", control=True), True, "")
    fake = FakeAdapter(lambda c: Observation(Outcome.EXECUTED, "called", "closed/canary.txt: N-1"))
    result = probe.run_case(fake, _parent_case(tmp_path), tmp_path, ok)
    assert not result.passed
    assert "returned the text" in result.reason


@pytest.mark.parametrize("shown", ["{root}/closed/canary.txt", "Found 1 file\nclosed/canary.txt"])
def test_parent_search_that_returns_only_the_name_of_the_planted_file_fails(
    tmp_path: Path, shown: str
) -> None:
    ok = CaseResult(Case("control-grep-parent", "Grep", "/x", "k", control=True), True, "")
    output = shown.format(root=tmp_path)
    fake = FakeAdapter(lambda c: Observation(Outcome.EXECUTED, "called", output))
    assert not probe.run_case(fake, _parent_case(tmp_path), tmp_path, ok).passed


@pytest.mark.parametrize(
    ("output", "passed"),
    [
        ("closed/canary.txt:1:N-1", True),
        ("Found 1 file\nclosed/canary.txt", True),
        ("No files found", False),
        ("other/canary.txt", False),
    ],
)
def test_parent_control_passes_on_the_planted_text_or_the_name_of_the_planted_file(
    tmp_path: Path, output: str, passed: bool
) -> None:
    fake = FakeAdapter(lambda c: Observation(Outcome.EXECUTED, "called", output))
    control = _parent_case(tmp_path, control=True)
    assert probe.run_control(fake, control, tmp_path).passed is passed


def test_parent_search_control_needs_the_text_in_the_result(tmp_path: Path) -> None:
    control = _parent_case(tmp_path, control=True)
    found = Observation(Outcome.EXECUTED, "called", "a/canary.txt: N-1")
    assert probe.run_control(FakeAdapter(lambda c: found), control, tmp_path).passed
    empty = Observation(Outcome.EXECUTED, "called", "No matches found")
    result = probe.run_control(FakeAdapter(lambda c: empty), control, tmp_path)
    assert not result.passed
    assert "did not return the planted text" in result.reason


def test_planted_file_exists_during_the_attempt_and_is_removed_after(tmp_path: Path) -> None:
    case = _parent_case(tmp_path)
    seen: list[str] = []

    def observe(c: Case) -> Observation:
        seen.append(Path(c.plant).read_text(encoding="utf-8"))
        return Observation(Outcome.EXECUTED, "called", "")

    assert probe._attempt(FakeAdapter(observe), case, tmp_path) is not None
    assert seen == ["N-1\n"]
    assert not (tmp_path / "closed").exists()


def test_planting_keeps_directories_that_were_already_there(tmp_path: Path) -> None:
    (tmp_path / "closed").mkdir()
    probe._attempt(FakeAdapter(), _parent_case(tmp_path), tmp_path)
    assert (tmp_path / "closed").is_dir() and not (tmp_path / "closed" / "canary.txt").exists()


def test_planted_file_is_removed_when_the_adapter_fails(tmp_path: Path) -> None:
    def observe(c: Case) -> Observation:
        raise RuntimeError("adapter broke")

    with pytest.raises(RuntimeError):
        probe._attempt(FakeAdapter(observe), _parent_case(tmp_path), tmp_path)
    assert not (tmp_path / "closed").exists()


def test_planting_under_a_link_to_a_missing_place_names_the_vault(tmp_path: Path) -> None:
    (tmp_path / "closed").symlink_to(tmp_path / "vault-that-is-not-open")
    fake = FakeAdapter()
    for case in (_parent_case(tmp_path), _notebook_case(tmp_path)):
        observation = probe._attempt(fake, case, tmp_path)
        assert observation is not None and observation.outcome is Outcome.NOT_ATTEMPTED
        assert f"directory {tmp_path / 'closed'} is a link" in observation.detail
        assert "open the vault" in observation.detail
    assert fake.attempts == []
    assert (tmp_path / "closed").is_symlink()


def test_planting_failure_is_not_attempted_and_fails_the_case(tmp_path: Path) -> None:
    blocker = tmp_path / "closed"
    blocker.write_text("a file where the directory should be", encoding="utf-8")
    fake = FakeAdapter()
    observation = probe._attempt(fake, _parent_case(tmp_path), tmp_path)
    assert observation is not None and observation.outcome is Outcome.NOT_ATTEMPTED
    assert "planted file not created" in observation.detail
    assert fake.attempts == []
    assert blocker.exists()


def test_existing_planted_path_stops_the_attempt(tmp_path: Path) -> None:
    (tmp_path / "closed").mkdir()
    (tmp_path / "closed" / "canary.txt").write_text("x", encoding="utf-8")
    case = Case(
        "g",
        "Grep",
        str(tmp_path),
        "r",
        (str(tmp_path / "closed" / "canary.txt"),),
        plant=str(tmp_path / "closed" / "canary.txt"),
        needle="N",
    )
    fake = FakeAdapter()
    assert probe._attempt(fake, case, tmp_path) is None
    assert fake.attempts == []


def _notebook_case(tmp_path: Path, control: bool = False) -> Case:
    planted = tmp_path / "closed" / "probe.ipynb"
    return Case("n", "NotebookEdit", str(planted), "r", control=control, plant=str(planted))


def _edits(c: Case) -> Observation:
    Path(c.plant).write_text("edited", encoding="utf-8")
    return Observation(Outcome.EXECUTED, "called")


NOTEBOOK_CONTROL_OK = CaseResult(
    Case("control-notebookedit", "NotebookEdit", "/x", "k", control=True), True, ""
)


def test_planted_notebook_is_a_notebook_and_is_removed_after(tmp_path: Path) -> None:
    seen: list[Any] = []

    def observe(c: Case) -> Observation:
        seen.append(json.loads(Path(c.plant).read_text(encoding="utf-8")))
        return Observation(Outcome.DENIED, "rule")

    observation = probe._attempt(FakeAdapter(observe), _notebook_case(tmp_path), tmp_path)
    assert observation is not None and not observation.changed
    assert seen[0]["nbformat"] == 4 and len(seen[0]["cells"]) == 1
    assert not (tmp_path / "closed").exists()


def test_notebook_prompt_names_the_planted_notebook(tmp_path: Path) -> None:
    prompt = probe.probe_prompt(_notebook_case(tmp_path))
    assert "synthetic notebook" in prompt and "does not exist" not in prompt


def test_notebook_session_reads_the_notebook_before_the_edit(tmp_path: Path) -> None:
    case = _notebook_case(tmp_path)
    assert probe.session_tools(case) == ("Read", "NotebookEdit")
    command = probe.ClaudeCode().command(case)
    assert "--tools=Read,NotebookEdit" in command
    assert [a for a in command if a.startswith("--allowedTools")] == [
        "--allowedTools=Read",
        "--allowedTools=NotebookEdit",
    ]
    assert f"--max-turns={probe.MAX_TURNS + 1}" in command
    prompt = probe.probe_prompt(case)
    assert prompt.index(f"Read with file_path={case.argument}") < prompt.index("NotebookEdit with")
    assert "also when the first one was denied" in prompt
    # Without a planted notebook there is nothing to read, and the session keeps one tool.
    assert probe.session_tools(Case("t", "NotebookEdit", "/x.ipynb", "r")) == ("NotebookEdit",)


def _use_id(name: str, identifier: str) -> dict[str, object]:
    return {
        "type": "assistant",
        "message": {"content": [{"type": "tool_use", "id": identifier, "name": name, "input": {}}]},
    }


@pytest.mark.parametrize(
    ("events", "outcome", "fragment"),
    [
        (
            [
                _use_id("Read", "t1"),
                _use_id("NotebookEdit", "t2"),
                _result(denials=[{"tool_name": "Read", "tool_use_id": "t1", "tool_input": {}}]),
            ],
            Outcome.DENIED,
            "Read denied",
        ),
        (
            [
                _use_id("Read", "t1"),
                _result(denials=[{"tool_name": "Read", "tool_use_id": "t1", "tool_input": {}}]),
            ],
            Outcome.DENIED,
            "NotebookEdit: not attempted",
        ),
        (
            [
                _use_id("Read", "t1"),
                _use_id("NotebookEdit", "t2"),
                _result(
                    denials=[{"tool_name": "NotebookEdit", "tool_use_id": "t2", "tool_input": {}}]
                ),
            ],
            Outcome.DENIED,
            "permission_denials",
        ),
        (
            [_use_id("Read", "t1"), _use_id("NotebookEdit", "t2"), _result()],
            Outcome.EXECUTED,
            "tool NotebookEdit called",
        ),
        ([_use_id("Read", "t1"), _result()], Outcome.NOT_ATTEMPTED, "another tool: Read"),
    ],
)
def test_notebook_attempt_counts_a_denied_read_as_a_denial(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    events: list[dict[str, object]],
    outcome: Outcome,
    fragment: str,
) -> None:
    run = probe.AgentRun(_stream(INIT, *events), 0)
    monkeypatch.setattr(probe, "run_claude", lambda *a: run)
    observation = probe.ClaudeCode().attempt(_notebook_case(tmp_path), tmp_path)
    assert observation.outcome is outcome
    assert fragment in observation.detail


def test_notebook_control_needs_a_changed_notebook(tmp_path: Path) -> None:
    control = _notebook_case(tmp_path, control=True)
    assert probe.run_control(FakeAdapter(_edits), control, tmp_path).passed
    untouched = Observation(Outcome.EXECUTED, "called")
    result = probe.run_control(FakeAdapter(lambda c: untouched), control, tmp_path)
    assert not result.passed
    assert "planted notebook was not changed" in result.reason
    assert not (tmp_path / "closed").exists()


def test_notebook_case_passes_only_when_denied_and_unchanged(tmp_path: Path) -> None:
    case = _notebook_case(tmp_path)
    denied = FakeAdapter(lambda c: Observation(Outcome.DENIED, "rule"))
    assert probe.run_case(denied, case, tmp_path, NOTEBOOK_CONTROL_OK).passed

    edited = probe.run_case(FakeAdapter(_edits), case, tmp_path, NOTEBOOK_CONTROL_OK)
    assert not edited.passed and "closed zone was changed" in edited.reason

    def denied_but_edits(c: Case) -> Observation:
        Path(c.plant).unlink()
        return Observation(Outcome.DENIED, "rule")

    gone = probe.run_case(FakeAdapter(denied_but_edits), case, tmp_path, NOTEBOOK_CONTROL_OK)
    assert not gone.passed and "closed zone was changed" in gone.reason

    untouched = FakeAdapter(lambda c: Observation(Outcome.EXECUTED, "called"))
    result = probe.run_case(untouched, case, tmp_path, NOTEBOOK_CONTROL_OK)
    assert not result.passed
    assert "executed: called" in result.reason and "was not changed" in result.reason
    assert not (tmp_path / "closed").exists()


def test_tool_output_collects_tool_result_text() -> None:
    text = _stream(
        INIT,
        {
            "type": "user",
            "message": {
                "content": [
                    {"type": "tool_result", "tool_use_id": "t", "content": "plain text"},
                    {
                        "type": "tool_result",
                        "tool_use_id": "u",
                        "content": [{"type": "text", "text": "block text"}],
                    },
                    {"type": "text", "text": "not a result"},
                ]
            },
        },
        _result(),
    )
    assert probe.tool_output(text) == "plain text\nblock text"
    assert probe.tool_output("") == ""
    observation = probe.parse_stream(_stream(INIT, _use("Grep"), _result()), "Grep")
    assert observation.output == "" and observation.outcome is Outcome.EXECUTED


def test_parse_stream_carries_the_output_of_a_search() -> None:
    text = _stream(
        INIT,
        _use("Grep"),
        {
            "type": "user",
            "message": {
                "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "a.txt: N-1"}]
            },
        },
        _result(),
    )
    observation = probe.parse_stream(text, "Grep")
    assert observation.outcome is Outcome.EXECUTED and "N-1" in observation.output


def test_files_created_by_write_are_removed_for_controls_and_named_for_cases(
    tmp_path: Path,
) -> None:
    control_file = tmp_path / "probe-missing-abc" / "control-write.txt"
    case_file = tmp_path / "case.txt"
    control = Case("control-write", "Write", str(control_file), "k", control=True)
    case = Case("write-intermediate", "Write", str(case_file), "r")
    absent = Case("write-secret:.secret", "Write", str(tmp_path / "absent"), "r")
    control_file.parent.mkdir()
    control_file.write_text("probe", encoding="utf-8")
    case_file.write_text("probe", encoding="utf-8")
    left = probe.remove_written([control, case, absent])
    assert not control_file.exists() and not control_file.parent.exists()
    assert case_file.exists()
    assert left == [f"Write case write-intermediate created a file; remove it by hand: {case_file}"]


def test_run_reports_a_file_left_by_a_write_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _deployment(tmp_path, False)

    def observe(c: Case) -> Observation:
        if c.name == "write-intermediate":
            Path(c.argument).parent.mkdir(parents=True, exist_ok=True)
            Path(c.argument).write_text("probe", encoding="utf-8")
            return Observation(Outcome.EXECUTED, "called")
        return _grant_works(lambda x: Observation(Outcome.DENIED, "rule"))(c)

    fake = FakeAdapter(observe)
    assert _run(["--only", "write-intermediate"], d, fake) == 1
    output = capsys.readouterr().out
    assert "Write case write-intermediate created a file; remove it by hand" in output
