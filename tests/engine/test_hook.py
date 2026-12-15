"""`PreToolUse` hook tests on synthetic configs; files are written only under `tmp_path`.

The hook runs in this process (`decide`, `main`) and as a child process the way the settings entry
starts it (`<interpreter> -I <root>/sci_analytics/hook.py`). A copy of the hook path in a temporary
directory runs with `-S` as well: without site packages the import path holds only the standard
library and the copy, so the test fails when the hook needs anything else.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from sci_analytics import deployment, hook, rules
from sci_analytics.deployment import CONFIG_ENV, LOCAL_CONFIG_ENV, Deployment, Layout, load

FIXTURES = Path(__file__).resolve().parent / "fixtures"
HOOK_FILE = Path(hook.__file__).resolve()
# Files the hook loads from the package: the package marker, the hook, the config reader and the
# rules generator.
HOOK_PATH_FILES = ("__init__.py", "hook.py", "deployment.py", "rules.py")
MARKER = "command-text-7f3a"
HOOK_ON = "\n[hook]\nenabled = true\n"
ENGINE_COMMAND_RULES = (
    "Bash(*sci_analytics database*)",
    "Bash(*sci_analytics credentials set*)",
    "Bash(*sci_analytics credentials delete*)",
)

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
shell_programs = {programs}
"""

LOCAL = """
[vault]
mount = "{mount}"
file = "{mount}.img"
device = "example"
dumps = "dumps"
db_files = "db"

[closed]
extra_paths = {extra}
"""


def _list(*items: str) -> str:
    return json.dumps(list(items))


def _hook(*kinds: str) -> str:
    return f"\n[hook]\nenabled = true\nrequire_subagent_model = {_list(*kinds)}\n"


def _config(
    tmp_path: Path,
    *,
    programs: tuple[str, ...] = ("dbclient",),
    local: bool = True,
    mount: Path | None = None,
    extra: tuple[Path, ...] = (),
    addition: str = "",
) -> Deployment:
    """Config in `tmp_path/example-repo`; closed paths sit next to it, in `tmp_path`."""
    root = tmp_path / "example-repo"
    root.mkdir(exist_ok=True)
    config = root / "deployment.toml"
    config.write_text(SHARED.format(programs=_list(*programs)) + addition, encoding="utf-8")
    local_file = root / "deployment.local.toml"
    if local:
        local_file.write_text(
            LOCAL.format(
                mount=mount or tmp_path / "example-vault",
                extra=_list(*(str(p) for p in extra)),
            ),
            encoding="utf-8",
        )
    return load(config, local_file)


def _shell(command: object) -> dict[str, Any]:
    return {
        "session_id": "s",
        "cwd": "/somewhere",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "description"},
        "tool_use_id": "t",
    }


def _subagent(**fields: object) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Agent",
        "tool_input": {"prompt": f"task {MARKER}", "description": "description", **fields},
    }


@pytest.fixture
def d(tmp_path: Path) -> Deployment:
    return _config(tmp_path, extra=(tmp_path / "other" / "raw-data",), addition=HOOK_ON)


# ------------------------------------------------------------------------------- shell rules


def test_shell_rules_come_from_the_generator(d: Deployment, tmp_path: Path) -> None:
    found = hook.shell_rules(d)

    for expected in (
        "Bash(*dbclient*)",
        "Bash(*.secret*)",
        "Bash(*intermediate/*)",
        f"Bash(*{tmp_path / 'example-vault'}*)",
        f"Bash(*{tmp_path / 'other' / 'raw-data'}*)",
        "Bash(*raw-data*)",
        "Bash(*example-repo/intermediate*)",
        *ENGINE_COMMAND_RULES,
    ):
        assert expected in found, expected
    # Prefix rules stay with the permission system.
    assert not [r for r in found if not r.startswith("Bash(*")]
    assert "Bash(python:*)" not in found


def test_shell_rules_without_local_config(tmp_path: Path) -> None:
    found = hook.shell_rules(_config(tmp_path, local=False, addition=HOOK_ON))

    assert "Bash(*dbclient*)" in found
    assert not [r for r in found if str(tmp_path) in r]


@pytest.mark.parametrize(
    ("command", "rule"),
    [
        ("dbclient -u admin", "Bash(*dbclient*)"),
        ("echo x | /usr/bin/dbclient", "Bash(*dbclient*)"),
        ("cat .secret", "Bash(*.secret*)"),
        ("cat config/app.secret", "Bash(*.secret*)"),
        ("ls intermediate/", "Bash(*intermediate/*)"),
        ("ls raw-data", "Bash(*raw-data*)"),
        ("true &&\ndbclient\n", "Bash(*dbclient*)"),
        # A file name of a row-level type: at the end of the command, and before a quote.
        ("cat report.xlsx", "Bash(*.xlsx)"),
        ('head -n 3 "exports/dump_2024.sql" | wc -l', 'Bash(*dump_*.sql"*)'),
        ("poetry run python -m sci_analytics database start", ENGINE_COMMAND_RULES[0]),
        ("poetry run python -m sci_analytics credentials set", ENGINE_COMMAND_RULES[1]),
        ("poetry run python -m sci_analytics credentials delete X", ENGINE_COMMAND_RULES[2]),
    ],
)
def test_command_from_the_closed_zone_is_denied(d: Deployment, command: str, rule: str) -> None:
    denial = hook.decide(_shell(command), d)

    assert denial is not None
    assert rule in denial.reason
    assert denial.reason.startswith(f"{hook.PREAMBLE}: ")
    assert denial.reason.endswith(f". {hook.CLOSING}")


def test_absolute_paths_are_denied(d: Deployment, tmp_path: Path) -> None:
    for path in (tmp_path / "example-vault", tmp_path / "other" / "raw-data"):
        denial = hook.decide(_shell(f"ls {path}/dumps"), d)
        assert denial is not None
        assert str(path) in denial.reason
    assert hook.decide(_shell("wc example-repo/intermediate"), d) is not None


@pytest.mark.parametrize(
    "command",
    [
        "",
        "ls results",
        "poetry run python -m example_pipeline.run step_one",
        "poetry run pytest tests/engine/test_gate.py",
        "git status",
        "ls intermediate",
        "echo secret",
        "poetry run python -m sci_analytics credentials list",
        "poetry run python -m sci_analytics rules --check",
    ],
)
def test_command_outside_the_zones_gets_no_decision(d: Deployment, command: str) -> None:
    assert hook.decide(_shell(command), d) is None


def test_path_that_is_a_prefix_does_not_block_its_neighbor(tmp_path: Path) -> None:
    prefix = tmp_path / "example"
    d = _config(tmp_path, extra=(prefix,), addition=HOOK_ON)

    for command in (f"ls {prefix}", f"ls {prefix}/x", f"ls {prefix} -l", f'ls "{prefix}"'):
        assert hook.decide(_shell(command), d) is not None, command
    assert hook.decide(_shell(f"ls {tmp_path}/example-repo/sci_analytics"), d) is None


def test_cd_and_a_relative_path_pass_the_closed_path_rules(d: Deployment, tmp_path: Path) -> None:
    """Limit: the shell rules need `intermediate/` or the full path of a closed directory, so a
    `cd` before the command and a relative path match nothing."""
    vault = tmp_path / "example-vault"

    assert hook.decide(_shell("ls intermediate/file"), d) is not None
    assert hook.decide(_shell("cd intermediate && ls"), d) is None
    assert hook.decide(_shell(f"cat {vault}/dumps/x"), d) is not None
    assert hook.decide(_shell(f"cd {tmp_path} && cat example-vault/dumps/x"), d) is None


def test_special_characters_of_a_rule_are_literal() -> None:
    assert hook.matching_rule("cat a.secret", ["Bash(*.secret*)"]) == "Bash(*.secret*)"
    assert hook.matching_rule("cat axsecret", ["Bash(*.secret*)"]) is None
    assert hook.matching_rule("ls /a+b[1]/x", ["Bash(*/a+b[1]/*)"]) == "Bash(*/a+b[1]/*)"
    assert hook.matching_rule("ls /a+b1/x", ["Bash(*/a+b[1]/*)"]) is None
    assert hook.matching_rule("ls /srv/x", ["Bash(*/srv/x)"]) == "Bash(*/srv/x)"
    assert hook.matching_rule("ls /srv/xy", ["Bash(*/srv/x)"]) is None
    assert hook.matching_rule("anything", []) is None


def test_reason_does_not_repeat_the_command(d: Deployment) -> None:
    denial = hook.decide(_shell(f"dbclient --password {MARKER} db"), d)

    assert denial is not None
    assert MARKER not in denial.reason
    assert "--password" not in denial.reason


# ---------------------------------------------------------------------------------- subagent


def test_subagent_without_a_rule_gets_no_decision(d: Deployment) -> None:
    assert d.hook.require_subagent_model == ()
    assert hook.decide(_subagent(subagent_type="Explore"), d) is None
    assert hook.decide({"tool_name": "Agent", "tool_input": "text"}, d) is None


def test_every_subagent_requires_a_model(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=_hook("*"))

    for call in (
        _subagent(subagent_type="Explore"),
        _subagent(),
        _subagent(subagent_type="Explore", model=""),
        _subagent(subagent_type="Explore", model="  "),
        _subagent(subagent_type="Explore", model=None),
        _subagent(subagent_type="Explore", model=5),
    ):
        denial = hook.decide(call, d)
        assert denial is not None, call
        assert "without an explicit model" in denial.reason
        assert MARKER not in denial.reason
    assert hook.decide(_subagent(subagent_type="Explore", model="opus"), d) is None
    assert hook.decide(_subagent(model="haiku"), d) is None


def test_model_is_required_only_for_listed_types(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=_hook("reviewer", "merger"))

    assert hook.decide(_subagent(subagent_type="reviewer"), d) is not None
    assert hook.decide(_subagent(subagent_type="merger"), d) is not None
    assert hook.decide(_subagent(subagent_type="reviewer", model="opus"), d) is None
    assert hook.decide(_subagent(subagent_type="Explore"), d) is None
    assert hook.decide(_subagent(), d) is None


def test_subagent_with_unreadable_input_is_denied(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=_hook("reviewer"))

    for call in (
        {"tool_name": "Agent"},
        {"tool_name": "Agent", "tool_input": "text"},
        {"tool_name": "Agent", "tool_input": ["x"]},
        _subagent(subagent_type=7, model="opus"),
    ):
        assert hook.decide(call, d) is not None, call


# --------------------------------------------------------------------------- unreadable input


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        "text",
        7,
        {},
        {"tool_input": {"command": "ls"}},
        {"tool_name": 3, "tool_input": {"command": "ls"}},
        {"tool_name": "Bash"},
        {"tool_name": "Bash", "tool_input": None},
        {"tool_name": "Bash", "tool_input": "ls"},
        {"tool_name": "Bash", "tool_input": {}},
        {"tool_name": "Bash", "tool_input": {"command": ["ls"]}},
        {"tool_name": "Bash", "tool_input": {"command": None}},
    ],
)
def test_unreadable_input_is_denied(d: Deployment, data: object) -> None:
    denial = hook.decide(data, d)

    assert denial is not None
    assert denial.reason.startswith(hook.PREAMBLE)


@pytest.mark.parametrize("tool", ["Read", "Edit", "Grep", "WebFetch", "bash", "mcp__x__y"])
def test_other_tool_gets_no_decision(d: Deployment, tool: str) -> None:
    data = {"tool_name": tool, "tool_input": {"command": "dbclient", "file_path": ".secret"}}

    assert hook.decide(data, d) is None


# ------------------------------------------------------------- program: input and output


def _environment(d: Deployment, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(d.root / "deployment.toml"))
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(d.local_file))


def _main(stdin: bytes) -> tuple[int, str]:
    stdout = io.StringIO()
    code = hook.main(io.BytesIO(stdin), stdout)
    return code, stdout.getvalue()


def _reason(output: str) -> str:
    data = json.loads(output)
    assert list(data) == ["hookSpecificOutput"]
    details = data["hookSpecificOutput"]
    assert details["hookEventName"] == "PreToolUse"
    assert details["permissionDecision"] == "deny"
    assert set(details) == {"hookEventName", "permissionDecision", "permissionDecisionReason"}
    reason = details["permissionDecisionReason"]
    assert isinstance(reason, str)
    return reason


def test_main_denial_and_no_decision(d: Deployment, monkeypatch: pytest.MonkeyPatch) -> None:
    _environment(d, monkeypatch)

    code, output = _main(json.dumps(_shell(f"dbclient {MARKER}")).encode())

    assert code == 0
    assert "Bash(*dbclient*)" in _reason(output)
    assert MARKER not in output
    assert output.isascii()
    assert _main(json.dumps(_shell("ls results")).encode()) == (0, "")


@pytest.mark.parametrize("stdin", [b"", b"{not json", b"\xff\xfe", b"[1, 2]", b"null"])
def test_main_unreadable_input_is_a_denial(
    d: Deployment, monkeypatch: pytest.MonkeyPatch, stdin: bytes
) -> None:
    _environment(d, monkeypatch)

    code, output = _main(stdin)

    assert code == 0
    assert _reason(output).startswith(hook.PREAMBLE)


def test_main_unreadable_config_is_a_denial(
    d: Deployment, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "missing.toml"))

    code, output = _main(json.dumps(_shell(f"ls {MARKER}")).encode())

    assert code == 0
    assert "deployment config is unreadable" in _reason(output)
    assert MARKER not in output


def test_main_closed_path_covering_the_workspace_is_a_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _environment(_config(tmp_path, mount=tmp_path, addition=HOOK_ON), monkeypatch)

    code, output = _main(json.dumps(_shell("ls results")).encode())

    assert code == 0
    assert "deployment config is unreadable" in _reason(output)


def test_main_internal_error_blocks_with_code_2(
    d: Deployment, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _environment(d, monkeypatch)

    def failure(data: object, config: Deployment) -> None:
        raise RuntimeError(f"detail with the command {MARKER}")

    monkeypatch.setattr(hook, "decide", failure)
    code, output = _main(json.dumps(_shell("ls results")).encode())

    assert code == 2
    assert output == ""
    error = capsys.readouterr().err
    assert "RuntimeError" in error
    assert MARKER not in error


# ------------------------------------------------------------------- program as a process


def _process(
    d: Deployment | None, stdin: bytes, directory: Path, config: Path | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Runs the hook like the settings entry: `<interpreter> -I <root>/sci_analytics/hook.py`."""
    environment = dict(os.environ)
    if d is not None:
        environment[CONFIG_ENV] = str(d.root / "deployment.toml")
        environment[LOCAL_CONFIG_ENV] = str(d.local_file)
    if config is not None:
        environment[CONFIG_ENV] = str(config)
    return subprocess.run(
        [sys.executable, "-I", str(HOOK_FILE)],
        input=stdin,
        capture_output=True,
        cwd=directory,
        env=environment,
        timeout=60,
        check=False,
    )


def test_process_denies_a_command_from_the_closed_zone(d: Deployment, tmp_path: Path) -> None:
    command = f"dbclient --password {MARKER} && ls {tmp_path / 'example-vault'}"

    result = _process(d, json.dumps(_shell(command)).encode(), tmp_path)

    assert result.returncode == 0
    assert result.stderr == b""
    reason = _reason(result.stdout.decode("ascii"))
    assert "Bash(*" in reason
    assert MARKER.encode() not in result.stdout
    assert b"--password" not in result.stdout


def test_process_makes_no_decision_on_a_plain_command(d: Deployment, tmp_path: Path) -> None:
    result = _process(d, json.dumps(_shell("poetry run pytest")).encode(), tmp_path)

    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")


def test_process_denies_a_subagent_without_a_model(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=_hook("*"))

    result = _process(d, json.dumps(_subagent(subagent_type="Explore")).encode(), tmp_path)

    assert result.returncode == 0
    assert "without an explicit model" in _reason(result.stdout.decode("ascii"))
    assert MARKER.encode() not in result.stdout
    with_model = json.dumps(_subagent(subagent_type="Explore", model="sonnet")).encode()
    assert _process(d, with_model, tmp_path).stdout == b""


@pytest.mark.parametrize("stdin", [b"", b"{not json", b"\xff"])
def test_process_denies_unreadable_input(d: Deployment, tmp_path: Path, stdin: bytes) -> None:
    result = _process(d, stdin, tmp_path)

    assert result.returncode == 0
    assert _reason(result.stdout.decode("ascii")).startswith(hook.PREAMBLE)


def test_process_denies_on_a_broken_config(tmp_path: Path) -> None:
    broken = tmp_path / "broken.toml"
    broken.write_text("[databases\n", encoding="utf-8")

    result = _process(None, json.dumps(_shell(f"ls {MARKER}")).encode(), tmp_path, config=broken)

    assert result.returncode == 0
    assert "deployment config is unreadable" in _reason(result.stdout.decode("ascii"))
    assert MARKER.encode() not in result.stdout + result.stderr


def test_process_with_the_fixture_config(tmp_path: Path) -> None:
    environment = dict(os.environ)
    environment[CONFIG_ENV] = str(FIXTURES / "deployment.toml")
    environment[LOCAL_CONFIG_ENV] = str(FIXTURES / "local.toml")

    def run(data: dict[str, Any]) -> bytes:
        result = subprocess.run(
            [sys.executable, "-I", str(HOOK_FILE)],
            input=json.dumps(data).encode(),
            capture_output=True,
            cwd=tmp_path,
            env=environment,
            timeout=60,
            check=False,
        )
        assert (result.returncode, result.stderr) == (0, b"")
        return result.stdout

    for command, rule in (
        ("containerctl ps", "Bash(*containerctl*)"),
        ("ls /srv/example-vault/dumps", "Bash(*/srv/example-vault*)"),
        ("cat /srv/example-other/raw/x", "Bash(*/srv/example-other/raw*)"),
    ):
        assert rule in _reason(run(_shell(command)).decode("ascii")), command
    assert run(_shell("git status")) == b""
    assert b"without an explicit model" in run(_subagent(subagent_type="reviewer"))
    assert run(_subagent(subagent_type="reviewer", model="opus")) == b""


def _copy_hook_path(root: Path) -> Path:
    """Copy of the files the hook loads under `root`; returns the hook file of the copy."""
    package = root / HOOK_FILE.parent.name
    package.mkdir(parents=True)
    for name in HOOK_PATH_FILES:
        shutil.copy(HOOK_FILE.parent / name, package / name)
    return package / HOOK_FILE.name


def test_copy_of_the_hook_path_reads_the_config_next_to_the_package(tmp_path: Path) -> None:
    """Without the variables the hook finds `deployment.toml` and the local config next to its
    package, not in the working directory; the copy runs on the standard library alone (`-S`)."""
    copy = _copy_hook_path(tmp_path / "copy")
    shutil.copy(FIXTURES / "deployment.toml", tmp_path / "copy" / deployment.CONFIG_FILE)
    shutil.copy(FIXTURES / "local.toml", tmp_path / "copy" / deployment.LOCAL_CONFIG_FILE)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / deployment.CONFIG_FILE).write_text(
        SHARED.format(programs=_list("othertool")), encoding="utf-8"
    )
    environment = {k: v for k, v in os.environ.items() if k not in (CONFIG_ENV, LOCAL_CONFIG_ENV)}

    def run(command: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [sys.executable, "-I", "-S", str(copy)],
            input=json.dumps(_shell(command)).encode(),
            capture_output=True,
            cwd=elsewhere,
            env=environment,
            timeout=60,
            check=False,
        )

    denied = run(f"dbclient --version {MARKER}")
    assert (denied.returncode, denied.stderr) == (0, b"")
    assert "Bash(*dbclient*)" in _reason(denied.stdout.decode("ascii"))
    assert MARKER.encode() not in denied.stdout
    vault = run("ls /srv/example-vault/dumps")
    assert "Bash(*/srv/example-vault*)" in _reason(vault.stdout.decode("ascii"))
    passed = run("othertool")
    assert (passed.returncode, passed.stdout, passed.stderr) == (0, b"", b"")


# ------------------------------------------------------------------------ settings entry


def test_settings_entry_of_the_default_layout_runs_this_module(tmp_path: Path) -> None:
    hooks = rules.project_hooks(_config(tmp_path, addition=HOOK_ON))
    assert hooks is not None
    entry = hooks["PreToolUse"][0]["hooks"][0]

    relative = HOOK_FILE.relative_to(deployment.ROOT).as_posix()
    assert Layout().hook_file == relative
    assert entry["args"] == [*rules.HOOK_OPTIONS, f"${{CLAUDE_PROJECT_DIR}}/{relative}"]


def test_hook_trial_passes_with_the_engine_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rules generator runs this hook (a copy under the workspace root) before a write."""
    d = _config(
        tmp_path,
        addition=f"\n[hook]\nenabled = true\ninterpreter = {json.dumps(sys.executable)}\n",
    )
    _copy_hook_path(d.root)
    _environment(d, monkeypatch)
    directory = tmp_path / "settings"

    assert rules.hook_trial(d) == []
    rules.write(d, directory)

    assert rules.check(d, directory) == ([], [])


# ---------------------------------------------------------------------- missing local config

WITHOUT_LOCAL = "\n[hook]\nenabled = true\nwithout_local_config = true\n"


def test_shell_command_without_a_local_config_is_denied(tmp_path: Path) -> None:
    """Without the local file the vault rules are missing, so every shell command is denied. The
    reason names the switch in the part the hook trial shows and the missing file last; a closed
    zone rule keeps its own reason, and other calls keep their own decision."""
    d = _config(tmp_path, local=False, addition=HOOK_ON)
    vault = tmp_path / "example-vault"

    for command in ("ls results", "git status", "", f"cat {vault}/dumps/x {MARKER}"):
        denial = hook.decide(_shell(command), d)
        assert isinstance(denial, hook.Denial), command
        assert denial.reason.startswith(f"{hook.PREAMBLE}: the local config is missing")
        assert "`[hook] without_local_config = true`" in denial.reason[: rules.DETAIL_LIMIT]
        assert denial.reason.endswith(f"missing file: {d.local_file}. {hook.CLOSING}")
        assert MARKER not in denial.reason
    closed = hook.decide(_shell("dbclient -u admin"), d)
    assert closed is not None
    assert "Bash(*dbclient*)" in closed.reason
    assert hook.decide(_subagent(subagent_type="Explore"), d) is None
    assert hook.decide({"tool_name": "Read", "tool_input": {"file_path": "x"}}, d) is None


def test_declared_deployment_without_a_local_config_keeps_the_shared_rules(
    tmp_path: Path,
) -> None:
    d = _config(tmp_path, local=False, addition=WITHOUT_LOCAL)

    assert d.hook.without_local_config
    assert hook.decide(_shell("ls results"), d) is None
    assert hook.decide(_shell(f"ls {tmp_path / 'example-vault'}"), d) is None
    denial = hook.decide(_shell("dbclient -u admin"), d)
    assert denial is not None
    assert "Bash(*dbclient*)" in denial.reason


def test_local_config_variable_naming_a_missing_file_is_a_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _config(tmp_path, addition=HOOK_ON)
    monkeypatch.setenv(CONFIG_ENV, str(d.root / "deployment.toml"))
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(tmp_path / "elsewhere.local.toml"))

    code, output = _main(json.dumps(_shell("ls results")).encode())

    assert code == 0
    missing = tmp_path / "elsewhere.local.toml"
    assert _reason(output).endswith(f"missing file: {missing}. {hook.CLOSING}")


def test_process_without_a_local_config_denies_every_shell_command(tmp_path: Path) -> None:
    command = json.dumps(_shell("poetry run pytest")).encode()

    denied = _process(_config(tmp_path, local=False, addition=HOOK_ON), command, tmp_path)
    passed = _process(_config(tmp_path, local=False, addition=WITHOUT_LOCAL), command, tmp_path)

    assert (denied.returncode, denied.stderr) == (0, b"")
    assert "`[hook] without_local_config = true`" in _reason(denied.stdout.decode("ascii"))
    assert (passed.returncode, passed.stdout, passed.stderr) == (0, b"", b"")


def test_hook_trial_fails_without_a_local_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`rules --write` and `rules --check` run the hook trial: without the local config the hook
    denies the harmless command, the trial shows the switch and nothing is written; with the
    switch the trial passes."""
    interpreter = f"interpreter = {json.dumps(sys.executable)}\n"
    d = _config(tmp_path, local=False, addition=HOOK_ON + interpreter)
    _copy_hook_path(d.root)
    _environment(d, monkeypatch)
    directory = tmp_path / "settings"

    problems = rules.hook_trial(d)

    assert any(
        "harmless command" in p and "deny" in p and "without_local_config" in p for p in problems
    )
    with pytest.raises(rules.HookTrialError):
        rules.write(d, directory)
    assert not directory.exists()
    declared = _config(tmp_path, local=False, addition=WITHOUT_LOCAL + interpreter)
    assert rules.hook_trial(declared) == []


def test_warning_variant_lets_the_call_through_with_a_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`MISSING_LOCAL = WARN`: no decision, the same warning for the user and the assistant; a
    closed zone rule still denies."""
    monkeypatch.setattr(hook, "MISSING_LOCAL", hook.WARN)
    d = _config(tmp_path, local=False, addition=HOOK_ON)
    _environment(d, monkeypatch)

    caution = hook.decide(_shell(f"ls results {MARKER}"), d)
    code, output = _main(json.dumps(_shell(f"ls results {MARKER}")).encode())

    assert isinstance(caution, hook.Caution)
    assert caution.reason.startswith(f"{hook.CAUTION_PREAMBLE}: the local config is missing")
    assert "`[hook] without_local_config = true`" in caution.reason
    assert code == 0
    assert json.loads(output) == {
        "systemMessage": caution.reason,
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": caution.reason},
    }
    assert MARKER not in output
    assert output.isascii()
    assert isinstance(hook.decide(_shell("dbclient -u admin"), d), hook.Denial)
