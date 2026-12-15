"""Permission rules generator tests on synthetic configs; files are written only under `tmp_path`.

The hook process is a fake by default (`_hook_without_process`): it decides from the shell rules
of the trial config the way a hook does. The tests marked "child process" start a small hook
script written by the test.
"""

from __future__ import annotations

import importlib.machinery
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from sci_analytics import rules
from sci_analytics.deployment import (
    CONFIG_ENV,
    LOCAL_CONFIG_ENV,
    ROOT,
    Deployment,
    DeploymentError,
    Layout,
    load,
)
from sci_analytics.rules import HookRun

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL_RUN_HOOK = rules._run_hook
SHELL_PREFIX = "Bash("
DENIAL = (
    json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "closed zone",
            }
        }
    )
    + "\n"
).encode("ascii")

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
intermediate = "{intermediate}"
env_prefix = "EXAMPLE"

[masking]
min_n = 10

[closed]
file_patterns = {patterns}
secret_files = {secrets}
shell_programs = {programs}
"""

RULES_SECTION = """
[rules]
runner_module = "example_pipeline.run"
allowed_modules = ["example_report"]
"""
# Files of the modules that get allow rules: the runner and the allowed module of
# `RULES_SECTION` and the module behind the `closed` command.
MODULE_FILES = ("example_pipeline/run.py", "example_report.py", "sci_analytics/closed.py")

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

SANDBOX = "\n[sandbox]\nenabled = true\n"
HOOK = "\n[hook]\nenabled = true\n"


def _shell_rules(d: Deployment) -> list[str]:
    every = [*rules.project_rules(d)["deny"], *(rules.local_rules(d) or [])]
    return [r for r in every if r.startswith(f"{SHELL_PREFIX}*") and r.endswith(")")]


def _matching_rule(command: str, d: Deployment) -> str | None:
    """First `Bash(*...)` rule the whole command matches, `*` standing for any text."""
    for rule in _shell_rules(d):
        parts = rule[len(SHELL_PREFIX) : -1].split("*")
        if re.fullmatch(".*".join(re.escape(p) for p in parts), command, re.DOTALL):
            return rule
    return None


def _hook_without_process(command: Sequence[str], stdin: bytes, directory: Path) -> HookRun:
    """Fake hook process: the decision for the config in the trial directory."""
    d = load(directory / "deployment.toml", directory / "deployment.local.toml")
    text = json.loads(stdin)["tool_input"]["command"]
    return HookRun(0, DENIAL if _matching_rule(text, d) is not None else b"", b"")


@pytest.fixture(autouse=True)
def _hook_trial_without_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules, "_run_hook", _hook_without_process)


def _list(*items: str) -> str:
    return json.dumps(list(items))


def _config(
    tmp_path: Path,
    *,
    intermediate: str = "intermediate",
    patterns: tuple[str, ...] = ("*.xlsx", "dump_*.sql"),
    secrets: tuple[str, ...] = (".secret", "*.secret"),
    programs: tuple[str, ...] = ("dbclient",),
    with_rules: bool = True,
    local: bool = True,
    mount: Path | None = None,
    extra: tuple[Path, ...] = (),
    addition: str = "",
    modules: bool = True,
) -> Deployment:
    """Config in `tmp_path/example-repo`, with the files of `MODULE_FILES` unless `modules` is
    false; closed paths sit next to it, in `tmp_path`."""
    root = tmp_path / "example-repo"
    root.mkdir(exist_ok=True)
    if modules:
        for name in MODULE_FILES:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text("", encoding="utf-8")
    config = root / "deployment.toml"
    config.write_text(
        SHARED.format(
            intermediate=intermediate,
            patterns=_list(*patterns),
            secrets=_list(*secrets),
            programs=_list(*programs),
        )
        + (RULES_SECTION if with_rules else "")
        + addition,
        encoding="utf-8",
    )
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


# ---------------------------------------------------------------------------- project rules


def test_project_rules_have_no_absolute_paths(tmp_path: Path) -> None:
    d = _config(tmp_path)
    for entries in rules.project_rules(d).values():
        for rule in entries:
            assert not re.search(r"//(?!tmp/)", rule), rule
            assert str(tmp_path) not in rule


def test_project_rules_come_from_config(tmp_path: Path) -> None:
    deny = rules.project_rules(_config(tmp_path))["deny"]
    for expected in (
        "Read(/intermediate/**)",
        "Glob(/intermediate/**)",
        "Bash(*intermediate/*)",
        "Read(**/*.xlsx)",
        "Read(//tmp/**/dump_*.sql)",
        "Edit(**/.secret)",
        "Grep(**/*.secret)",
        "Bash(*.secret*)",
        "Bash(*dbclient*)",
        "Bash(python:*)",
        "Bash(sudo:*)",
        "Bash(*sci_analytics database*)",
        "Bash(*sci_analytics credentials set*)",
        "Bash(*sci_analytics credentials delete*)",
    ):
        assert expected in deny, expected


def test_row_level_file_types_have_edit_shell_and_sandbox_rules(tmp_path: Path) -> None:
    d = _config(tmp_path, patterns=("*.xls", "dump_*.sql"), addition=SANDBOX)
    deny = rules.project_rules(d)["deny"]
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None

    for rule in (
        "Edit(**/*.xls)",
        "Edit(//tmp/**/*.xls)",
        "Edit(**/dump_*.sql)",
        "Edit(//tmp/**/dump_*.sql)",
        *rules.file_type_shell_rules("*.xls"),
        *rules.file_type_shell_rules("dump_*.sql"),
    ):
        assert rule in deny, rule
    for path in ("./*.xls", "./**/*.xls", "./dump_*.sql", "./**/dump_*.sql"):
        assert path in sandbox["filesystem"]["denyRead"], path
    assert rules.file_type_shell_rules("*.xls") == [
        "Bash(*.xls)",
        "Bash(*.xls *)",
        "Bash(*.xls;*)",
        "Bash(*.xls&*)",
        "Bash(*.xls|*)",
        "Bash(*.xls)*)",
        'Bash(*.xls"*)',
        "Bash(*.xls'*)",
    ]
    assert rules.file_type_shell_rules("part[0-9]?.dat")[0] == "Bash(*part*.dat)"
    assert rules.file_type_shell_rules("*") == []
    for command in (
        "cat a.xls",
        "cp data/a.xls /tmp/b",
        "ls 'a.xls'",
        'head "/tmp/x y/a.xls"',
        "wc -l a.xls|head",
        "x=$(ls a.xls)",
        "cat a.xls; true",
        "cat a.xls && true",
        "gzip -c dump_2024.sql > out.gz",
        "cd /srv && cat dump_x.sql",
    ):
        assert _matching_rule(command, d) is not None, command
    for command in (
        "cat a.xlsx",
        "cat a.xlsm",
        "cp a.xls.bak b",
        "ls reports/xls/",
        "cat dump_2024.sql.gz",
        "grep -n dump_ notes.txt",
        "poetry run pytest tests/engine/test_dumps.py",
        "git log -- sci_analytics/rules.py",
    ):
        assert _matching_rule(command, d) is None, command
    # Limit: the wildcard inside a pattern spans any text, so a later `.sql` completes `dump_`.
    assert _matching_rule("grep -n dump_ notes.sql", d) is not None


def test_results_directory_is_closed_to_edits_and_sandboxed_writes(tmp_path: Path) -> None:
    """Results come from the gate in a step run: the assistant's file tools may not edit the
    results directory and sandboxed commands may not write there, while reads stay open and the
    runner keeps its sandbox exclusion."""
    d = _config(tmp_path, addition=SANDBOX)
    deny = rules.project_rules(d)["deny"]
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None

    forced = len(rules.FORCED_PUSH_DENY) + len(rules.HARD_RESET_DENY)
    assert deny[-forced:] == [*rules.FORCED_PUSH_DENY, *rules.HARD_RESET_DENY]
    assert deny[-forced - 1] == "Edit(/results/**)"
    assert [rule for rule in deny if "results" in rule] == ["Edit(/results/**)"]
    assert sandbox["filesystem"]["denyWrite"] == ["./results", "./.venv"]
    assert not [path for path in sandbox["filesystem"]["denyRead"] if "results" in path]
    assert sandbox["excludedCommands"] == ["poetry run python -m example_pipeline.run *"]
    for command in ("cat results/table.csv", "ls results", "head -n 5 results/model.json"):
        assert _matching_rule(command, d) is None, command
    description = rules.describe_rules(d)
    assert (
        "Closed to edits by the assistant's file tools, reads stay open (1): `/results/**`."
    ) in description
    assert (
        "Shell sandbox: sandboxed commands may not write to `./results`, `./.venv`; commands excluded from "
        "the sandbox may."
    ) in description
    closed = next(line for line in description if line.startswith("Closed to the assistant's"))
    assert "results" not in closed

    nested = replace(d, workspace=replace(d.workspace, results="reports/final/"))
    nested_sandbox = rules.project_sandbox(nested)
    assert rules.project_rules(nested)["deny"][-forced - 1] == "Edit(/reports/final/**)"
    assert nested_sandbox is not None
    assert nested_sandbox["filesystem"]["denyWrite"] == ["./reports/final", "./.venv"]
    assert rules.project_sandbox(_config(tmp_path)) is None
    assert rules.project_rules(_config(tmp_path))["deny"][-forced - 1] == "Edit(/results/**)"
    for results in ("/srv/results", "../results"):
        outside = replace(d, workspace=replace(d.workspace, results=results))
        with pytest.raises(DeploymentError, match="workspace.results"):
            rules.project_rules(outside)


def test_rules_write_probe_and_machine_are_denied_to_the_assistant(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=HOOK)
    deny = rules.project_rules(d)["deny"]

    for rule in (
        "Bash(*sci_analytics rules*--write*)",
        "Bash(*sci_analytics probe*)",
        "Bash(*sci_analytics machine*)",
    ):
        assert rule in deny, rule
    for command in (
        "poetry run python -m sci_analytics rules --write",
        "poetry run python -m sci_analytics rules --dir /srv/other --write",
        "cd /srv && poetry run python -m sci_analytics rules --write",
        "poetry run python -m sci_analytics probe",
        "poetry run python -m sci_analytics probe --list",
        "poetry run python -m sci_analytics machine --dry-run",
        "poetry run python -m sci_analytics machine --write-rules --global-rules decline",
    ):
        assert _matching_rule(command, d) is not None, command
    for command in (
        "poetry run python -m sci_analytics rules",
        "poetry run python -m sci_analytics rules --show",
        "poetry run python -m sci_analytics rules --check",
        "poetry run python -m sci_analytics rules --check --dir settings",
        "poetry run pytest tests/engine/test_probe.py tests/engine/test_machine.py",
        "git diff sci_analytics/rules.py sci_analytics/probe.py sci_analytics/machine.py",
    ):
        assert _matching_rule(command, d) is None, command
    assert rules.hook_trial_inputs(d) == (rules.HARMLESS_COMMANDS[0], "intermediate/")


@pytest.mark.parametrize("flag", ["--w", "--wri", "--writ"])
def test_write_mode_takes_only_the_full_flag(tmp_path: Path, flag: str) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"

    assert rules.main([flag, "--dir", str(directory)], deployment=d) == 2

    assert not directory.exists()
    assert not (d.root / ".claude").exists()


def test_config_change_changes_rules(tmp_path: Path) -> None:
    base = rules.project_rules(_config(tmp_path))
    other = rules.project_rules(
        _config(
            tmp_path,
            intermediate="staging",
            patterns=("*.csv",),
            secrets=("key.txt",),
            programs=("other",),
        )
    )
    assert base != other
    deny = other["deny"]
    assert "Read(/staging/**)" in deny
    assert "Read(//tmp/**/*.csv)" in deny
    assert "Read(**/key.txt)" in deny
    assert "Bash(*key.txt*)" in deny
    assert "Bash(*other*)" in deny
    assert "Read(/intermediate/**)" not in deny
    assert "Bash(*dbclient*)" not in deny
    assert base["allow"] == other["allow"]


def test_allow_rules_come_from_rules_section_and_layout(tmp_path: Path) -> None:
    allow = rules.project_rules(_config(tmp_path))["allow"]

    assert allow[:3] == [
        "Bash(poetry run python -m example_pipeline.run:*)",
        "Bash(poetry run python -m example_report:*)",
        "Bash(poetry run python -m sci_analytics closed)",
    ]
    assert allow[3:] == list(rules.FIXED_ALLOW)


def test_without_rules_section_there_is_no_runner_rule(tmp_path: Path) -> None:
    d = _config(tmp_path, with_rules=False, addition=SANDBOX)

    assert rules.project_rules(d)["allow"] == [
        "Bash(poetry run python -m sci_analytics closed)",
        *rules.FIXED_ALLOW,
    ]
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None and sandbox["excludedCommands"] == []


def test_allow_rules_only_for_modules_in_the_workspace(tmp_path: Path) -> None:
    """A module the config names but the workspace lacks gets no allow rule: the assistant could
    create its file and run it without a prompt. The runner keeps its sandbox exclusion."""
    from sci_analytics.__main__ import COMMANDS

    d = _config(tmp_path, modules=False, addition=SANDBOX)
    runner = "Bash(poetry run python -m example_pipeline.run:*)"
    report = "Bash(poetry run python -m example_report:*)"
    closed = "Bash(poetry run python -m sci_analytics closed)"

    assert rules.CLOSED_MODULE == COMMANDS["closed"].module
    assert rules.project_rules(d)["allow"] == list(rules.FIXED_ALLOW)
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None
    assert sandbox["excludedCommands"] == ["poetry run python -m example_pipeline.run *"]

    # Neither an empty directory nor a file next to the workspace counts.
    (d.root / "example_pipeline" / "run").mkdir(parents=True)
    (d.root / "sci_analytics").mkdir()
    (tmp_path / "example_report.py").write_text("", encoding="utf-8")
    assert rules.project_rules(d)["allow"] == list(rules.FIXED_ALLOW)

    for file, rule in (
        ("example_pipeline/run/__main__.py", runner),
        ("example_report/__init__.py", report),
        ("sci_analytics/closed.py", closed),
    ):
        (d.root / file).parent.mkdir(parents=True, exist_ok=True)
        (d.root / file).write_text("", encoding="utf-8")
        assert rule in rules.project_rules(d)["allow"], file
    assert rules.project_rules(d)["allow"] == [runner, report, closed, *rules.FIXED_ALLOW]


def test_module_file_follows_the_order_of_the_import_system(tmp_path: Path) -> None:
    """A package directory wins over a module file of the same name, and a module file over a
    directory without `__init__.py`, which `python -m` runs through its `__main__.py`; the
    interpreter's own finder agrees."""
    d = _config(tmp_path, modules=False)
    package = d.root / "example_tools"
    (package / "task").mkdir(parents=True)
    module = package / "task.py"
    init = package / "task" / "__init__.py"
    main = package / "task" / "__main__.py"
    for file in (module, main):
        file.write_text("", encoding="utf-8")

    assert rules.module_file(d, "example_tools.task") == "example_tools/task.py"
    assert rules._found_file(package, "task") == module

    init.write_text("", encoding="utf-8")
    assert rules.module_file(d, "example_tools.task") == "example_tools/task/__init__.py"
    assert rules._found_file(package, "task") == init

    for file in (module, init):
        file.unlink()
    assert rules.module_file(d, "example_tools.task") == "example_tools/task/__main__.py"


def test_bypass_permissions_mode_is_disabled_in_project_settings(tmp_path: Path) -> None:
    d = _config(tmp_path)
    permissions = rules.project_settings(d)["permissions"]

    assert permissions == {**rules.project_rules(d), "disableBypassPermissionsMode": "disable"}
    assert "disableAutoMode" not in rules.project_settings_text(d)
    assert "Permission setting `disableBypassPermissionsMode`: `disable`." in (
        rules.describe_rules(d)
    )


def test_settings_leave_auto_mode_on_and_powershell_outside_the_rules_and_the_hook() -> None:
    """Limit: the settings do not turn auto mode off, and neither the rules nor the hook matcher
    name the PowerShell tool, also with the widest matcher the generator writes."""
    d = load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")
    text = rules.project_settings_text(d)
    hooks = rules.project_hooks(d)

    assert "disableAutoMode" not in text
    assert "PowerShell" not in text
    assert hooks is not None
    assert hooks["PreToolUse"][0]["matcher"] == "Bash|Agent"


READ_BLOCK_ON = "\n[rules]\nblock_reads_outside_workspace = true\n"


def test_read_block_is_written_only_when_the_deployment_turns_it_on(tmp_path: Path) -> None:
    off = _config(tmp_path)

    assert rules.READ_BLOCK not in rules.project_settings(off)["permissions"]
    assert rules.READ_BLOCK not in rules.project_settings_text(off)
    assert not [line for line in rules.describe_rules(off) if rules.READ_BLOCK in line]

    on = _config(tmp_path, with_rules=False, addition=READ_BLOCK_ON)
    permissions = rules.project_settings(on)["permissions"]

    assert on.rules.block_reads_outside_workspace
    assert permissions == {
        **rules.project_rules(on),
        "disableBypassPermissionsMode": "disable",
        "blockReadsOutsideWorkingDirectories": True,
    }
    assert '"blockReadsOutsideWorkingDirectories": true' in rules.project_settings_text(on)
    assert (
        "Permission setting `blockReadsOutsideWorkingDirectories`: `true`. The file tools refuse "
        "reads outside the working directories. Directories and tools outside the workspace need "
        "user or managed settings."
    ) in rules.describe_rules(on)
    sandboxed = _config(tmp_path, with_rules=False, addition=READ_BLOCK_ON + SANDBOX)
    assert (
        "Permission setting `blockReadsOutsideWorkingDirectories`: `true`. The file tools refuse "
        "reads outside the working directories; sandboxed commands lose read access to the home "
        "directory. Directories and tools outside the workspace need user or managed settings."
    ) in rules.describe_rules(sandboxed)


def test_ask_covers_config_files(tmp_path: Path) -> None:
    ask = rules.project_rules(_config(tmp_path))["ask"]
    for file in (
        "/deployment.toml",
        "/deployment.local.toml",
        "/.claude/settings.local.json",
        "/scan-waivers.toml",
    ):
        assert f"Edit({file})" in ask
        assert f"Write({file})" in ask


def _edit_and_write(*files: str) -> list[str]:
    return [f"{tool}({file})" for file in files for tool in ("Edit", "Write")]


def test_ask_covers_the_engine_package_build_files_and_startup_files(tmp_path: Path) -> None:
    """One pair of ask rules covers the whole engine package, whether or not a file of it lies in
    the workspace; the build files, every `conftest.py` and the interpreter's start-up files
    always ask too. No rule names a single engine module, `.mcp.json` or agent definitions."""
    package = _edit_and_write("/sci_analytics/**")
    build = _edit_and_write("/pyproject.toml", "/poetry.lock", "**/conftest.py")
    startup = _edit_and_write("/sitecustomize.py", "/usercustomize.py", "**/*.pth")

    d = _config(tmp_path)
    ask = rules.project_rules(d)["ask"]
    assert ask[: len(rules.FIXED_ASK)] == list(rules.FIXED_ASK)
    assert ask[-len(rules.RESET_ASK) - len(package + build + startup) : -len(rules.RESET_ASK)] == [
        *package,
        *build,
        *startup,
    ]
    assert ask[-len(rules.RESET_ASK) :] == list(rules.RESET_ASK)
    assert rules.project_rules(_config(tmp_path, modules=False))["ask"] == ask

    for name in ("gate", "sentinel", "rules", "deployment", "runner", "hook", "probe", "closed"):
        (d.root / "sci_analytics" / f"{name}.py").write_text("", encoding="utf-8")
    assert rules.project_rules(d)["ask"] == ask
    assert not [rule for rule in ask if ".py)" in rule and "sci_analytics" in rule]
    for name in (".mcp.json", ".claude/agents", "example_pipeline"):
        assert not [rule for rule in ask if name in rule], name
    describe = next(line for line in rules.describe_rules(d) if "before editing files" in line)
    assert all(
        f"`{file}`" in describe
        for file in ("/sci_analytics/**", *rules.BUILD_FILES, *rules.STARTUP_FILES)
    )


def test_ask_rule_of_the_engine_package_does_not_depend_on_a_module_list() -> None:
    assert not hasattr(rules, "SAFEGUARD_MODULES")
    assert rules.ENGINE_PATH == "/sci_analytics/**"


def test_ask_rules_for_startup_files_cover_edit_and_write(tmp_path: Path) -> None:
    ask = rules.project_rules(_config(tmp_path))["ask"]
    for file in ("/sitecustomize.py", "/usercustomize.py", "**/*.pth"):
        assert f"Edit({file})" in ask
        assert f"Write({file})" in ask


def test_check_ignores_which_engine_files_exist_in_the_workspace(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    gate = d.root / "sci_analytics" / "gate.py"
    gate.write_text("", encoding="utf-8")
    rules.write(d, directory)
    assert rules.check(d, directory) == ([], [])

    gate.unlink()
    assert rules.check(d, directory) == ([], [])
    (d.root / "sci_analytics" / "rules.py").write_text("", encoding="utf-8")
    assert rules.check(d, directory) == ([], [])


def test_check_reports_a_saved_ask_list_without_the_engine_package_rules(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    saved = directory / "settings.json"
    text = saved.read_text(encoding="utf-8")
    saved.write_text(text.replace("Edit(/sci_analytics/**)", "Edit(/other/**)"), encoding="utf-8")

    problems, _ = rules.check(d, directory)
    assert "settings.json: missing in ask: Edit(/sci_analytics/**)" in problems


def _documented_pattern(rule: str) -> re.Pattern[str] | None:
    """A `Bash(...)` rule as https://code.claude.com/docs/en/permissions ("Wildcard patterns",
    read 2026-12-10) describes it: `*` is any text, `:*` at the end is the same as ` *`, and a
    trailing ` *` that is the only wildcard also matches the bare command. `None` for other tools.
    """
    if not (rule.startswith(SHELL_PREFIX) and rule.endswith(")")):
        return None
    body = rule[len(SHELL_PREFIX) : -1]
    if body.endswith(":*"):
        body = body[:-2] + " *"
    if body.endswith(" *") and body.count("*") == 1:
        return re.compile(re.escape(body[:-2]) + "(?: .*)?", re.DOTALL)
    return re.compile(".*".join(re.escape(part) for part in body.split("*")), re.DOTALL)


def _documented_decision(command: str, d: Deployment) -> str | None:
    """Class of the first project rule that matches one simple command, in the documented order
    deny, ask, allow; `None` when no rule matches and the permission mode decides.

    A model of the documented syntax, not of Claude Code: compound commands, stripped wrappers
    and the built-in read-only commands are left out.
    """
    generated = rules.project_rules(d)
    for decision in ("deny", "ask", "allow"):
        for rule in generated[decision]:
            pattern = _documented_pattern(rule)
            if pattern is not None and pattern.fullmatch(command):
                return decision
    return None


def test_git_push_and_merge_ask_and_a_forced_push_is_denied(tmp_path: Path) -> None:
    d = _config(tmp_path)
    generated = rules.project_rules(d)

    assert {
        decision: [r for r in entries if r.startswith(("Bash(git push", "Bash(git merge"))]
        for decision, entries in generated.items()
    } == {
        "allow": [],
        "deny": [
            "Bash(git push --force:*)",
            "Bash(git push -f:*)",
            *(r for r in rules.FORCED_PUSH_DENY if r.startswith("Bash(git push")),
        ],
        "ask": ["Bash(git push:*)", "Bash(git merge:*)"],
    }
    for command, decision in (
        ("git push", "ask"),
        ("git push origin main", "ask"),
        ("git push -u origin feature", "ask"),
        ("git merge", "ask"),
        ("git merge feature", "ask"),
        ("git merge --no-ff origin/main", "ask"),
        ("git push --force", "deny"),
        ("git push --force origin main", "deny"),
        ("git push -f", "deny"),
        ("git push -f origin feature", "deny"),
        # The space before the trailing wildcard is part of the rule.
        ("git merge-base main feature", None),
    ):
        assert _documented_decision(command, d) == decision, command


def test_forced_push_forms_the_deny_rules_still_miss(tmp_path: Path) -> None:
    """Forms of a forced push that still ask or meet no rule: the option hidden in a short-option
    cluster, in an alias, in the git configuration or behind `--git-dir`, which a pattern on the
    command text cannot see."""
    d = _config(tmp_path)

    for command in (
        "git push -uf origin main",
        "git push origin main:+main",
    ):
        assert _documented_decision(command, d) == "ask", command
    for command in (
        "git --git-dir=.git push --force origin main",
        "git -C ../other push origin main",
        "git pf origin main",
        "git config alias.pf 'push --force'",
        "git config push.default current",
    ):
        assert _documented_decision(command, d) is None, command


def test_forced_push_forms_are_denied(tmp_path: Path) -> None:
    d = _config(tmp_path)

    for command in (
        "git push --force-with-lease",
        "git push --force-with-lease=main:0123abc origin main",
        "git push --force-with-lease --force-if-includes origin main",
        "git push origin main --force",
        "git push origin main -f",
        "git push origin +main",
        "git push +main",
        "git push --mirror origin",
        "git push origin --mirror",
        "git -C . push --force origin main",
        "git -C . push -f",
        "git push -fu origin main",
        "git -C ../other push origin +main",
        "git -c push.default=current push --force",
        "git -c push.default=current push origin main -f",
        "git -c a=b -c c=d push --force",
    ):
        assert _documented_decision(command, d) == "deny", command


def test_ordinary_git_commands_do_not_meet_the_forced_push_deny_rules(tmp_path: Path) -> None:
    """No false denial: plain pushes ask, and a `--force` or `-f` of another command, or an
    option letter inside a branch name, stays outside the deny rules."""
    d = _config(tmp_path)

    for command, decision in (
        ("git push", "ask"),
        ("git push origin main", "ask"),
        ("git push -u origin feature", "ask"),
        ("git push origin my-feature", "ask"),
        ("git push origin feature-fix", "ask"),
        ("git push origin feature/fix-force", "ask"),
        ("git push origin HEAD:refs/heads/main", "ask"),
        ("git push --tags", "ask"),
        ("git push --set-upstream origin feature", "ask"),
        ("git checkout --force main", None),
        ("git checkout -f main", None),
        ("git add --force .gitignore", None),
        ("git add -f out/x.json", None),
        ("git clean -n", None),
        ("git clean -fd", None),
        ("git branch -f feature main", None),
        ("git commit -m 'document the push --force rule'", None),
        ("git log --oneline -5", "allow"),
        ("git diff --stat", "allow"),
        ("git status", "allow"),
    ):
        assert _documented_decision(command, d) == decision, command


def test_installing_and_locking_dependencies_ask(tmp_path: Path) -> None:
    """`poetry install` and `poetry lock` ask, like `poetry add` and `poetry update`; the tests,
    `poetry show` and read-only git stay on the allow list. A form with an option before the
    command word, `poetry self add` and `pip` through `poetry run` meet no rule: the mode decides."""
    d = _config(tmp_path)
    generated = rules.project_rules(d)

    for rule in (
        "Bash(poetry install:*)",
        "Bash(poetry lock:*)",
        "Bash(poetry sync:*)",
        "Bash(poetry remove:*)",
    ):
        assert rule in generated["ask"], rule
        assert rule not in generated["allow"], rule
    for command, decision in (
        ("poetry install", "ask"),
        ("poetry install --no-root", "ask"),
        ("poetry lock", "ask"),
        ("poetry lock --regenerate", "ask"),
        ("poetry add requests", "ask"),
        ("poetry update", "ask"),
        ("poetry show", "allow"),
        ("poetry show --tree", "allow"),
        ("poetry run pytest tests/engine", "allow"),
        ("git diff", "allow"),
        ("git log -p", "allow"),
        ("git show HEAD", "allow"),
        # Limits of the prefix rules.
        ("poetry -C . install", None),
        ("poetry --directory . lock", None),
        ("poetry sync", "ask"),
        ("poetry sync --no-root", "ask"),
        ("poetry remove requests", "ask"),
        ("poetry self add some-plugin", None),
        ("poetry run pip install requests", None),
    ):
        assert _documented_decision(command, d) == decision, command
    asked = next(line for line in rules.describe_rules(d) if "before commands" in line)
    assert "`poetry install`" in asked and "`poetry lock`" in asked


def test_git_show_log_and_diff_run_without_asking() -> None:
    """Limit: read-only git sits on the allow list, so `git show`, `git log` and `git diff` print
    anything that ever entered the object store without a prompt."""
    d = load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")
    allow = rules.project_rules(d)["allow"]

    for rule in (
        "Bash(git show:*)",
        "Bash(git log:*)",
        "Bash(git diff:*)",
    ):
        assert rule in allow, rule


def test_names_written_into_settings_come_from_the_layout(tmp_path: Path) -> None:
    layout = Layout(
        cli="site_tool",
        closed="sealed",
        database="dbase",
        credentials="keys",
        set="put",
        delete="drop",
        rules="regen",
        probe="trial",
        machine="setup",
        hook_file="tools/guard.py",
        config_file="site.toml",
        local_config_file="site.local.toml",
        scan_waivers="waivers.toml",
    )
    d = replace(_config(tmp_path, addition=HOOK + SANDBOX), layout=layout)
    settings = rules.project_settings(d)
    permissions = settings["permissions"]

    assert "Bash(poetry run python -m site_tool sealed)" in permissions["allow"]
    for rule in (
        "Bash(*site_tool dbase*)",
        "Bash(*site_tool keys put*)",
        "Bash(*site_tool keys drop*)",
        "Bash(*site_tool regen*--write*)",
        "Bash(*site_tool trial*)",
        "Bash(*site_tool setup*)",
    ):
        assert rule in permissions["deny"]
    for file in ("/site.toml", "/site.local.toml", "/waivers.toml", "/tools/guard.py"):
        assert f"Edit({file})" in permissions["ask"]
    hook = settings["hooks"]["PreToolUse"][0]["hooks"][0]
    assert hook["args"] == ["-I", "${CLAUDE_PROJECT_DIR}/tools/guard.py"]
    assert rules.hook_command(d)[-1] == str(d.root.absolute() / "tools" / "guard.py")
    # The engine package is the one fixed engine name; the rest comes from the layout.
    assert rules.project_settings_text(d).count("sci_analytics") == 2  # Edit and Write


def test_format_and_order_are_deterministic(tmp_path: Path) -> None:
    d = _config(tmp_path, secrets=(".secret", ".secret", "*.secret"))
    text = rules.project_settings_text(d)
    assert text == rules.project_settings_text(d)
    assert text.endswith("}\n")
    assert text.startswith('{\n  "$schema"')
    data = json.loads(text)
    for entries in data["permissions"].values():
        assert len(entries) == len(set(entries))
    assert text == json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def test_fixture_config_gives_every_part_of_the_settings() -> None:
    d = load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")
    settings = rules.project_settings(d)

    assert list(settings) == ["$schema", "permissions", "env", "sandbox", "hooks"]
    assert settings["sandbox"]["failIfUnavailable"] is True
    assert settings["sandbox"]["excludedCommands"] == [
        "poetry run python -m example_pipeline.run *"
    ]
    group = settings["hooks"]["PreToolUse"][0]
    assert group["matcher"] == "Bash|Agent"
    assert group["hooks"][0]["command"] == "python3.12"
    assert "Bash(*dbclient*)" in settings["permissions"]["deny"]
    assert "Bash(*containerctl*)" in settings["permissions"]["deny"]
    assert str(FIXTURES) not in rules.project_settings_text(d)
    local = rules.local_rules(d)
    assert local is not None
    assert "Read(//srv/example-vault/**)" in local
    assert "Bash(*/srv/example-other/raw*)" in local
    assert rules.local_sandbox(d) == [
        "/srv/example-vault",
        "/srv/example-old-data",
        "/srv/example-other/raw",
    ]


# ------------------------------------------------------------------------------ local rules


def test_no_local_config(tmp_path: Path) -> None:
    assert rules.local_rules(_config(tmp_path, local=False)) is None


def test_local_rules_files_and_shell(tmp_path: Path) -> None:
    mount = tmp_path / "example-vault"
    foreign = tmp_path / "other" / "raw-data"
    deny = rules.local_rules(_config(tmp_path, mount=mount, extra=(foreign,)))
    assert deny is not None
    for path in (mount, foreign):
        for tool in ("Read", "Edit", "Write", "Glob", "Grep"):
            assert f"{tool}(/{path}/**)" in deny
        assert f"Bash(*{path}*)" in deny
    assert "Bash(*raw-data*)" in deny
    assert "Bash(*example-repo/intermediate*)" in deny
    assert len(deny) == len(set(deny))


def test_path_that_is_a_prefix_gets_delimiters(tmp_path: Path) -> None:
    # A path that is a prefix of the repo name and of the vault name.
    prefix = tmp_path / "example"
    deny = rules.local_rules(_config(tmp_path, mount=tmp_path / "example-vault", extra=(prefix,)))
    assert deny is not None
    assert f"Bash(*{prefix}*)" not in deny
    for end in ("/*", "", " *", ";*", "&*", "|*", '"*', "'*"):
        assert f"Bash(*{prefix}{end})" in deny
    # The vault is a prefix of nothing: a general rule.
    assert f"Bash(*{tmp_path / 'example-vault'}*)" in deny
    # The last segment `example` occurs in the repo name, so it gets no `*example*` rule.
    assert "Bash(*example*)" not in deny
    # The rule on the repo path under the intermediate directory stays.
    assert "Bash(*example-repo/intermediate*)" in deny


def test_closed_path_covering_the_project_is_an_error(tmp_path: Path) -> None:
    d = _config(tmp_path, mount=tmp_path)
    with pytest.raises(DeploymentError, match="covers the workspace"):
        rules.local_rules(d)


def test_absolute_intermediate_directory_is_an_error(tmp_path: Path) -> None:
    d = _config(tmp_path, intermediate="/srv/example")
    with pytest.raises(DeploymentError, match="workspace.intermediate"):
        rules.project_rules(d)


def test_closed_list_needs_the_local_config(tmp_path: Path) -> None:
    with pytest.raises(DeploymentError, match="Local deployment config"):
        rules.closed_list(_config(tmp_path, local=False))

    mount = tmp_path / "example-vault"
    foreign = tmp_path / "other" / "raw-data"
    d = _config(tmp_path, mount=mount, extra=(foreign, mount))

    assert rules.closed_list(d) == [
        str(mount),
        str(foreign),
        "intermediate",
        ".secret",
        "*.secret",
        "*.xlsx",
        "dump_*.sql",
    ]


# ---------------------------------------------------------------------------------- merging


def test_merge_keeps_foreign_entries_and_is_idempotent() -> None:
    existing: dict[str, Any] = {
        "model": "x",
        "permissions": {"allow": ["Bash(ls:*)"], "deny": ["Read(//foreign/**)"]},
        "env": {"A": "1"},
    }
    merged, added = rules.merge_local(existing, ["Read(//a/**)", "Read(//foreign/**)"])
    assert added == ["Read(//a/**)"]
    assert merged["model"] == "x"
    assert merged["env"] == {"A": "1"}
    assert merged["permissions"]["allow"] == ["Bash(ls:*)"]
    assert merged["permissions"]["deny"] == ["Read(//foreign/**)", "Read(//a/**)"]
    assert existing["permissions"]["deny"] == ["Read(//foreign/**)"]
    again, added_again = rules.merge_local(merged, ["Read(//a/**)", "Read(//foreign/**)"])
    assert added_again == []
    assert again == merged
    empty, every = rules.merge_local({}, ["Read(//a/**)"])
    assert empty == {"permissions": {"deny": ["Read(//a/**)"]}}
    assert every == ["Read(//a/**)"]


def test_merge_rejects_wrong_shape() -> None:
    with pytest.raises(rules.SettingsError):
        rules.merge_local({"permissions": {"deny": "text"}}, ["x"])
    with pytest.raises(rules.SettingsError):
        rules.merge_local({"permissions": []}, ["x"])


def test_merge_sandbox_keeps_foreign_entries_and_is_idempotent() -> None:
    existing: dict[str, Any] = {
        "permissions": {"deny": ["Read(//foreign/**)"]},
        "sandbox": {
            "network": {"allowedDomains": ["example.org"]},
            "filesystem": {"denyRead": ["/foreign"], "allowWrite": ["/tmp/x"]},
        },
    }
    merged, added = rules.merge_sandbox(existing, ["/a", "/foreign", "/a"])
    assert added == ["/a"]
    assert merged["sandbox"]["filesystem"]["denyRead"] == ["/foreign", "/a"]
    assert merged["sandbox"]["filesystem"]["allowWrite"] == ["/tmp/x"]
    assert merged["sandbox"]["network"] == {"allowedDomains": ["example.org"]}
    assert merged["permissions"] == {"deny": ["Read(//foreign/**)"]}
    assert existing["sandbox"]["filesystem"]["denyRead"] == ["/foreign"]
    again, added_again = rules.merge_sandbox(merged, ["/a"])
    assert added_again == []
    assert again == merged
    empty, every = rules.merge_sandbox({}, ["/a"])
    assert empty == {"sandbox": {"filesystem": {"denyRead": ["/a"]}}}
    assert every == ["/a"]


@pytest.mark.parametrize(
    "data",
    [
        {"sandbox": []},
        {"sandbox": {"filesystem": "text"}},
        {"sandbox": {"filesystem": {"denyRead": "text"}}},
        {"sandbox": {"filesystem": {"denyRead": [1]}}},
    ],
)
def test_merge_sandbox_rejects_wrong_shape(data: dict[str, object]) -> None:
    with pytest.raises(rules.SettingsError):
        rules.merge_sandbox(data, ["/a"])


# ------------------------------------------------------------------------- write and check


def test_write_and_check(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    directory.mkdir()
    local = directory / "settings.local.json"
    local.write_text(
        json.dumps({"permissions": {"allow": ["Bash(ls:*)"], "deny": ["Read(//foreign/**)"]}}),
        encoding="utf-8",
    )
    problems, _ = rules.check(d, directory)
    assert any("file missing" in p for p in problems)
    assert any("missing in deny" in p for p in problems)

    rules.write(d, directory)
    assert rules.check(d, directory) == ([], [])
    saved = json.loads(local.read_text(encoding="utf-8"))
    assert saved["permissions"]["allow"] == ["Bash(ls:*)"]
    assert saved["permissions"]["deny"][0] == "Read(//foreign/**)"
    assert (directory / "settings.json").read_text(encoding="utf-8") == (
        rules.project_settings_text(d)
    )
    before = local.read_bytes()
    rules.write(d, directory)
    assert local.read_bytes() == before
    assert sorted(p.name for p in directory.iterdir()) == ["settings.json", "settings.local.json"]


def test_check_finds_missing_and_extra(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    file = directory / "settings.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    removed = data["permissions"]["deny"].pop(0)
    data["permissions"]["allow"].append("Bash(curl:*)")
    file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    problems, _ = rules.check(d, directory)
    assert f"settings.json: missing in deny: {removed}" in problems
    assert "settings.json: extra in allow: Bash(curl:*)" in problems

    local = directory / "settings.local.json"
    local_data = json.loads(local.read_text(encoding="utf-8"))
    local_data["permissions"]["deny"].pop()
    local.write_text(json.dumps(local_data), encoding="utf-8")
    problems, _ = rules.check(d, directory)
    assert any(p.startswith("settings.local.json: missing in deny") for p in problems)


def test_check_does_not_report_additions_in_the_local_file(tmp_path: Path) -> None:
    """Limit: `check` reports rules missing from the local file, not additions, so an allow rule,
    a permission mode and a sandbox exception added there pass. The one addition it reports is
    open Unix sockets (`test_check_reports_unix_sockets_opened_in_the_local_file`)."""
    d = load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")
    local = rules.local_rules(d)
    paths = rules.local_sandbox(d)
    assert local is not None
    assert paths is not None
    merged, _ = rules.merge_local({}, local)
    merged, _ = rules.merge_sandbox(merged, paths)
    merged["permissions"]["allow"] = ["Bash"]
    merged["permissions"]["defaultMode"] = "bypassPermissions"
    merged["sandbox"]["allowUnsandboxedCommands"] = True
    settings = tmp_path / "settings"
    settings.mkdir()
    (settings / rules.PROJECT_SETTINGS).write_text(rules.project_settings_text(d), encoding="utf-8")
    (settings / rules.LOCAL_SETTINGS).write_text(rules.to_json(merged), encoding="utf-8")

    assert rules.check(d, settings) == ([], [])


def test_check_reports_an_allow_rule_whose_module_left_or_came(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    module = d.root / "sci_analytics" / "closed.py"
    closed = "Bash(poetry run python -m sci_analytics closed)"
    rules.write(d, directory)

    module.unlink()
    assert rules.check(d, directory)[0] == [f"settings.json: extra in allow: {closed}"]

    rules.write(d, directory)
    module.write_text("", encoding="utf-8")
    assert rules.check(d, directory)[0] == [f"settings.json: missing in allow: {closed}"]


@pytest.mark.parametrize(
    ("saved", "shown"), [(None, "null"), ("enable", '"enable"'), (["disable"], '["disable"]')]
)
def test_check_reports_a_mode_switch_that_differs(
    tmp_path: Path, saved: object, shown: str
) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    file = directory / "settings.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    if saved is None:
        del data["permissions"]["disableBypassPermissionsMode"]
    else:
        data["permissions"]["disableBypassPermissionsMode"] = saved
    file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    problems, _ = rules.check(d, directory)

    assert problems == [
        f'settings.json: permissions.disableBypassPermissionsMode is {shown}, generated "disable"'
    ]


def test_check_reports_a_read_block_that_differs(tmp_path: Path) -> None:
    on = _config(tmp_path, with_rules=False, addition=READ_BLOCK_ON)
    directory = tmp_path / "settings"
    rules.write(on, directory)
    file = directory / "settings.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    generated = "generated true"

    for saved, shown in ((None, "null"), (False, "false")):
        if saved is None:
            del data["permissions"][rules.READ_BLOCK]
        else:
            data["permissions"][rules.READ_BLOCK] = saved
        file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        assert rules.check(on, directory)[0] == [
            f"settings.json: permissions.{rules.READ_BLOCK} is {shown}, {generated}"
        ]

    # Saved while the switch is off: the comparison of keys misses it, the byte comparison not.
    rules.write(on, directory)
    off = _config(tmp_path, with_rules=False)
    same = "settings.json: the same rules, but the content differs in bytes (order, format or "
    assert rules.check(off, directory)[0] == [same + "other keys)"]


def test_check_same_rules_other_format(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    file = directory / "settings.json"
    file.write_text(file.read_text(encoding="utf-8").rstrip("\n"), encoding="utf-8")
    problems, _ = rules.check(d, directory)
    assert len(problems) == 1
    assert "the same rules, but the content differs in bytes" in problems[0]


def test_without_local_config_checks_and_writes_the_project_part(tmp_path: Path) -> None:
    d = _config(tmp_path, local=False)
    directory = tmp_path / "settings"
    description = rules.write(d, directory)
    assert any("No local config" in line for line in description)
    assert not (directory / "settings.local.json").exists()
    problems, notes = rules.check(d, directory)
    assert problems == []
    assert notes and "only the project part" in notes[0]


def test_check_notes_a_missing_local_config_without_changing_the_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A git worktree has no copy of the local config, which stays outside git: the note names
    the variable that points to the file of the main checkout. The note alone changes no exit
    code; with the hook on, the hook trial is what fails."""
    monkeypatch.delenv(LOCAL_CONFIG_ENV, raising=False)
    d = _config(tmp_path, local=False)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    checked = (
        f"No local config ({d.local_file}): only the project part was checked, not "
        "settings.local.json."
    )

    note = (
        f"{checked} `{LOCAL_CONFIG_ENV}` is not set; a git worktree has no copy of the file, so "
        "point the variable to the file of the main checkout."
    )
    assert rules.check(d, directory) == ([], [note])
    other = rules.check(d, directory, local_config_variable="EXAMPLE_LOCAL_CONFIG")[1]
    assert "`EXAMPLE_LOCAL_CONFIG` is not set" in other[0]

    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(d.local_file))
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 0
    output = capsys.readouterr().out
    assert f"{checked} `{LOCAL_CONFIG_ENV}` is set;" in output
    assert "Settings match the deployment config." in output


def test_check_note_of_a_deployment_declared_without_a_local_config(tmp_path: Path) -> None:
    d = _config(
        tmp_path, local=False, addition="\n[hook]\nenabled = true\nwithout_local_config = true\n"
    )
    directory = tmp_path / "settings"
    rules.write(d, directory)

    problems, [note] = rules.check(d, directory)

    assert problems == []
    assert note.endswith(
        "The shared config declares a deployment without one (`[hook] without_local_config`)."
    )
    assert LOCAL_CONFIG_ENV not in note


def test_write_creates_a_missing_results_directory(tmp_path: Path) -> None:
    """Per one passage of the documentation a `denyWrite` entry for a path that does not exist has
    no effect, so `write` creates the results directory; an existing one stays as it is."""
    d = _config(tmp_path, addition=SANDBOX)
    directory = tmp_path / "settings"
    assert not d.results_dir.exists()

    description = rules.write(d, directory)

    assert d.results_dir.is_dir()
    assert f"Results directory {d.results_dir}: created." in description
    (d.results_dir / "kept.txt").write_text("", encoding="utf-8")
    again = rules.write(d, directory)
    assert not any(line.startswith("Results directory") for line in again)
    assert [p.name for p in d.results_dir.iterdir()] == ["kept.txt"]


def test_write_refuses_a_results_path_that_is_not_a_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A 0-byte file at the results path, like a placeholder of the sandbox left by a killed
    session: no settings file is written and the file stays."""
    d = _config(tmp_path, addition=SANDBOX)
    d.results_dir.write_bytes(b"")
    directory = tmp_path / "settings"

    with pytest.raises(rules.SettingsError, match="placeholder"):
        rules.write(d, directory)
    assert rules.main(["--write", "--dir", str(directory)], deployment=d) == 1

    assert capsys.readouterr().err.startswith(f"Error: Results directory {d.results_dir} ")
    assert not directory.exists()
    assert d.results_dir.is_file()


def test_write_goes_local_first_then_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []
    real = rules.write_atomic

    def recording(file: Path, text: str) -> None:
        order.append(file.name)
        real(file, text)

    monkeypatch.setattr(rules, "write_atomic", recording)
    rules.write(_config(tmp_path), tmp_path / "settings")
    assert order == ["settings.local.json", "settings.json"]


def test_broken_local_file_is_not_overwritten(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    directory.mkdir()
    (directory / "settings.local.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(rules.SettingsError):
        rules.write(d, directory)
    assert (directory / "settings.local.json").read_text(encoding="utf-8") == "{not json"
    assert not (directory / "settings.json").exists()
    assert not d.results_dir.exists()


# ------------------------------------------------------------------------------------ main


def _environment(d: Deployment, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(d.root / "deployment.toml"))
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(d.local_file))


def test_main_show_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _config(tmp_path)
    _environment(d, monkeypatch)
    directory = tmp_path / "settings"
    assert rules.main(["--dir", str(directory)]) == 0
    assert rules.main(["--show", "--dir", str(directory)]) == 0
    output = capsys.readouterr().out
    assert "Read(/intermediate/**)" in output
    assert "permissions.deny" in output
    assert not directory.exists()
    assert not (d.root / ".claude").exists()


def test_main_write_and_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 1
    assert rules.main(["--write", "--dir", str(directory)], deployment=d) == 0
    capsys.readouterr()
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 0
    assert "Settings match the deployment config." in capsys.readouterr().out
    (directory / "settings.json").write_text("{}\n", encoding="utf-8")
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 1


def test_main_default_directory_is_in_the_workspace(tmp_path: Path) -> None:
    d = _config(tmp_path)

    assert rules.main(["--write"], deployment=d) == 0

    assert (d.root / ".claude" / "settings.json").is_file()


def test_main_bad_options(tmp_path: Path) -> None:
    d = _config(tmp_path)
    assert rules.main(["--write", "--check"], deployment=d) == 2
    assert rules.main(["--unknown"], deployment=d) == 2


def test_main_config_error_exits_with_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "missing.toml"))

    assert rules.main([]) == 1
    assert capsys.readouterr().err.startswith("Error: ")


# ------------------------------------------------------------------------ second line


def test_second_line_off_does_not_change_the_output(tmp_path: Path) -> None:
    without = _config(tmp_path)
    text = rules.project_settings_text(without)
    assert list(rules.project_settings(without)) == ["$schema", "permissions", "env"]
    assert rules.project_sandbox(without) is None
    assert rules.local_sandbox(without) is None
    assert rules.project_hooks(without) is None

    off = _config(
        tmp_path,
        addition=(
            "\n[sandbox]\nenabled = false\nrequired = true\n"
            '\n[hook]\nenabled = false\nrequire_subagent_model = ["*"]\n'
        ),
    )
    assert rules.project_settings_text(off) == text
    assert rules.local_sandbox(off) is None
    assert rules.local_rules(off) == rules.local_rules(without)


def test_sandbox_in_project_settings(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=SANDBOX)
    settings = rules.project_settings(d)
    assert list(settings) == ["$schema", "permissions", "env", "sandbox"]
    assert settings["sandbox"] == {
        "enabled": True,
        "failIfUnavailable": False,
        "allowUnsandboxedCommands": False,
        "autoAllowBashIfSandboxed": False,
        "excludedCommands": ["poetry run python -m example_pipeline.run *"],
        "filesystem": {
            "denyRead": [
                "./intermediate",
                "./.secret",
                "./**/.secret",
                "./*.secret",
                "./**/*.secret",
                "./*.xlsx",
                "./**/*.xlsx",
                "./dump_*.sql",
                "./**/dump_*.sql",
            ],
            "denyWrite": ["./results", "./.venv"],
        },
        "credentials": {
            "envVars": [
                {"name": "EXAMPLE_DB_ROOT_PASSWORD", "mode": "deny"},
                {"name": "EXAMPLE_PSEUDO_KEY", "mode": "deny"},
            ]
        },
        "network": {"allowAllUnixSockets": False},
    }
    assert settings["permissions"] == rules.project_permissions(_config(tmp_path))
    # The project part carries no path of this machine.
    text = rules.project_settings_text(d)
    assert str(tmp_path) not in text
    for entry in settings["sandbox"]["filesystem"]["denyRead"]:
        assert entry.startswith("./")


def test_sandbox_unsets_the_secret_variables_for_shell_commands(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=SANDBOX + '\n[credentials]\nroles = ["load", "an"]\n')
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None

    assert sandbox["credentials"] == {
        "envVars": [
            {"name": name, "mode": "deny"}
            for name in (
                "EXAMPLE_DB_LOAD_USER",
                "EXAMPLE_DB_LOAD_PASSWORD",
                "EXAMPLE_DB_AN_USER",
                "EXAMPLE_DB_AN_PASSWORD",
                "EXAMPLE_DB_ROOT_PASSWORD",
                "EXAMPLE_PSEUDO_KEY",
            )
        ]
    }
    assert sandbox["excludedCommands"] == ["poetry run python -m example_pipeline.run *"]
    assert rules.project_sandbox(_config(tmp_path)) is None


def test_sandbox_keeps_unix_sockets_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The settings pin `allowAllUnixSockets` to `false`; `rules --check` adds a note on the
    seccomp filter while the sandbox is on and keeps its exit code."""
    d = _config(tmp_path, addition=SANDBOX)
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None
    directory = tmp_path / "settings"

    assert sandbox["network"] == {"allowAllUnixSockets": False}
    assert '"allowAllUnixSockets": false' in rules.project_settings_text(d)
    assert (
        "Shell sandbox: `allowAllUnixSockets` is `false`; the sandbox blocks Unix sockets "
        "with its seccomp filter."
    ) in rules.describe_rules(d)

    rules.write(d, directory)
    assert rules.check(d, directory) == ([], [])
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 0
    output = capsys.readouterr().out
    assert rules.UNIX_SOCKET_NOTE in output
    assert "grep Seccomp /proc/self/status" in rules.UNIX_SOCKET_NOTE
    assert "npm" not in rules.UNIX_SOCKET_NOTE and "Dependencies" not in rules.UNIX_SOCKET_NOTE
    assert "Settings match the deployment config." in output

    off = _config(tmp_path)
    rules.write(off, directory)
    assert rules.main(["--check", "--dir", str(directory)], deployment=off) == 0
    output = capsys.readouterr().out
    assert rules.UNIX_SOCKET_NOTE not in output
    assert "allowAllUnixSockets" not in rules.project_settings_text(off)
    assert not [line for line in rules.describe_rules(off) if "allowAllUnixSockets" in line]


def test_check_reports_unix_sockets_opened_in_the_local_file(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=SANDBOX)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    local = directory / "settings.local.json"
    saved = json.loads(local.read_text(encoding="utf-8"))
    opened = (
        "settings.local.json: sandbox.network.allowAllUnixSockets is true, above the generated "
        "false; sandboxed commands can connect to every Unix socket"
    )

    for value, problems in ((True, [opened]), (False, []), ("true", [])):
        saved["sandbox"]["network"] = {"allowAllUnixSockets": value}
        local.write_text(json.dumps(saved), encoding="utf-8")
        assert rules.check(d, directory) == (problems, []), value
        assert rules.main(["--check", "--dir", str(directory)], deployment=d) == (
            1 if problems else 0
        )

    saved["sandbox"]["network"] = {"allowAllUnixSockets": True}
    local.write_text(json.dumps(saved), encoding="utf-8")
    off = _config(tmp_path)
    rules.write(off, directory)
    assert rules.check(off, directory) == ([], [])


def _excluded_by(command: str, entries: Sequence[str]) -> list[str]:
    """`excludedCommands` entries that match one command, read generously: shell rule syntax,
    `*` is any text and a trailing ` *` also matches the bare command."""
    return [
        entry
        for entry in entries
        if re.fullmatch(".*".join(re.escape(p) for p in entry.split("*")), command, re.DOTALL)
        or (entry.endswith(" *") and command == entry[:-2])
    ]


def test_pytest_and_allowed_modules_stay_inside_the_sandbox(tmp_path: Path) -> None:
    settings = rules.project_settings(_config(tmp_path, addition=SANDBOX))
    excluded = settings["sandbox"]["excludedCommands"]
    pytest_forms = [
        rule.removeprefix(SHELL_PREFIX).removesuffix(":*)")
        for rule in settings["permissions"]["allow"]
        if "pytest" in rule
    ]

    assert pytest_forms == ["poetry run pytest"]
    assert _excluded_by("poetry run python -m example_pipeline.run", excluded) == excluded
    assert _excluded_by("poetry run python -m example_pipeline.run step", excluded) == excluded
    for command in (
        *pytest_forms,
        *(f"{form} tests/test_write.py -k vault" for form in pytest_forms),
        "poetry run python -m pytest tests",
        "pytest tests",
        "timeout 60 poetry run pytest",
        "poetry run python -m example_report build",
        "poetry run python -m example_pipeline.run_tests",
    ):
        assert _excluded_by(command, excluded) == [], command
    assert settings["sandbox"]["allowUnsandboxedCommands"] is False


def test_sandbox_required_and_directory_from_config(tmp_path: Path) -> None:
    d = _config(
        tmp_path,
        intermediate="staging",
        secrets=("key.txt",),
        patterns=("*.csv",),
        addition="\n[sandbox]\nenabled = true\nrequired = true\n",
    )
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None
    assert sandbox["failIfUnavailable"] is True
    assert sandbox["allowUnsandboxedCommands"] is False
    assert sandbox["filesystem"]["denyRead"] == [
        "./staging",
        "./key.txt",
        "./**/key.txt",
        "./*.csv",
        "./**/*.csv",
    ]


def test_local_sandbox_has_absolute_paths(tmp_path: Path) -> None:
    mount = tmp_path / "example-vault"
    foreign = tmp_path / "other" / "raw-data"
    d = _config(tmp_path, mount=mount, extra=(foreign, mount), addition=SANDBOX)
    assert rules.local_sandbox(d) == [str(mount), str(foreign)]
    for entry in rules.local_sandbox(d) or []:
        assert Path(entry).is_absolute()


def test_local_sandbox_without_local_config(tmp_path: Path) -> None:
    d = _config(tmp_path, local=False, addition=SANDBOX)
    assert rules.local_sandbox(d) is None
    assert rules.project_sandbox(d) is not None


def test_local_sandbox_rejects_a_path_covering_the_project(tmp_path: Path) -> None:
    d = _config(tmp_path, mount=tmp_path, addition=SANDBOX)
    with pytest.raises(DeploymentError, match="covers the workspace"):
        rules.local_sandbox(d)


def test_hook_in_project_settings(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=HOOK)
    settings = rules.project_settings(d)
    assert list(settings) == ["$schema", "permissions", "env", "hooks"]
    assert settings["hooks"] == {
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": "python3",
                        "args": ["-I", "${CLAUDE_PROJECT_DIR}/sci_analytics/hook.py"],
                        "timeout": 30,
                        "onFailure": "block",
                    }
                ],
            }
        ]
    }
    assert str(tmp_path) not in rules.project_settings_text(d)
    ask = settings["permissions"]["ask"]
    assert "Edit(/sci_analytics/hook.py)" in ask
    assert "Write(/sci_analytics/hook.py)" in ask
    without = rules.project_rules(_config(tmp_path))
    assert "Edit(/sci_analytics/hook.py)" not in without["ask"]
    assert settings["permissions"]["deny"] == without["deny"]
    assert settings["permissions"]["allow"] == without["allow"]


def test_hook_file_of_the_default_layout_exists() -> None:
    assert (ROOT / Layout().hook_file).is_file()


def test_hook_with_subagent_model_and_interpreter(tmp_path: Path) -> None:
    d = _config(
        tmp_path,
        addition='\n[hook]\nenabled = true\ninterpreter = "py"\nrequire_subagent_model = ["*"]\n',
    )
    hooks = rules.project_hooks(d)
    assert hooks is not None
    group = hooks["PreToolUse"][0]
    assert group["matcher"] == "Bash|Agent"
    assert group["hooks"][0]["command"] == "py"


def test_both_second_line_parts_together(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=SANDBOX + HOOK)
    assert list(rules.project_settings(d)) == ["$schema", "permissions", "env", "sandbox", "hooks"]


def test_write_and_check_with_second_line(tmp_path: Path) -> None:
    mount = tmp_path / "example-vault"
    d = _config(tmp_path, mount=mount, addition=SANDBOX + HOOK)
    directory = tmp_path / "settings"
    directory.mkdir()
    local = directory / "settings.local.json"
    local.write_text(
        json.dumps({"sandbox": {"filesystem": {"denyRead": ["/foreign"]}}}), encoding="utf-8"
    )

    description = rules.write(d, directory)
    assert any("sandbox.filesystem.denyRead" in line for line in description)
    assert rules.check(d, directory) == ([], [])
    saved = json.loads(local.read_text(encoding="utf-8"))
    assert saved["sandbox"]["filesystem"]["denyRead"] == ["/foreign", str(mount)]
    assert "enabled" not in saved["sandbox"]
    project = json.loads((directory / "settings.json").read_text(encoding="utf-8"))
    assert project["sandbox"]["enabled"] is True
    assert "PreToolUse" in project["hooks"]

    before = local.read_bytes()
    rules.write(d, directory)
    assert local.read_bytes() == before

    saved["sandbox"]["filesystem"]["denyRead"].remove(str(mount))
    local.write_text(json.dumps(saved), encoding="utf-8")
    problems, _ = rules.check(d, directory)
    assert problems == [f"settings.local.json: missing in sandbox.filesystem.denyRead: {mount}"]


def test_write_without_sandbox_does_not_touch_the_sandbox_key(tmp_path: Path) -> None:
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    saved = json.loads((directory / "settings.local.json").read_text(encoding="utf-8"))
    assert "sandbox" not in saved
    assert "sandbox" not in json.loads((directory / "settings.json").read_text(encoding="utf-8"))


def test_check_finds_differences_in_the_second_line(tmp_path: Path) -> None:
    d = _config(tmp_path, addition=SANDBOX + HOOK)
    directory = tmp_path / "settings"
    rules.write(d, directory)
    file = directory / "settings.json"
    data = json.loads(file.read_text(encoding="utf-8"))
    data["sandbox"]["allowUnsandboxedCommands"] = True
    del data["hooks"]
    file.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    problems, _ = rules.check(d, directory)
    assert problems == [
        "settings.json: key sandbox differs from the generated one",
        "settings.json: key hooks differs from the generated one",
    ]

    # Saved settings with the second line, config already without it: a difference too.
    rules.write(d, directory)
    problems, _ = rules.check(_config(tmp_path), directory)
    assert "settings.json: key sandbox differs from the generated one" in problems
    assert "settings.json: key hooks differs from the generated one" in problems
    assert any("extra in ask: Edit(/sci_analytics/hook.py)" in p for p in problems)


def test_main_show_with_sandbox(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _config(tmp_path, addition=SANDBOX)
    assert rules.main(["--show", "--dir", str(tmp_path / "settings")], deployment=d) == 0
    output = capsys.readouterr().out
    assert "settings.local.json: sandbox.filesystem.denyRead" in output
    assert '"excludedCommands"' in output
    assert not (tmp_path / "settings").exists()


def test_describe_rules_counts_what_the_generator_writes(tmp_path: Path) -> None:
    d = _config(tmp_path, extra=(tmp_path / "other" / "raw-data",), addition=SANDBOX + HOOK)
    description = rules.describe_rules(d)
    settings = rules.project_settings(d)
    local = rules.local_rules(d)
    assert local is not None

    allowed = len(settings["permissions"]["allow"])
    assert f"{allowed} kinds of commands from the allow list pass without asking." in description
    assert (
        "Shell sandbox: on, 9 project paths without read access; environment variables removed "
        "from sandboxed commands (2): `EXAMPLE_DB_ROOT_PASSWORD`, `EXAMPLE_PSEUDO_KEY`."
    ) in description
    assert (
        "The assistant's shell denies a command with a file name of the type, at the end or "
        "before a space, a separator, a parenthesis or a quote (2): `*.xlsx`, `dump_*.sql`."
    ) in description
    contains = next(line for line in description if "contains the fragment" in line)
    assert ".xlsx" not in contains and "dump_" not in contains
    assert any("`sci_analytics/hook.py`" in line for line in description)
    machine = f"Rules of this machine (settings.local.json): {len(local)} deny rules for 2 "
    assert any(line.startswith(machine) for line in description)
    assert all(str(tmp_path) not in line for line in description)
    assert description[-1] == "File settings.json is written whole from the deployment config."


# --------------------------------------------------------------------------------- hook trial


def _fake_hook(
    monkeypatch: pytest.MonkeyPatch,
    harmless: HookRun | Exception,
    denied: HookRun | Exception,
) -> list[tuple[list[str], str, Path]]:
    """Replaces the hook process; returns the calls (command, trial command, directory)."""
    calls: list[tuple[list[str], str, Path]] = []

    def run(command: Sequence[str], stdin: bytes, directory: Path) -> HookRun:
        data = json.loads(stdin)
        assert data["tool_name"] == "Bash" and data["hook_event_name"] == "PreToolUse"
        trial = data["tool_input"]["command"]
        calls.append((list(command), trial, directory))
        result = harmless if trial in rules.HARMLESS_COMMANDS else denied
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(rules, "_run_hook", run)
    return calls


LETS_THROUGH = HookRun(0, b"", b"")
DENIES = HookRun(0, DENIAL, b"")


def test_hook_trial_runs_the_hook_like_the_settings_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _config(tmp_path, addition='\n[hook]\nenabled = true\ninterpreter = "py"\n')
    calls = _fake_hook(monkeypatch, LETS_THROUGH, DENIES)

    assert rules.hook_trial(d) == []

    entry = rules.project_settings(d)["hooks"]["PreToolUse"][0]["hooks"][0]
    expected = [
        entry["command"],
        *(a.replace("${CLAUDE_PROJECT_DIR}", str(d.root)) for a in entry["args"]),
    ]
    assert [command for command, _, _ in calls] == [expected, expected]
    assert expected == ["py", "-I", str(d.root / "sci_analytics" / "hook.py")]
    assert [directory for _, _, directory in calls] == [d.root, d.root]
    harmless, denied = (trial for _, trial, _ in calls)
    assert _matching_rule(harmless, d) is None
    assert _matching_rule(denied, d) in rules.project_rules(d)["deny"]


def test_hook_trial_of_a_hook_turned_off_runs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _config(tmp_path)
    calls = _fake_hook(monkeypatch, RuntimeError("x"), RuntimeError("x"))
    directory = tmp_path / "settings"

    assert rules.hook_trial(d) == []
    description = rules.write(d, directory)

    assert calls == []
    assert not any("Hook trial" in line for line in description)
    assert (directory / "settings.json").is_file()


@pytest.mark.parametrize(
    ("harmless", "denied", "fragment"),
    [
        (LETS_THROUGH, LETS_THROUGH, "command denied by a rule: the hook did not deny"),
        (DENIES, DENIES, "harmless command: the hook did not let it through"),
        (HookRun(1, b"", b"trace\nImportError: missing"), DENIES, "code 1 (ImportError"),
        (LETS_THROUGH, HookRun(2, b"", b""), "code 2 (no message)"),
        (LETS_THROUGH, HookRun(0, b"not json", b""), "not a decision object"),
        (LETS_THROUGH, HookRun(0, b'{"other": 1}', b""), "not a decision object"),
        (LETS_THROUGH, HookRun(0, DENIAL.replace(b"deny", b"ask"), b""), "did not deny"),
        (FileNotFoundError("py"), DENIES, "could not start"),
        (LETS_THROUGH, subprocess.TimeoutExpired("py", 1), "did not finish"),
    ],
)
def test_failed_hook_trial_refuses_the_write_and_leaves_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    harmless: HookRun | Exception,
    denied: HookRun | Exception,
    fragment: str,
) -> None:
    directory = tmp_path / "settings"
    rules.write(_config(tmp_path, mount=tmp_path / "old-vault"), directory)
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    d = _config(tmp_path, addition=SANDBOX + HOOK)
    _fake_hook(monkeypatch, harmless, denied)

    assert any(fragment in problem for problem in rules.hook_trial(d))
    with pytest.raises(rules.HookTrialError, match="settings were not written") as error:
        rules.write(d, directory)

    assert fragment in str(error.value)
    assert "enabled = false" in str(error.value)
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


def test_passed_hook_trial_allows_the_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _config(tmp_path, addition=HOOK)
    calls = _fake_hook(monkeypatch, LETS_THROUGH, DENIES)
    directory = tmp_path / "settings"

    description = rules.write(d, directory)

    assert len(calls) == 2
    assert description[0].startswith("Hook trial: passed")
    assert "hooks" in json.loads((directory / "settings.json").read_text(encoding="utf-8"))


def test_hook_trial_when_every_candidate_is_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _config(tmp_path, programs=("r", "pw", "l"), addition=HOOK)
    calls = _fake_hook(monkeypatch, LETS_THROUGH, DENIES)

    problems = rules.hook_trial(d)

    assert len(problems) == 1 and "the trial cannot run" in problems[0]
    assert calls == []


def test_hook_trial_skips_a_denied_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _config(tmp_path, programs=("true",), addition=HOOK)
    calls = _fake_hook(monkeypatch, LETS_THROUGH, DENIES)

    assert rules.hook_trial(d) == []
    assert calls[0][1] == rules.HARMLESS_COMMANDS[1]


def test_main_write_with_failed_hook_trial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _config(tmp_path, addition=HOOK)
    directory = tmp_path / "settings"
    _fake_hook(monkeypatch, LETS_THROUGH, LETS_THROUGH)

    assert rules.main(["--write", "--dir", str(directory)], deployment=d) == 1

    assert "The hook trial failed" in capsys.readouterr().err
    assert not directory.exists()

    _fake_hook(monkeypatch, LETS_THROUGH, DENIES)
    assert rules.main(["--write", "--dir", str(directory)], deployment=d) == 0
    assert "Hook trial: passed" in capsys.readouterr().out
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 0
    assert "Hook trial: passed\nSettings match" in capsys.readouterr().out

    _fake_hook(monkeypatch, HookRun(1, b"", b""), DENIES)
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 1
    output = capsys.readouterr().out
    assert "Hook trial: harmless command: the hook exited with code 1" in output
    assert "Settings match" not in output


def test_main_check_without_hook_prints_no_trial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _config(tmp_path)
    calls = _fake_hook(monkeypatch, RuntimeError("x"), RuntimeError("x"))
    directory = tmp_path / "settings"

    assert rules.main(["--write", "--dir", str(directory)], deployment=d) == 0
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 0

    assert "Hook trial" not in capsys.readouterr().out
    assert calls == []


HOOK_SCRIPT = """\
import json
import re
import sys

PATTERNS = {patterns}
command = json.load(sys.stdin)["tool_input"]["command"]
for pattern in PATTERNS:
    if re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), command, re.DOTALL):
        sys.stdout.write({denial!r})
        break
"""


def _real_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Deployment:
    """Config with the hook on and a hook script in its root; the hook runs as a process.

    The script denies a command that matches a shell rule of the config, like a hook.
    """
    monkeypatch.setattr(rules, "_run_hook", REAL_RUN_HOOK)
    d = _config(
        tmp_path,
        addition=f"\n[hook]\nenabled = true\ninterpreter = {json.dumps(sys.executable)}\n",
    )
    script = d.root / d.layout.hook_file
    script.parent.mkdir(parents=True, exist_ok=True)
    patterns = [r[len(SHELL_PREFIX) : -1] for r in _shell_rules(d)]
    script.write_text(
        HOOK_SCRIPT.format(patterns=json.dumps(patterns), denial=DENIAL.decode("ascii")),
        encoding="utf-8",
    )
    return d


def test_hook_trial_as_a_child_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = _real_hook(tmp_path, monkeypatch)
    directory = tmp_path / "settings"

    assert rules.hook_trial(d) == []
    rules.write(d, directory)

    assert rules.check(d, directory) == ([], [])


@pytest.mark.parametrize(
    ("content", "fragment"),
    [
        (None, "code 2"),
        ("raise RuntimeError('broken hook')\n", "code 1 (RuntimeError: broken hook)"),
        ("import sys\nsys.exit(0)\n", "command denied by a rule: the hook did not deny"),
    ],
)
def test_broken_hook_as_a_child_process_refuses_the_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str | None, fragment: str
) -> None:
    d = _real_hook(tmp_path, monkeypatch)
    script = d.root / d.layout.hook_file
    if content is None:
        script.unlink()
    else:
        script.write_text(content, encoding="utf-8")
    directory = tmp_path / "settings"

    with pytest.raises(rules.HookTrialError, match=re.escape(fragment)):
        rules.write(d, directory)

    assert not directory.exists()


def test_sandbox_denies_writes_to_the_virtual_environment_directory(tmp_path: Path) -> None:
    """Sandboxed commands may not write to `.venv`: the path is fixed, it does not come from the
    config, and the description says so. An environment elsewhere gets no entry."""
    d = _config(tmp_path, addition=SANDBOX)
    sandbox = rules.project_sandbox(d)
    assert sandbox is not None

    assert rules.VENV_DIR == ".venv"
    assert sandbox["filesystem"]["denyWrite"][-1] == "./.venv"
    assert "./.venv" not in sandbox["filesystem"]["denyRead"]
    assert "./.venv" not in sandbox["excludedCommands"]
    describe = next(line for line in rules.describe_rules(d) if "may not write to" in line)
    assert "`./.venv`" in describe


def test_known_false_denial_of_a_commit_message_after_git_c_or_git_capital_c(
    tmp_path: Path,
) -> None:
    """Known false denial: the rules for `git -C` and `git -c` match text after the option, so a
    commit message that holds ` push ` and `--force` is denied. Without the option it is not."""
    d = _config(tmp_path)

    assert _documented_decision("git -C . commit -m 'note on push --force'", d) == "deny"
    assert _documented_decision("git -c user.name=x commit -m 'note on push --force'", d) == "deny"
    assert _documented_decision("git commit -m 'note on push --force'", d) is None


def test_settings_env_keeps_the_current_directory_off_the_python_path(tmp_path: Path) -> None:
    """`env` of the project settings holds exactly `FIXED_ENV`, with `PYTHONSAFEPATH=1`."""
    settings = rules.project_settings(_config(tmp_path))

    assert settings["env"] == {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONSAFEPATH": "1"}
    assert settings["env"] == rules.FIXED_ENV


# --------------------------------------------------------------------- engine shadowing
# Every tree is synthetic, under `tmp_path`; `path` stands for the import path after the root.

STARTED_IN_THE_ROOT = "for a command started in the root without `PYTHONSAFEPATH`"


def _engine_copy(parent: Path, *modules: str) -> Path:
    """Engine package under `parent`: `__init__.py` and empty modules."""
    package = parent / rules.ENGINE_PACKAGE
    package.mkdir(parents=True, exist_ok=True)
    for name in ("__init__", *modules):
        (package / f"{name}.py").write_text("", encoding="utf-8")
    return package.resolve()


def test_check_reports_what_takes_the_place_of_an_engine_module_next_to_it(
    tmp_path: Path,
) -> None:
    """(a) A package directory and an extension module of a module's name win over `name.py`; a
    directory without `__init__` does not, and is a note."""
    d = _config(tmp_path, modules=False)
    engine = _engine_copy(d.root, "gate", "sentinel", "scan")
    (engine / "gate").mkdir()
    (engine / "gate" / "__init__.py").write_text("", encoding="utf-8")
    extension = engine / f"scan{importlib.machinery.EXTENSION_SUFFIXES[0]}"
    extension.write_bytes(b"")
    (engine / "sentinel").mkdir()

    problems, notes = rules.engine_shadowing(d, engine=engine, path=[])

    takes = "is shadowed: the import system takes"
    assert problems == [
        f"Engine module {engine / 'gate.py'} {takes} {engine / 'gate' / '__init__.py'}",
        f"Engine module {engine / 'scan.py'} {takes} {extension}",
    ]
    no_init = "without an `__init__` file it does not take its place."
    assert notes == [
        f"Directory {engine / 'sentinel'} lies next to the engine module "
        + f"{engine / 'sentinel.py'}; {no_init}"
    ]


def test_check_reports_a_package_directory_in_the_copy_when_the_engine_loads_from_elsewhere(
    tmp_path: Path,
) -> None:
    """(a) The workspace copy is looked at too, not only the directory the engine loads from."""
    d = _config(tmp_path, modules=False)
    installed = _engine_copy(tmp_path / "site-packages", "gate")
    copy = _engine_copy(d.root, "gate")
    (copy / "gate").mkdir()
    (copy / "gate" / "__init__.py").write_text("", encoding="utf-8")

    problems, _ = rules.engine_shadowing(d, engine=installed, path=[])

    assert f"Engine module {copy / 'gate.py'} is shadowed: the import system takes " + str(
        copy / "gate" / "__init__.py"
    ) in problems


def test_check_reports_a_name_in_the_root_that_shadows_a_module_later_on_the_path(
    tmp_path: Path,
) -> None:
    """(b) A module or package in the root wins over the same name further on the import path.
    A root directory without `__init__`, a name nothing else has and the root itself on the path
    (the `.pth` entry of an editable install) give nothing."""
    d = _config(tmp_path, modules=False)
    root = d.root.resolve()
    site = tmp_path / "site-packages"
    (site / "example_dep").mkdir(parents=True)
    (site / "example_dep" / "__init__.py").write_text("", encoding="utf-8")
    (site / "example_lib.py").write_text("", encoding="utf-8")
    (site / "example_ns.py").write_text("", encoding="utf-8")
    (root / "example_dep.py").write_text("", encoding="utf-8")
    (root / "example_lib").mkdir()
    (root / "example_lib" / "__init__.py").write_text("", encoding="utf-8")
    (root / "example_ns").mkdir()
    (root / "example_only.py").write_text("", encoding="utf-8")
    engine = _engine_copy(root)

    problems, notes = rules.engine_shadowing(d, engine=engine, path=[str(root), str(site)])

    shadows = "in the workspace root shadows the module"
    assert problems == [
        f"`example_dep.py` {shadows} `example_dep` from {site / 'example_dep' / '__init__.py'} "
        + STARTED_IN_THE_ROOT,
        f"`example_lib` {shadows} `example_lib` from {site / 'example_lib.py'} "
        + STARTED_IN_THE_ROOT,
    ]
    assert notes == []


def test_check_reports_the_engine_in_the_root_and_where_the_engine_loads_from(
    tmp_path: Path,
) -> None:
    """(b) and (d): with the engine installed elsewhere, a copy in the root shadows it for a
    command started in the root, and the engine that runs the check is not that copy. Without a
    copy the place the engine loads from is a note; the copy itself raises nothing."""
    d = _config(tmp_path, modules=False)
    site = tmp_path / "site-packages"
    installed = _engine_copy(site, "gate")

    assert rules.engine_shadowing(d, engine=installed, path=[str(site)]) == (
        [],
        [f"The engine loads from {installed}; the workspace has no copy of it."],
    )

    copy = _engine_copy(d.root, "gate")
    problems, notes = rules.engine_shadowing(d, engine=installed, path=[str(site)])

    shadows = "in the workspace root shadows the module"
    assert problems == [
        f"The engine loads from {installed}, not from its copy in the workspace ({copy}); "
        + "the two may differ",
        f"`sci_analytics` {shadows} `sci_analytics` from {installed / '__init__.py'} "
        + STARTED_IN_THE_ROOT,
    ]
    assert notes == []
    assert rules.engine_shadowing(d, engine=copy, path=[]) == ([], [])


@pytest.mark.parametrize(
    ("entry", "name"),
    [
        ("sitecustomize.py", "sitecustomize"),
        ("usercustomize.py", "usercustomize"),
        ("sitecustomize", "sitecustomize"),
    ],
)
def test_check_reports_a_startup_module_in_the_root(
    tmp_path: Path, entry: str, name: str
) -> None:
    """(c) `site` imports these by name at start-up, whatever else the import path holds."""
    d = _config(tmp_path, modules=False)
    root = d.root.resolve()
    if entry.endswith(".py"):
        (root / entry).write_text("", encoding="utf-8")
    else:
        (root / entry).mkdir()
        (root / entry / "__init__.py").write_text("", encoding="utf-8")

    problems, _ = rules.engine_shadowing(d, engine=_engine_copy(root), path=[])

    reason = (
        f"`site` imports `{name}` at interpreter start-up from the first directory on the import "
        "path that has it, and the `.pth` entry of an editable install puts the root on that path"
    )
    assert problems == [f"`{entry}` in the workspace root: {reason}"]


def test_main_check_fails_on_a_shadowing_file_and_notes_where_the_engine_loads_from(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With matching settings, a startup module in the root still makes `--check` fail. The
    workspace has no engine copy, so the note gives the directory of the running engine."""
    d = _config(tmp_path)
    directory = tmp_path / "settings"
    assert rules.main(["--write", "--dir", str(directory)], deployment=d) == 0
    capsys.readouterr()
    engine = Path(rules.__file__).resolve().parent

    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 0
    output = capsys.readouterr().out
    assert f"The engine loads from {engine}; the workspace has no copy of it." in output
    assert "Settings match the deployment config." in output

    (d.root / "sitecustomize.py").write_text("", encoding="utf-8")
    assert rules.main(["--check", "--dir", str(directory)], deployment=d) == 1
    output = capsys.readouterr().out
    assert "`sitecustomize.py` in the workspace root: `site` imports `sitecustomize`" in output
    assert "Settings match" not in output


def test_git_branch_reset_stash_and_rebase_ask_and_a_hard_reset_is_denied(tmp_path: Path) -> None:
    """`git checkout -b`, `git reset`, `git stash` and `git rebase` ask, like `git push` and
    `git merge`; `git reset --hard` is denied, because deny rules come before ask rules.

    The forms with `--hard` after another argument or with `git -C` and `git -c` before the
    command word are denied, and any other reset after `git -C` asks: see
    `test_hard_reset_forms_are_denied_and_other_resets_ask` and
    `test_reset_forms_the_rules_still_miss`. Another command that makes a branch
    (`git switch -c`) meets no rule, and the mode decides."""
    d = _config(tmp_path)
    generated = rules.project_rules(d)
    named = ("Bash(git checkout", "Bash(git reset", "Bash(git stash", "Bash(git rebase")

    assert {
        decision: [r for r in entries if r.startswith(named)]
        for decision, entries in generated.items()
    } == {
        "allow": [],
        "deny": ["Bash(git reset --hard:*)", "Bash(git reset *--hard*)"],
        "ask": [
            "Bash(git checkout -b:*)",
            "Bash(git reset:*)",
            "Bash(git stash:*)",
            "Bash(git rebase:*)",
        ],
    }
    for command, decision in (
        ("git checkout -b feature", "ask"),
        ("git checkout -b feature origin/main", "ask"),
        ("git reset", "ask"),
        ("git reset HEAD~1", "ask"),
        ("git reset --soft HEAD~1", "ask"),
        ("git reset --keep HEAD~1", "ask"),
        ("git reset -- file.py", "ask"),
        ("git stash", "ask"),
        ("git stash pop", "ask"),
        ("git stash list", "ask"),
        ("git rebase main", "ask"),
        ("git rebase --continue", "ask"),
        ("git reset --hard", "deny"),
        ("git reset --hard HEAD~1", "deny"),
        ("git reset --hard origin/main", "deny"),
        ("git checkout main", None),
        ("git reset HEAD~1 --hard", "deny"),
        ("git -C . reset --hard", "deny"),
        # Limits of the prefix rules.
        ("git -C . stash", None),
        ("git switch -c feature", None),
    ):
        assert _documented_decision(command, d) == decision, command
    description = rules.describe_rules(d)
    asked = next(line for line in description if "before commands" in line)
    assert all(
        f"`{command}`" in asked
        for command in ("git checkout -b", "git reset", "git stash", "git rebase")
    )
    starts = next(line for line in description if "denies a command that starts with" in line)
    assert "`git reset --hard`" in starts


def test_edit_and_write_of_claude_md_in_the_workspace_root_ask(tmp_path: Path) -> None:
    """`Edit` and `Write` of `/CLAUDE.md` ask in every deployment; no other rule names a
    `CLAUDE` file, and the consent question names the file."""
    for d in (_config(tmp_path), load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")):
        generated = rules.project_rules(d)

        assert {
            decision: [r for r in entries if "CLAUDE" in r]
            for decision, entries in generated.items()
        } == {"allow": [], "deny": [], "ask": ["Edit(/CLAUDE.md)", "Write(/CLAUDE.md)"]}
        asked = next(line for line in rules.describe_rules(d) if "before editing files" in line)
        assert "`/CLAUDE.md`" in asked


def test_hard_reset_forms_are_denied_and_other_resets_ask(tmp_path: Path) -> None:
    """`--hard` after another argument and `git -C` or `git -c` before the command word are
    denied; any other reset after those options asks, like the plain `git reset`."""
    d = _config(tmp_path)
    generated = rules.project_rules(d)

    assert [r for r in generated["deny"] if " reset " in r] == [
        "Bash(git reset --hard:*)",
        *rules.HARD_RESET_DENY,
    ]
    assert rules.HARD_RESET_DENY == (
        "Bash(git reset *--hard*)",
        "Bash(git -C * reset *--hard*)",
        "Bash(git -c * reset *--hard*)",
    )
    assert [r for r in generated["ask"] if "reset" in r] == [
        "Bash(git reset:*)",
        "Bash(git -C * reset)",
        "Bash(git -C * reset *)",
        "Bash(git -c * reset)",
        "Bash(git -c * reset *)",
    ]
    for command in (
        "git reset HEAD~1 --hard",
        "git reset HEAD~1 -- file.py --hard",
        "git reset --hard",
        "git reset --hard HEAD~3",
        "git -C . reset --hard",
        "git -C ../other reset --hard origin/main",
        "git -C ../other reset HEAD~1 --hard",
        "git -C a -C b reset --hard",
        "git -c core.editor=true reset --hard",
        "git -c a=b -c c=d reset HEAD --hard",
    ):
        assert _documented_decision(command, d) == "deny", command
    for command in (
        "git -C . reset",
        "git -C ../other reset HEAD~1",
        "git -C . reset --soft HEAD~1",
        "git -C . reset --mixed",
        "git -C . reset -- file.py",
        "git -c core.editor=true reset --keep HEAD~1",
        "git reset",
        "git reset --soft HEAD~1",
        "git reset -- file.py",
    ):
        assert _documented_decision(command, d) == "ask", command


def test_reset_forms_the_rules_still_miss(tmp_path: Path) -> None:
    """Forms of a hard reset that the patterns on the command text do not see: an alias, an
    option before the command word other than `-C` and `-c`, an abbreviated option, a shell
    wrapper, a variable and an extra space. A plain reset behind `--git-dir`, `--no-pager` or
    a wrapper meets no rule, and the mode decides; a reset with an abbreviated option or a variable
    argument still asks."""
    d = _config(tmp_path)

    for command in (
        "git --git-dir=.git reset --hard",
        "git --no-pager reset --hard",
        "git --work-tree=. reset --hard HEAD~1",
        "git hr",
        "git config alias.hr 'reset --hard'",
        "sh -c 'git reset --hard'",
        "bash -c 'git reset --hard'",
        "X=reset; git $X --hard",
        "git  reset --hard",
    ):
        assert _documented_decision(command, d) is None, command
    for command in (
        "git reset --har",
        "git reset --ha HEAD~1",
        "git reset $OPT",
    ):
        assert _documented_decision(command, d) == "ask", command


def test_ordinary_git_commands_do_not_meet_the_reset_rules(tmp_path: Path) -> None:
    """No false denial or question: another git command, with or without `-C` and `-c`, meets
    none of the reset patterns, also when a word of its text contains `reset` or `hard`."""
    d = _config(tmp_path)

    for command, decision in (
        ("git -C . status", None),
        ("git -C ../other log --oneline", None),
        ("git -c core.editor=true commit -m 'wip'", None),
        ("git -C . diff --hard-wrap", None),
        ("git -C . push origin main", None),
        ("git checkout --hard", None),
        ("git commit -m 'reset'", None),
        ("git commit -m 'resets the --hard rule'", None),
        ("git log --oneline -5", "allow"),
        ("git diff --stat", "allow"),
        ("git status", "allow"),
        ("git branch resetter", None),
        ("git resetfoo --hard", None),
        ("git push origin resets", "ask"),
        ("git restore --staged file.py", None),
    ):
        assert _documented_decision(command, d) == decision, command
