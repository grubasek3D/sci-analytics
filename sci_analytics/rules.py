"""Claude Code permission rules generated from the deployment config.

Two results:

- project rules: the whole project settings file `.claude/settings.json` (in git). They come only
  from the shared deployment config and hold no absolute path of this machine (except `//tmp`);
- local rules: the `permissions.deny` list for `.claude/settings.local.json` (outside git). They
  come from the local deployment config (vault and extra closed paths).

Every name the generator writes into the settings that Claude Code does not define comes from the
deployment: the CLI package, its command words, the hook file and the config and waiver file names
from `Deployment.layout`, the runner and the allowed modules from `[rules]`. The runner, the
allowed modules and the `closed` command get their allow rule only when their module lies in the
workspace (`module_in_workspace`). Fixed names are those of the tools the rules assume (Poetry,
pytest, git) and of the engine's own package; the engine package gets its ask rule whether or not
its directory lies in the workspace.

The `rules` command is run by the user, not by the assistant: writing changes the assistant's
safeguards. Modes: `--show` (default, writes nothing), `--check` (exit code 0 when the saved files
match the config and no file takes the place of the engine, `engine_shadowing`), `--write` (the
results directory when it is missing, then the local file, then the project file, so that
protection is never weaker than during the write). `--dir` points to a settings directory other than
`<workspace>/.claude`. The generated deny rules close `rules --write`, `probe` and `machine` to
the assistant's shell (`_command_deny`); the parser takes `--write` only in full, because an
abbreviation such as `--wr` would not match the rule.

Writing settings with the hook on is preceded by a hook trial (`hook_trial`): the hook starts as a
child process the way the settings start it, and gets a harmless command and a command denied by
a rule. When the trial fails, the write is refused (`HookTrialError`) and no file changes, because
a failing hook blocks every shell command of the assistant. `--check` repeats the trial and
reports its result.

Pattern syntax (https://code.claude.com/docs/en/permissions, "How path patterns match"): Read and
Edit rules are read as gitignore patterns. `//path` is an absolute system path, `/path` is relative
to the working directory (in project and local settings), `**/x` matches at any depth. `*` in
gitignore can match empty text, so `**/*.env` also covers the file `.env`. The documentation says
that Glob, Grep and Write rules with a path are not matched (Read and Edit work; Read also blocks
Write); the generator writes them anyway, because they cost nothing and keep the existing layout.

The second line of defense comes from the same config, and only when the `[sandbox]` and `[hook]`
sections turn it on; without them the generator output stays as it was.

- Shell sandbox: the `sandbox` key in project settings (the machine-independent part) and the
  `sandbox.filesystem.denyRead` list with absolute paths in local settings, to which the generator
  only adds missing entries. Keys: `project_sandbox`.
- `PreToolUse` hook: the `hooks` key in project settings, runs the hook file. Keys:
  `project_hooks`.

Sandbox paths have a syntax other than Read and Edit rules
(https://code.claude.com/docs/en/settings-reference, "Sandbox path prefixes"): `/path` is absolute,
`./path` is relative to the project root (in project settings). On Linux and WSL2 a wildcard in
`denyRead` works only after the first segment of the full path, which every pattern starting with
`./` satisfies when the project does not sit at the file system root.

The hook imports this module, so it uses only the standard library and `sci_analytics.deployment`,
in Python 3.11 syntax.
"""

from __future__ import annotations

import argparse
import copy
import importlib.machinery
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sci_analytics.deployment import (
    LOCAL_CONFIG_ENV,
    RUN_MODULE,
    Deployment,
    DeploymentError,
    Layout,
    Local,
    load,
)

EXIT_ERROR = 1
EXIT_USAGE = 2

SETTINGS_DIR = ".claude"
PROJECT_SETTINGS = "settings.json"
LOCAL_SETTINGS = "settings.local.json"
SCHEMA_URL = "https://json.schemastore.org/claude-code-settings.json"

PATH_TOOLS = ("Read", "Edit", "Write", "Glob", "Grep")
SECRET_TOOLS = ("Read", "Edit", "Write", "Grep")
# Delimiters after the path in a shell rule, when the path is a prefix of another closed path.
PATH_DELIMITERS = ("/*", "", " *", ";*", "&*", "|*", '"*', "'*")
# Delimiters after a file name in the shell rules of a row-level file type: the end of the
# command, a space, a command separator, a closing parenthesis or a quote. `*.xls` then matches
# `a.xls` and `"a.xls"`, but not `a.xlsx`, `a.xlsm` or `a.xls.bak`.
FILE_DELIMITERS = ("", " *", ";*", "&*", "|*", ")*", '"*', "'*")

FIXED_ALLOW = (
    "Bash(poetry run pytest:*)",
    "Bash(poetry run ruff:*)",
    "Bash(poetry run mypy:*)",
    "Bash(poetry show:*)",
    "Bash(git status:*)",
    "Bash(git diff:*)",
    "Bash(git log:*)",
    "Bash(git show:*)",
    "Bash(ls:*)",
    "Bash(tree:*)",
    "Bash(wc:*)",
)
FIXED_SHELL_DENY = (
    "Bash(python:*)",
    "Bash(python3:*)",
    "Bash(python3.12:*)",
    "Bash(poetry run python -c:*)",
    "Bash(poetry run python -i:*)",
    "Bash(poetry run ipython:*)",
    "Bash(poetry run jupyter:*)",
    "Bash(git push --force:*)",
    "Bash(git push -f:*)",
    "Bash(git reset --hard:*)",
    "Bash(rm -rf:*)",
    "Bash(pip install:*)",
    "Bash(sudo:*)",
)
# Forced forms of `git push` that the deny rules name. A shell rule with a wildcard in the middle
# matches anywhere in the text after its start, so an option after the remote, a long option with a
# value (`--force-with-lease=...`), a leading `+` on a refspec and `--mirror` are covered, and so
# is an option before the command word that takes a value (`git -C DIR`, `git -c KEY=VALUE`). The
# short option is matched only as the first word or after a space, never inside a word, so branch
# names such as `my-feature` do not match. A short-option cluster (`-uf`), an alias, the
# `--git-dir` option and a refspec with the plus in the middle are not covered.
GIT_PREFIXES = ("git", "git -C *", "git -c *")
FORCED_PUSH_FORMS = (
    " push *--force*",
    " push -f*",
    " push * -f*",
    " push +*",
    " push * +*",
    " push *--mirror*",
)
FORCED_PUSH_DENY = tuple(
    f"Bash({prefix}{form})" for prefix in GIT_PREFIXES for form in FORCED_PUSH_FORMS
)
# A hard reset in the forms the prefix rule `git reset --hard` misses: `--hard` after another
# argument (`git reset HEAD~1 --hard`) and an option before the command word (`git -C DIR`,
# `git -c KEY=VALUE`). The wildcard in the middle matches anywhere in the text after the start, so
# the pattern also denies a `git -C` command of another kind whose text has ` reset ` and `--hard`
# in this order (a commit message, say). Not covered: an alias, the `--git-dir`, `--work-tree` and
# `--no-pager` options before the command word, an abbreviated option (`--har`), a shell wrapper
# (`sh -c`), a variable that holds the command or the option, and two spaces after `reset`.
HARD_RESET_DENY = tuple(f"Bash({prefix} reset *--hard*)" for prefix in GIT_PREFIXES)
# Any `git reset` with an option before the command word asks, like the plain form (`git reset:*`).
RESET_ASK = tuple(
    f"Bash({prefix} reset{tail})" for prefix in GIT_PREFIXES[1:] for tail in ("", " *")
)
FIXED_ASK = (
    "Bash(git push:*)",
    "Bash(git merge:*)",
    "Bash(git checkout -b:*)",
    "Bash(poetry add:*)",
    "Bash(poetry update:*)",
    # Installing, locking, syncing and removing decide which code the runner later imports, as the build files do
    # (`BUILD_FILES`). Per https://code.claude.com/docs/en/permissions ("Compound commands",
    # "Wrappers"), an ask rule also matches a subcommand of a compound command and past a leading
    # variable assignment, in auto mode too; from the documentation, not from a trial.
    "Bash(poetry install:*)",
    "Bash(poetry lock:*)",
    "Bash(poetry sync:*)",
    "Bash(poetry remove:*)",
    "Bash(git reset:*)",
    "Bash(git stash:*)",
    "Bash(git rebase:*)",
    "Edit(/CLAUDE.md)",
    "Write(/CLAUDE.md)",
    "Edit(/.claude/settings.json)",
    "Write(/.claude/settings.json)",
)
# Directory of the virtual environment that Poetry makes in the project; fixed, not configurable.
# Sandboxed commands may not write there (`project_sandbox`).
VENV_DIR = ".venv"
# `PYTHONSAFEPATH` keeps the interpreter from putting the current directory or the script directory
# first on `sys.path`, where a file the assistant writes (`gate.py`, `sitecustomize.py`) would
# shadow an installed module; the engine package must be installed in the environment.
FIXED_ENV = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONSAFEPATH": "1"}
# Permission mode switches next to the rules in `permissions` (`project_permissions`).
DISABLED_MODES = {"disableBypassPermissionsMode": "disable"}
# Key of the block on reads outside the working directories, written with `true` only when
# `[rules] block_reads_outside_workspace` is on (`project_permissions`).
READ_BLOCK = "blockReadsOutsideWorkingDirectories"

# Write mode of the `rules` command; the deny rule for the assistant names the same flag, so
# the parser accepts no abbreviation of it.
WRITE_FLAG = "--write"
# Module behind the engine's `closed` command (`COMMANDS` in `sci_analytics/__main__.py`); the
# command word of every layout starts it.
ENGINE_PACKAGE = "sci_analytics"
CLOSED_MODULE = f"{ENGINE_PACKAGE}.closed"
# Directory of the engine package, whose edit asks for consent (`_safeguard_files`): the whole
# package, not a list of modules, because a directory `gate/__init__.py` wins over `gate.py` in
# the import system, so a rule per file would miss a package that replaces a module. The rule
# does not depend on the files that exist. The hook file has its own ask rule while the hook is
# on, because it may lie outside the package.
ENGINE_PATH = f"/{ENGINE_PACKAGE}/**"
# Files whose edit asks for consent because they decide what runs: Poetry installs what the
# build files name, and pytest imports the `conftest.py` files of the directories it collects
# tests from; `**/conftest.py` matches one at any depth under the current directory.
BUILD_FILES = ("/pyproject.toml", "/poetry.lock", "**/conftest.py")
# Files the interpreter imports at start-up without an import statement: `site` runs
# `sitecustomize` and `usercustomize` when it finds them on the path, and executes the `import`
# lines of every `.pth` file in the site directories (https://docs.python.org/3/library/site.html).
STARTUP_FILES = ("/sitecustomize.py", "/usercustomize.py", "**/*.pth")
# Modules `site` imports by name at start-up, from the first directory on the import path that
# has them (same page).
STARTUP_MODULES = ("sitecustomize", "usercustomize")
# Loaders of a directory on the import path, in the order the import system tries them (CPython,
# `importlib._bootstrap_external._get_supported_file_loaders`); a package directory whose
# `__init__` file has one of these suffixes comes before all of them.
IMPORT_LOADERS = (
    (importlib.machinery.ExtensionFileLoader, importlib.machinery.EXTENSION_SUFFIXES),
    (importlib.machinery.SourceFileLoader, importlib.machinery.SOURCE_SUFFIXES),
    (importlib.machinery.SourcelessFileLoader, importlib.machinery.BYTECODE_SUFFIXES),
)

DENY_READ_PATH = ("sandbox", "filesystem", "denyRead")
# Sandbox switch for Unix sockets (`project_sandbox`, `_unix_socket_problems`), and the note
# `rules --check` prints while the sandbox is on. The sandbox blocks Unix sockets with a seccomp
# filter (https://code.claude.com/docs/en/sandboxing, "Set up Linux and WSL2"). A trial on
# 2026-12-13 (Linux, Claude Code 2.1.346, native install) showed the filter at work without an
# extra package; the note does not say more than that trial. The check does not look for the
# filter.
UNIX_SOCKETS = "allowAllUnixSockets"
UNIX_SOCKET_NOTE = (
    "The sandbox blocks Unix sockets with a seccomp filter. In one trial (Linux, Claude Code "
    "2.1.346, native install) it worked without an extra package. To check on your machine, "
    "run `grep Seccomp /proc/self/status` in a sandboxed command: 2 means a filter is on. "
    "Where it is missing, the Claude Code documentation describes how to install it; "
    "this check does not look for it."
)
# Interpreter options of the hook; the settings entry and the hook trial take them from here.
HOOK_OPTIONS = ("-I",)
SHELL_TOOL = "Bash"
SUBAGENT_TOOL = "Agent"
HOOK_TIMEOUT_S = 30
# Candidates for the command the hook must let through; the trial takes the first one outside the
# shell rules.
HARMLESS_COMMANDS = ("true", "pwd", "ls")
DETAIL_LIMIT = 300


class SettingsError(RuntimeError):
    """An existing Claude Code settings file is unreadable or has an unexpected shape, or the
    results directory cannot be created before a write."""


class HookTrialError(RuntimeError):
    """The hook trial before writing settings that turn the hook on did not pass."""


@dataclass(frozen=True)
class HookRun:
    """Result of one run of the hook as a child process."""

    code: int
    stdout: bytes
    stderr: bytes


RunHook = Callable[[Sequence[str], bytes, Path], HookRun]


def _unique(rules: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(rules))


def workspace_dir_name(name: str, where: str) -> str:
    cleaned = name.strip("/")
    if not cleaned or name.startswith("/") or ".." in Path(cleaned).parts:
        raise DeploymentError(f"{where} must be a directory name relative to the workspace")
    return cleaned


def _intermediate(d: Deployment) -> str:
    return workspace_dir_name(d.workspace.intermediate, "workspace.intermediate")


def _results(d: Deployment) -> str:
    return workspace_dir_name(d.workspace.results, "workspace.results")


def _fixed_part(pattern: str) -> str | None:
    """Longest part of the pattern without wildcards; the shell rule looks for it."""
    parts = [p for p in re.split(r"[*?\[\]]", pattern) if p]
    return max(parts, key=len) if parts else None


def module_file(d: Deployment, module: str) -> str | None:
    """File of the module relative to the root, the first that exists of `a/b/__init__.py`,
    `a/b.py` and `a/b/__main__.py`; `None` when the workspace has none of them.

    The order is the import system's: a package directory wins over a module file of the same
    name, and a module file over a directory without `__init__.py`, which `python -m` runs through
    its `__main__.py`.
    """
    *packages, name = module.split(".")
    for parts in ((name, "__init__.py"), (f"{name}.py",), (name, "__main__.py")):
        if d.root.joinpath(*packages, *parts).is_file():
            return "/".join((*packages, *parts))
    return None


def module_in_workspace(d: Deployment, module: str) -> bool:
    """The module is a file of the workspace: `a/b/__init__.py`, `a/b.py` or `a/b/__main__.py`
    under the root.

    Allow rules are generated only for such modules (`_modules_allowed`, the `closed` command):
    a module the config names but the workspace lacks is a file the assistant could create and
    then run without a prompt. The check only looks at files, so the hook, which imports this
    module, runs no project code. A module installed outside the workspace gets no rule.
    """
    return module_file(d, module) is not None


def _modules_allowed(d: Deployment) -> list[str]:
    runner = () if d.rules.runner_module is None else (d.rules.runner_module,)
    return [
        f"Bash({RUN_MODULE} {module}:*)"
        for module in (*runner, *d.rules.allowed_modules)
        if module_in_workspace(d, module)
    ]


def _command_deny(layout: Layout) -> list[str]:
    return [
        # Starting and stopping the database container belong to the user (vault scripts).
        f"Bash(*{layout.cli} {layout.database}*)",
        # The user creates and deletes credential store entries; `list` and `check` show only
        # names.
        f"Bash(*{layout.cli} {layout.credentials} {layout.set}*)",
        f"Bash(*{layout.cli} {layout.credentials} {layout.delete}*)",
        # The user writes the rules and runs the probe: the assistant does not set its own
        # safeguards or test them in sessions it starts. `machine` does both (`--write-rules`,
        # global rules, probe). `rules` without the write flag only shows and compares.
        f"Bash(*{layout.cli} {layout.rules}*{WRITE_FLAG}*)",
        f"Bash(*{layout.cli} {layout.probe}*)",
        f"Bash(*{layout.cli} {layout.machine}*)",
    ]


def _config_files(layout: Layout) -> list[str]:
    """Files whose edit asks for consent: they steer the safeguards."""
    return [
        f"/{layout.config_file}",
        f"/{layout.local_config_file}",
        f"/{SETTINGS_DIR}/{LOCAL_SETTINGS}",
        f"/{layout.scan_waivers}",
    ]


def _safeguard_files() -> list[str]:
    """Files whose edit asks for consent because they are the safeguards' code or decide what
    runs: the engine package, `BUILD_FILES`, then `STARTUP_FILES`.

    Per https://code.claude.com/docs/en/permissions ("What `Read` and `Edit` rules cover"), the
    `Edit` rule covers every built-in tool that edits files, and per
    https://code.claude.com/docs/en/permission-modes ("Actions no mode auto-approves") a call an
    ask rule matches is not approved without the user in any mode (from the documentation, read
    2026-12-11, not from a trial). The rules do not reach the shell: a shell command, or code an
    allow-listed command starts, that changes these files meets none of them.
    """
    return [ENGINE_PATH, *BUILD_FILES, *STARTUP_FILES]


def file_type_shell_rules(pattern: str) -> list[str]:
    """Shell rules for a row-level file type: the pattern followed by a `FILE_DELIMITERS` entry.

    The rule syntax has only `*`, so a gitignore class (`[0-9]`) and `?` become `*`. A pattern
    without a fixed part gets no shell rule, because `Bash(*)` would deny every command.
    """
    if _fixed_part(pattern) is None:
        return []
    shell = re.sub(r"\*+", "*", re.sub(r"\[[^\]]*\]|\?", "*", pattern)).lstrip("*")
    return [f"Bash(*{shell}{end})" for end in FILE_DELIMITERS]


def _file_type_deny(d: Deployment) -> list[str]:
    """Rules for row-level file types besides the two `Read` rules: `Edit` in the workspace and
    in `/tmp`, because per https://code.claude.com/docs/en/permissions ("What `Read` and `Edit`
    rules cover") a `Read` deny rule does not cover NotebookEdit; and the shell rules, which the
    hook also reads. They stand at the end of the list, after the rules of earlier versions."""
    deny: list[str] = []
    for pattern in d.closed.file_patterns:
        deny.extend((f"Edit(**/{pattern})", f"Edit(//tmp/**/{pattern})"))
        deny.extend(file_type_shell_rules(pattern))
    return deny


def _results_deny(d: Deployment) -> list[str]:
    """The `Edit` deny rule for the results directory: results come from the gate in a step run,
    not from the assistant's file tools. Reads stay open.

    Per https://code.claude.com/docs/en/permissions ("What `Read` and `Edit` rules cover") the
    rule covers every built-in tool that edits files, and per
    https://code.claude.com/docs/en/settings-reference (`sandbox.filesystem`) Claude Code also adds
    `Edit` deny rules to the sandbox's `denyWrite` list, where on Linux a trailing `/**` works
    (from the documentation, not from a trial). The rule stands at the end of the list, after the
    rules of earlier versions."""
    return [f"Edit(/{_results(d)}/**)"]


def project_rules(d: Deployment) -> dict[str, list[str]]:
    """`allow`, `deny` and `ask` lists for `.claude/settings.json`; no absolute paths."""
    intermediate = _intermediate(d)
    deny: list[str] = [f"{tool}(/{intermediate}/**)" for tool in PATH_TOOLS]
    deny.append(f"Bash(*{intermediate}/*)")
    for pattern in d.closed.file_patterns:
        deny.append(f"Read(**/{pattern})")
        deny.append(f"Read(//tmp/**/{pattern})")
    for file in d.closed.secret_files:
        deny.extend(f"{tool}(**/{file})" for tool in SECRET_TOOLS)
        fixed = _fixed_part(file)
        if fixed is not None:
            deny.append(f"Bash(*{fixed}*)")
    deny.extend(f"Bash(*{program}*)" for program in d.closed.shell_programs)
    deny.extend(FIXED_SHELL_DENY)
    deny.extend(_command_deny(d.layout))
    deny.extend(_file_type_deny(d))
    deny.extend(_results_deny(d))
    deny.extend(FORCED_PUSH_DENY)
    deny.extend(HARD_RESET_DENY)
    asked = [
        *_config_files(d.layout),
        *((f"/{d.layout.hook_file}",) if d.hook.enabled else ()),
        *_safeguard_files(),
    ]
    ask = [
        *FIXED_ASK,
        *(f"{tool}({path})" for path in asked for tool in ("Edit", "Write")),
        *RESET_ASK,
    ]
    closed = module_in_workspace(d, CLOSED_MODULE)
    allow = [
        *_modules_allowed(d),
        *((f"Bash({d.layout.command(d.layout.closed)})",) if closed else ()),
        *FIXED_ALLOW,
    ]
    return {
        "allow": _unique(allow),
        "deny": _unique(deny),
        "ask": _unique(ask),
    }


def _excluded_commands(d: Deployment) -> list[str]:
    """Commands outside the sandbox: the runner.

    The runner connects to the database on a local address and to the credential store; under
    the sandbox on Linux and WSL2 there is no way to reach them, and the documentation names
    `excludedCommands` as the only way out (https://code.claude.com/docs/en/sandboxing, "A command
    fails to reach a server on localhost"). The pattern has shell rule syntax and ends with ` *`.
    """
    if d.rules.runner_module is None:
        return []
    return [f"{RUN_MODULE} {d.rules.runner_module} *"]


def secret_variables(d: Deployment) -> list[str]:
    """Environment variables with secrets: the database account names and passwords of
    `[credentials] roles`, the root password and the pseudonymization key.

    The names follow `sci_analytics.credentials` (`names`, `env_only`); this module does not
    import it, because the hook imports this module.
    """
    prefix = d.workspace.env_prefix
    accounts = [
        f"{prefix}_DB_{role.upper()}_{part}"
        for role in d.credentials.roles
        for part in ("USER", "PASSWORD")
    ]
    return _unique([*accounts, f"{prefix}_DB_ROOT_PASSWORD", f"{prefix}_PSEUDO_KEY"])


def project_sandbox(d: Deployment) -> dict[str, Any] | None:
    """The `sandbox` key for `.claude/settings.json`; `None` when the sandbox is off.

    Keys according to https://code.claude.com/docs/en/settings-reference ("Sandbox settings"):

    - `enabled`: sandbox for shell commands (Linux and WSL2: bubblewrap and socat);
    - `failIfUnavailable`: with `true` the agent does not start when the sandbox cannot start;
      without it commands run without the sandbox;
    - `allowUnsandboxedCommands`: always `false`. Otherwise the assistant can repeat a command
      outside the sandbox, and a matching allow rule approves the repeat without asking
      (https://code.claude.com/docs/en/sandboxing, "The unsandboxed retry escape hatch");
    - `autoAllowBashIfSandboxed`: always `false`, so that the sandbox approves nothing on its own
      and the allow, ask and deny rules work as before;
    - `excludedCommands`: commands outside the sandbox (`_excluded_commands`);
    - `filesystem.denyRead`: the intermediate directory, the secret files and the row-level file
      types in the workspace. A file pattern appears twice (`./file` and `./**/file`), because
      the documentation does not say whether `**` covers zero directories. On Linux and WSL2 a
      wildcard works there only after the first directory name of the full path
      (https://code.claude.com/docs/en/settings-reference, "Where wildcards work in sandbox
      paths"), which `./` gives when the project does not sit at the file system root;
    - `credentials.envVars`: the variables of `secret_variables` with `"mode": "deny"`. Per
      https://code.claude.com/docs/en/sandboxing ("Add your own credential entries") they are
      unset before each sandboxed command, Claude Code merges `deny` entries from every settings
      scope, and the setting touches sandboxed commands only, so the runner, which is excluded,
      keeps them. A `mask` entry would be ignored in project settings;
    - `filesystem.denyWrite`: the results directory and `VENV_DIR`, so that sandboxed commands do not write
      results past the gate or install code the runner later imports; the runner, excluded from the
      sandbox, still writes the results, and the user installs from their own terminal. Per
      https://code.claude.com/docs/en/settings-reference (`sandbox.filesystem.denyWrite`, "Sandbox
      path prefixes") `./path` resolves to the project root and Claude Code merges the entries of
      every settings scope. On Linux a write denial of a missing path is held by a 0-byte
      read-only placeholder while a sandboxed command runs, and a placeholder left by a killed
      session stays (https://code.claude.com/docs/en/sandboxing, "0-byte read-only files appear
      in your project"): no other path gets an entry, and creating one of these directories when it does
      not exist yet can fail while such a placeholder stands. `write` creates the results directory
      when it is missing (`_results_directory`), not `VENV_DIR`. An environment outside the
      workspace (Poetry with `virtualenvs.in-project` off) is not covered. From the documentation,
      not from a trial;
    - `network.allowAllUnixSockets`: always `false`. Per
      https://code.claude.com/docs/en/settings-reference (`sandbox.network.allowAllUnixSockets`)
      `false` is the default; the sandbox's seccomp filter then blocks `socket(AF_UNIX, ...)`
      calls (https://code.claude.com/docs/en/sandboxing, "Set up Linux and WSL2"). One trial
      (2026-12-13, Linux, Claude Code 2.1.346, native install) got "Operation not permitted" on
      such a call in a sandboxed command, without an extra package; other versions, installs
      and WSL2 were not tried. The key in project settings overrides a `true` in user settings,
      not one in local or managed settings (https://code.claude.com/docs/en/settings, "Settings
      precedence"); a `true` in the local file is what `check` reports. The rest is from the
      documentation, not from a trial.
    """
    if not d.sandbox.enabled:
        return None
    deny_read = [f"./{_intermediate(d)}"]
    for file in (*d.closed.secret_files, *d.closed.file_patterns):
        deny_read.extend((f"./{file}", f"./**/{file}"))
    return {
        "enabled": True,
        "failIfUnavailable": d.sandbox.required,
        "allowUnsandboxedCommands": False,
        "autoAllowBashIfSandboxed": False,
        "excludedCommands": _excluded_commands(d),
        "filesystem": {
            "denyRead": _unique(deny_read),
            "denyWrite": [f"./{_results(d)}", f"./{VENV_DIR}"],
        },
        "credentials": {
            "envVars": [{"name": name, "mode": "deny"} for name in secret_variables(d)]
        },
        "network": {UNIX_SOCKETS: False},
    }


def project_hooks(d: Deployment) -> dict[str, Any] | None:
    """The `hooks` key for `.claude/settings.json`; `None` when the hook is off.

    Keys according to https://code.claude.com/docs/en/hooks:

    - `PreToolUse` with `matcher`: tool names separated by `|` ("Matcher patterns"); `Agent` is
      added only when the config requires a subagent model;
    - `type: "command"` with `args`: the form without a shell ("Exec form and shell form"). The
      program is looked up in `PATH`, `${CLAUDE_PROJECT_DIR}` is substituted in the arguments, so
      a path with a space needs no quoting, and Windows does not need Git Bash;
    - `timeout`: seconds until the hook is stopped;
    - `onFailure: "block"`: a hook that did not start, exited with a code other than 0 and 2, ran
      out of time or printed invalid JSON blocks the call ("Block the action when a hook fails";
      Claude Code 2.1.295 or newer). Without this key such a hook lets everything through.

    The interpreter option `-I` turns off the `PYTHON*` variables and the script directory on the
    import path.
    """
    if not d.hook.enabled:
        return None
    tools = [SHELL_TOOL, *((SUBAGENT_TOOL,) if d.hook.require_subagent_model else ())]
    return {
        "PreToolUse": [
            {
                "matcher": "|".join(tools),
                "hooks": [
                    {
                        "type": "command",
                        "command": d.hook.interpreter,
                        "args": [*HOOK_OPTIONS, f"${{CLAUDE_PROJECT_DIR}}/{d.layout.hook_file}"],
                        "timeout": HOOK_TIMEOUT_S,
                        "onFailure": "block",
                    }
                ],
            }
        ]
    }


def hook_command(d: Deployment) -> list[str]:
    """Command of the `project_hooks` entry with the workspace root in place of the variable."""
    return [d.hook.interpreter, *HOOK_OPTIONS, str(d.root.absolute() / d.layout.hook_file)]


def _run_hook(command: Sequence[str], stdin: bytes, directory: Path) -> HookRun:
    process = subprocess.run(
        list(command),
        input=stdin,
        capture_output=True,
        cwd=directory,
        timeout=HOOK_TIMEOUT_S,
        check=False,
    )
    return HookRun(process.returncode, process.stdout, process.stderr)


def _shell_patterns(d: Deployment) -> list[str]:
    """Patterns of the `Bash(*...)` rules the hook reads: from project and local rules."""
    prefix = f"{SHELL_TOOL}(*"
    every = [*project_rules(d)["deny"], *(local_rules(d) or [])]
    return [r[len(SHELL_TOOL) + 1 : -1] for r in every if r.startswith(prefix) and r.endswith(")")]


def hook_trial_inputs(d: Deployment) -> tuple[str | None, str]:
    """Trial commands: harmless (`None` when every candidate matches a rule) and denied.

    The denied command comes from the first shell rule of the generator (intermediate directory),
    with the wildcards removed. It goes only to the hook input, never to a shell.
    """
    patterns = _shell_patterns(d)
    harmless = next(
        (
            candidate
            for candidate in HARMLESS_COMMANDS
            if not any(all(p in candidate for p in pattern.split("*")) for pattern in patterns)
        ),
        None,
    )
    return harmless, patterns[0].replace("*", "")


def _hook_decision(output: bytes) -> tuple[str | None, str]:
    """Decision and reason from the hook output; empty output means no decision.

    Invalid JSON is a `ValueError`, a wrong object shape a `HookTrialError`.
    """
    if not output.strip():
        return None, ""
    data = json.loads(output.decode("utf-8"))
    details = data.get("hookSpecificOutput") if isinstance(data, dict) else None
    decision = details.get("permissionDecision") if isinstance(details, dict) else None
    if not isinstance(details, dict) or not isinstance(decision, str):
        raise HookTrialError("no permissionDecision field")
    return decision, str(details.get("permissionDecisionReason", ""))


def _detail(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[-1][:DETAIL_LIMIT] if lines else "no message"


def hook_trial(d: Deployment, run: RunHook | None = None) -> list[str]:
    """Runs the hook on the trial inputs; returns problems, an empty list means a passed trial.

    The hook starts as a child process with the command from `hook_command`, in the workspace
    directory and with the environment of this process. A hook turned off in the config is not
    run.
    """
    if not d.hook.enabled:
        return []
    run = _run_hook if run is None else run
    command = hook_command(d)
    harmless, denied = hook_trial_inputs(d)
    if harmless is None:
        return [
            "every trial command ("
            + ", ".join(HARMLESS_COMMANDS)
            + ") matches a shell rule from the config; the trial cannot run"
        ]
    problems: list[str] = []
    for label, text, must_deny in (
        ("harmless command", harmless, False),
        ("command denied by a rule", denied, True),
    ):
        stdin = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": SHELL_TOOL,
                "tool_input": {"command": text},
            }
        ).encode("utf-8")
        try:
            result = run(command, stdin, d.root.absolute())
        except subprocess.TimeoutExpired:
            problems.append(f"{label}: the hook did not finish within {HOOK_TIMEOUT_S} s")
            continue
        except OSError as error:
            problems.append(
                f"{label}: could not start `{' '.join(command)}` ({type(error).__name__})"
            )
            continue
        if result.code != 0:
            detail = _detail(result.stderr.decode("utf-8", errors="replace"))
            problems.append(f"{label}: the hook exited with code {result.code} ({detail})")
            continue
        try:
            decision, reason = _hook_decision(result.stdout)
        except (ValueError, HookTrialError):
            problems.append(f"{label}: the hook output is not a decision object in JSON")
            continue
        if must_deny and decision != "deny":
            problems.append(f"{label}: the hook did not deny (decision: {decision or 'none'})")
        elif not must_deny and decision is not None:
            problems.append(
                f"{label}: the hook did not let it through (decision: {decision}; "
                f"{_detail(reason)})"
            )
    return problems


def _require_hook_trial(d: Deployment) -> None:
    problems = hook_trial(d)
    if problems:
        raise HookTrialError(
            "The hook trial failed, settings were not written. "
            + "; ".join(problems)
            + ". A failing hook blocks every shell command of the assistant. Remove the cause "
            f"or turn the hook off (`[hook] enabled = false` in {d.layout.config_file}) "
            "and write the rules again."
        )


def project_permissions(d: Deployment) -> dict[str, Any]:
    """The `permissions` key: the lists of `project_rules`, `DISABLED_MODES` and, when the
    deployment turns it on, `READ_BLOCK`.

    Per https://code.claude.com/docs/en/settings-reference
    (`permissions.disableBypassPermissionsMode`), the value `"disable"` keeps every session out
    of `bypassPermissions` mode, also one started with `--dangerously-skip-permissions`, and makes
    a subagent ignore `permissionMode: bypassPermissions`; the key is accepted in any settings
    file. Auto mode stays available (`disableAutoMode` is not written).

    Per the same page (`permissions.blockReadsOutsideWorkingDirectories`, "Sandboxed commands
    under the block"; Claude Code v2.1.257 or newer), `READ_BLOCK` set to `true` makes Read, Grep,
    Glob and LSP refuse paths outside the working directories in every mode, apart from the files
    Claude Code needs under `~/.claude`. With the sandbox on, sandboxed commands lose read access
    to the home directory and to `/home`, `/root`, `/mnt`, `/media`, `/run/media`, `/srv` and the
    macOS volume roots, apart from the working directories, the session temp directory and the
    parts of `~/.claude` commands need; `allowRead` entries and directories added in repository
    settings do not count while the block is on. It is off by default because tools installed in
    the home directory, such as Poetry, then need `allowRead` entries in user or managed settings.
    """
    block = {READ_BLOCK: True} if d.rules.block_reads_outside_workspace else {}
    return {**project_rules(d), **DISABLED_MODES, **block}


def project_settings(d: Deployment) -> dict[str, Any]:
    settings: dict[str, Any] = {
        "$schema": SCHEMA_URL,
        "permissions": project_permissions(d),
        "env": dict(FIXED_ENV),
    }
    for key, value in (("sandbox", project_sandbox(d)), ("hooks", project_hooks(d))):
        if value is not None:
            settings[key] = value
    return settings


def _split(rule: str) -> tuple[str, str]:
    """Tool and pattern of the rule `Tool(pattern)`."""
    tool, _, rest = rule.partition("(")
    return tool, rest.removesuffix(")")


def _listing(items: Sequence[str]) -> str:
    return ", ".join(f"`{item}`" for item in items)


def describe_rules(d: Deployment) -> list[str]:
    """Effects of the rules in a few lines, for the consent question before a write
    (`machine` command).

    Every number and name comes from the generator output (`project_settings`, `local_rules`,
    `local_sandbox`), so the description changes together with the rules. The rules of this
    machine are only counted: they carry absolute paths.
    """
    whole = project_settings(d)
    permissions: dict[str, Any] = whole["permissions"]
    deny = [_split(r) for r in permissions["deny"]]
    ask = [_split(r) for r in permissions["ask"]]
    # A pattern denied only to `Edit` (the results directory) stays readable.
    read_closed = {pattern for tool, pattern in deny if tool not in (SHELL_TOOL, "Edit")}
    file_patterns = [p for tool, p in deny if tool != SHELL_TOOL and p in read_closed]
    edit_only = _unique(p for tool, p in deny if tool == "Edit" and p not in read_closed)
    typed = {
        rule: pattern
        for pattern in d.closed.file_patterns
        for rule in file_type_shell_rules(pattern)
        if rule in permissions["deny"]
    }
    shell = [pattern for tool, pattern in deny if tool == SHELL_TOOL]
    contains = _unique(
        p.strip("*") for p in shell if p.startswith("*") and f"{SHELL_TOOL}({p})" not in typed
    )
    named = _unique(typed.values())
    starts = _unique(p.removesuffix(":*") for p in shell if not p.startswith("*"))
    asked_files = _unique(p for tool, p in ask if tool != SHELL_TOOL)
    asked_commands = _unique(p.removesuffix(":*") for tool, p in ask if tool == SHELL_TOOL)
    patterns = _unique(file_patterns)
    description = [
        f"{heading} ({len(items)}): {_listing(items)}."
        for heading, items in (
            ("Closed to the assistant's file tools, path and file patterns", patterns),
            ("Closed to edits by the assistant's file tools, reads stay open", edit_only),
            ("The assistant's shell denies a command that contains the fragment", contains),
            (
                (
                    "The assistant's shell denies a command with a file name of the type, at the "
                    "end or before a space, a separator, a parenthesis or a quote"
                ),
                named,
            ),
            ("The assistant's shell denies a command that starts with", starts),
            ("Consent asked before editing files", asked_files),
            ("Consent asked before commands", asked_commands),
        )
    ]
    description.append(
        f"{len(permissions['allow'])} kinds of commands from the allow list pass without asking."
    )
    description.extend(
        f"Permission setting `{key}`: `{value}`."
        for key, value in permissions.items()
        if key in DISABLED_MODES
    )
    if permissions.get(READ_BLOCK) is True:
        sandboxed = "; sandboxed commands lose read access to the home directory"
        description.append(
            f"Permission setting `{READ_BLOCK}`: `true`. The file tools refuse reads outside the "
            "working directories"
            + (sandboxed if "sandbox" in whole else "")
            + ". Directories and tools outside the workspace need user or managed settings."
        )
    if "sandbox" in whole:
        count = len(whole["sandbox"]["filesystem"]["denyRead"])
        variables = [entry["name"] for entry in whole["sandbox"]["credentials"]["envVars"]]
        description.append(
            f"Shell sandbox: on, {count} project paths without read access; environment "
            f"variables removed from sandboxed commands ({len(variables)}): "
            f"{_listing(variables)}."
        )
        description.append(
            "Shell sandbox: sandboxed commands may not write to "
            f"{_listing(whole['sandbox']['filesystem']['denyWrite'])}; commands excluded from the "
            "sandbox may."
        )
        description.append(
            f"Shell sandbox: `{UNIX_SOCKETS}` is "
            f"`{json.dumps(whole['sandbox']['network'][UNIX_SOCKETS])}`; the sandbox blocks Unix "
            "sockets with its seccomp filter."
        )
    if "hooks" in whole:
        tools = whole["hooks"]["PreToolUse"][0]["matcher"]
        description.append(
            f"Hook before a tool call ({tools}): `{d.layout.hook_file}`; a hook trial precedes "
            "the write, and a failing hook blocks the call."
        )
    local = local_rules(d)
    if local is None or d.local is None:
        description.append(
            f"Rules of this machine: no local config, {LOCAL_SETTINGS} stays unchanged."
        )
    else:
        paths = len(_closed_paths(d, d.local))
        sandbox = local_sandbox(d)
        description.append(
            f"Rules of this machine ({LOCAL_SETTINGS}): {len(local)} deny rules for {paths} "
            "closed paths (vault and extra paths)"
            + (f" and {len(sandbox)} sandbox paths" if sandbox is not None else "")
            + "; missing entries are added, existing ones stay."
        )
    description.append(f"File {PROJECT_SETTINGS} is written whole from the deployment config.")
    return description


def to_json(data: object) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def project_settings_text(d: Deployment) -> str:
    """Exact content of `.claude/settings.json`."""
    return to_json(project_settings(d))


def _path_shell_rules(path: str, others: Sequence[str]) -> list[str]:
    """Shell rules for a path; `*path*` only when it is not a prefix of another path."""
    if any(o.startswith(path) for o in others if o != path):
        return [f"Bash(*{path}{end})" for end in PATH_DELIMITERS]
    return [f"Bash(*{path}*)"]


def _closed_paths(d: Deployment, local: Local) -> list[str]:
    """Vault and extra closed paths of this machine; an error when one covers the project."""
    root = d.root.absolute()
    closed = _unique([str(local.vault.mount), *(str(p) for p in local.extra_paths)])
    for path in closed:
        candidate = Path(path)
        if path == "/" or candidate == root or candidate in root.parents:
            raise DeploymentError(
                f"Closed path {path} covers the workspace {root}; the rule would block the "
                "whole project"
            )
    return closed


def closed_list(d: Deployment) -> list[str]:
    """Everything the config closes to the assistant, as a list for review roles.

    Absolute paths of this machine (vault, extra paths), the intermediate directory, the secret
    files and the row-level file patterns. Requires the local config: a list without the vault
    would look complete.
    """
    return _unique(
        [
            *_closed_paths(d, d.require_local()),
            _intermediate(d),
            *d.closed.secret_files,
            *d.closed.file_patterns,
        ]
    )


def local_sandbox(d: Deployment) -> list[str] | None:
    """`sandbox.filesystem.denyRead` entries with the paths of this machine.

    `None` when the sandbox is off or there is no local config. A path starting with `/` is
    absolute in sandbox settings and covers everything under the directory
    (https://code.claude.com/docs/en/settings-reference, "Sandbox path prefixes").
    """
    if not d.sandbox.enabled or d.local is None:
        return None
    return _closed_paths(d, d.local)


def local_rules(d: Deployment) -> list[str] | None:
    """`deny` rules for the paths of this machine; `None` when there is no local config."""
    if d.local is None:
        return None
    root = d.root.absolute()
    closed = _closed_paths(d, d.local)
    deny: list[str] = []
    for path in closed:
        deny.extend(f"{tool}(/{path}/**)" for tool in PATH_TOOLS)
    root_name = root.name
    full_root = str(root)
    for path in closed:
        deny.extend(_path_shell_rules(path, [full_root, *closed]))
    deny.append(f"Bash(*{root_name}/{_intermediate(d)}*)")
    for extra in d.local.extra_paths:
        last = extra.name
        others = [o for o in [full_root, *closed] if o != str(extra)]
        if last and not any(last in o for o in others):
            deny.append(f"Bash(*{last}*)")
    return _unique(deny)


def read_settings(file: Path) -> dict[str, Any]:
    if not file.exists():
        return {}
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise SettingsError(f"{file.name}: invalid JSON ({error})") from error
    if not isinstance(data, dict):
        raise SettingsError(f"{file.name}: a JSON object was expected")
    return data


def _deny_list(data: dict[str, Any], name: str) -> list[str]:
    permissions = data.get("permissions", {})
    if not isinstance(permissions, dict):
        raise SettingsError(f"{name}: permissions must be an object")
    deny = permissions.get("deny", [])
    if not isinstance(deny, list) or not all(isinstance(x, str) for x in deny):
        raise SettingsError(f"{name}: permissions.deny must be a list of strings")
    return list(deny)


def merge_local(
    data: dict[str, Any], rules: Sequence[str], name: str = LOCAL_SETTINGS
) -> tuple[dict[str, Any], list[str]]:
    """Adds missing rules to `permissions.deny`; the rest of the settings stays untouched."""
    deny = _deny_list(data, name)
    missing = [r for r in _unique(rules) if r not in deny]
    result = copy.deepcopy(data)
    permissions = result.setdefault("permissions", {})
    permissions["deny"] = [*deny, *missing]
    return result, missing


def _deny_read_list(data: dict[str, Any], name: str) -> list[str]:
    node: Any = data
    for i, key in enumerate(DENY_READ_PATH[:-1]):
        node = node.get(key, {})
        if not isinstance(node, dict):
            raise SettingsError(f"{name}: {'.'.join(DENY_READ_PATH[: i + 1])} must be an object")
    entries = node.get(DENY_READ_PATH[-1], [])
    if not isinstance(entries, list) or not all(isinstance(x, str) for x in entries):
        raise SettingsError(f"{name}: {'.'.join(DENY_READ_PATH)} must be a list of strings")
    return list(entries)


def merge_sandbox(
    data: dict[str, Any], paths: Sequence[str], name: str = LOCAL_SETTINGS
) -> tuple[dict[str, Any], list[str]]:
    """Adds missing paths to `sandbox.filesystem.denyRead`; the rest stays untouched.

    Claude Code joins this list from all settings files of the session
    (https://code.claude.com/docs/en/settings-reference, `sandbox.filesystem.denyRead`), so local
    entries add to the project entries instead of replacing them.
    """
    present = _deny_read_list(data, name)
    missing = [p for p in _unique(paths) if p not in present]
    result = copy.deepcopy(data)
    node = result
    for key in DENY_READ_PATH[:-1]:
        node = node.setdefault(key, {})
    node[DENY_READ_PATH[-1]] = [*present, *missing]
    return result, missing


def write_atomic(file: Path, text: str) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    mode = file.stat().st_mode & 0o777 if file.exists() else 0o644
    descriptor, temporary = tempfile.mkstemp(dir=file.parent, prefix=f".{file.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, file)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def _local_config_note(d: Deployment, variable: str) -> str:
    """Note of `check` when the local config is missing; it changes no exit code.

    A git worktree has no copy of the file, which stays outside git, so a session there needs the
    variable that names the file of the main checkout. With the hook on and the deployment not
    declared as one without a local config, the hook denies every shell command; the hook trial
    of `--check` then fails, and its line carries the hook's reason with the switch.
    """
    checked = (
        f"No local config ({d.local_file}): only the project part was checked, not "
        f"{LOCAL_SETTINGS}."
    )
    if d.hook.without_local_config:
        return (
            f"{checked} The shared config declares a deployment without one "
            "(`[hook] without_local_config`)."
        )
    state = "is set" if os.environ.get(variable) else "is not set"
    return (
        f"{checked} `{variable}` {state}; a git worktree has no copy of the file, so point the "
        "variable to the file of the main checkout."
    )


def check(
    d: Deployment, directory: Path, *, local_config_variable: str = LOCAL_CONFIG_ENV
) -> tuple[list[str], list[str]]:
    """Returns `(problems, notes)`; no problems means the saved files match.

    `local_config_variable` is the variable the config reader takes the local file from; the note
    on a missing local config names it.
    """
    problems: list[str] = []
    notes: list[str] = []
    file = directory / PROJECT_SETTINGS
    expected = project_settings_text(d)
    if not file.is_file():
        problems.append(f"{PROJECT_SETTINGS}: file missing")
    elif file.read_bytes() != expected.encode("utf-8"):
        try:
            whole: dict[str, Any] | None = read_settings(file)
        except SettingsError as error:
            problems.append(str(error))
            whole = None
        if whole is not None:
            saved = whole.get("permissions", {})
            model_whole = project_settings(d)
            model: dict[str, Any] = model_whole["permissions"]
            for name, rules in model.items():
                if not isinstance(rules, list):
                    value = saved.get(name) if isinstance(saved, dict) else None
                    if value != rules:
                        problems.append(
                            f"{PROJECT_SETTINGS}: permissions.{name} is {json.dumps(value)}, "
                            f"generated {json.dumps(rules)}"
                        )
                    continue
                current = saved.get(name, []) if isinstance(saved, dict) else []
                for r in rules:
                    if r not in current:
                        problems.append(f"{PROJECT_SETTINGS}: missing in {name}: {r}")
                for r in current:
                    if r not in rules:
                        problems.append(f"{PROJECT_SETTINGS}: extra in {name}: {r}")
            for key in ("sandbox", "hooks"):
                if whole.get(key) != model_whole.get(key):
                    problems.append(f"{PROJECT_SETTINGS}: key {key} differs from the generated one")
            if not problems:
                problems.append(
                    f"{PROJECT_SETTINGS}: the same rules, but the content differs in bytes "
                    "(order, format or other keys)"
                )
    local = local_rules(d)
    if local is None:
        notes.append(_local_config_note(d, local_config_variable))
    else:
        local_file = directory / LOCAL_SETTINGS
        if not local_file.is_file():
            problems.append(f"{LOCAL_SETTINGS}: file missing")
        else:
            paths = local_sandbox(d) or []
            try:
                local_data = read_settings(local_file)
                deny = _deny_list(local_data, LOCAL_SETTINGS)
                deny_read = _deny_read_list(local_data, LOCAL_SETTINGS)
            except SettingsError as error:
                problems.append(str(error))
            else:
                problems.extend(
                    f"{LOCAL_SETTINGS}: missing in deny: {r}" for r in local if r not in deny
                )
                problems.extend(
                    f"{LOCAL_SETTINGS}: missing in {'.'.join(DENY_READ_PATH)}: {p}"
                    for p in paths
                    if p not in deny_read
                )
                if d.sandbox.enabled:
                    problems.extend(_unix_socket_problems(local_data))
    return problems, notes


def _unix_socket_problems(data: dict[str, Any]) -> list[str]:
    """A `true` under `sandbox.network.allowAllUnixSockets` in the local file: local settings
    rank above project settings, so it undoes the generated `false`."""
    sandbox = data.get("sandbox")
    network = sandbox.get("network") if isinstance(sandbox, dict) else None
    if not isinstance(network, dict) or network.get(UNIX_SOCKETS) is not True:
        return []
    opened = (
        f"{LOCAL_SETTINGS}: sandbox.network.{UNIX_SOCKETS} is true, above the generated false; "
        "sandboxed commands can connect to every Unix socket"
    )
    return [opened]


def _found_file(directory: Path, name: str) -> Path | None:
    """File the import system takes for `name` from one directory on the import path: the
    `__init__` file of a package, else an extension module, a source or a bytecode file, in its
    order; `None` for nothing and for a directory without `__init__`, which any later module beats.

    A new finder each call, so the answer follows the files as they are now; no code runs.
    """
    spec = importlib.machinery.FileFinder(str(directory), *IMPORT_LOADERS).find_spec(name)
    return None if spec is None or spec.origin is None else Path(spec.origin)


def _module_names(directory: Path) -> list[str]:
    """Names the import system can find in the directory: each entry name up to its first dot."""
    try:
        names = sorted(entry.name.partition(".")[0] for entry in directory.iterdir())
    except OSError:
        return []
    return _unique(name for name in names if name.isidentifier())


def _beside_modules(directory: Path) -> tuple[list[str], list[str]]:
    """`(problems, notes)` for the modules of one engine directory: what the import system takes
    before `name.py` (a package directory `name/` or an extension module) is a problem; a
    directory `name/` without `__init__` takes nothing yet and is a note."""
    problems: list[str] = []
    notes: list[str] = []
    for file in sorted(directory.glob("*.py")):
        name = file.stem
        if not name.isidentifier() or name == "__init__":
            continue
        found = _found_file(directory, name)
        if found is not None and found != file:
            problems.append(f"Engine module {file} is shadowed: the import system takes {found}")
        elif (directory / name).is_dir():
            notes.append(
                f"Directory {directory / name} lies next to the engine module {file}; without an "
                "`__init__` file it does not take its place."
            )
    return problems, notes


def _later_entries(root: Path, path: Sequence[str] | None) -> list[str]:
    """Import path entries that a command started in the root reads after the root."""
    if path is None:
        # Unless `PYTHONSAFEPATH` is on, the first entry is the directory this process started
        # in; a command started in the root has the root there instead.
        path = sys.path if sys.flags.safe_path else sys.path[1:]
    return [entry for entry in path if Path(entry or ".").resolve() != root]


def _root_problems(root: Path, later: Sequence[str]) -> list[str]:
    """A module or package in the root that a later import path entry also has, and a startup
    module in the root."""
    problems: list[str] = []
    for name in _module_names(root):
        found = _found_file(root, name)
        if found is None:
            continue
        shown = found.relative_to(root).parts[0]
        if name in STARTUP_MODULES:
            problems.append(
                f"`{shown}` in the workspace root: `site` imports `{name}` at interpreter start-up "
                "from the first directory on the import path that has it, and the `.pth` entry of "
                "an editable install puts the root on that path"
            )
            continue
        other = importlib.machinery.PathFinder.find_spec(name, list(later))
        if other is not None:
            where = other.origin or ", ".join(other.submodule_search_locations or ())
            problems.append(
                f"`{shown}` in the workspace root shadows the module `{name}` from {where} for a "
                "command started in the root without `PYTHONSAFEPATH`"
            )
    return problems


def engine_shadowing(
    d: Deployment, *, engine: Path | None = None, path: Sequence[str] | None = None
) -> tuple[list[str], list[str]]:
    """`(problems, notes)` of `rules --check` about files that take the place of the engine or of
    a module it imports:

    - next to an engine module, in the directory the engine loads from and in its copy in the
      workspace, a package directory or an extension module of the same name, which the import
      system takes before `name.py` (`_beside_modules`);
    - in the workspace root, a module or package whose name an import path entry after the root
      also has (`path`, by default `sys.path`): a command started in the root without
      `PYTHONSAFEPATH` imports the root one (`_root_problems`);
    - in the workspace root, `sitecustomize` or `usercustomize` (`STARTUP_MODULES`);
    - the engine loading from a directory other than its copy in the workspace; without a copy,
      the directory is a note.

    `engine` is the directory the engine loads from, by default that of this module. The check
    reads only file names and runs no project code. It runs in the interpreter it judges, so a
    replaced `rules` module, or a module it imports, defeats it; it does not see a planted
    `__pycache__` file, an edit in place, a `.pth` file or a change made after it ran.
    """
    root = d.root.resolve()
    engine = (Path(__file__).parent if engine is None else engine).resolve()
    copy = root / ENGINE_PACKAGE
    found = _found_file(root, ENGINE_PACKAGE)
    problems: list[str] = []
    notes: list[str] = []
    if found is None or found.parent != copy:
        notes.append(f"The engine loads from {engine}; the workspace has no copy of it.")
    elif engine != copy:
        problems.append(
            f"The engine loads from {engine}, not from its copy in the workspace ({copy}); the "
            "two may differ"
        )
    for directory in (engine, *((copy,) if copy.is_dir() and copy != engine else ())):
        beside_problems, beside_notes = _beside_modules(directory)
        problems.extend(beside_problems)
        notes.extend(beside_notes)
    problems.extend(_root_problems(root, _later_entries(root, path)))
    return problems, notes


def _results_directory(d: Deployment) -> str | None:
    """Creates the results directory when it is missing; returns the line for the description,
    `None` when the directory exists.

    The documentation disagrees on a `denyWrite` entry for a path that does not exist: one passage
    says it has no effect until the path exists, another that a placeholder file holds it
    (`project_sandbox`). With the directory in place neither applies (from the documentation, not
    from a trial). A path that exists and is not a directory, such as a placeholder left by a
    killed session, is an error and nothing is written.
    """
    results = d.results_dir
    if results.is_dir():
        return None
    try:
        results.mkdir(parents=True)
    except OSError as error:
        raise SettingsError(
            f"Results directory {results} cannot be created ({type(error).__name__}); a file "
            "there may be a 0-byte placeholder of the sandbox left by a session that was killed. "
            "Close the Claude Code sessions of this workspace, remove it and write again."
        ) from error
    return f"Results directory {results}: created."


def write(d: Deployment, directory: Path) -> list[str]:
    """Writes both files (local first), after creating the results directory when it is missing
    (`_results_directory`); returns a description of what was done.

    With the hook on, a hook trial precedes the write; `HookTrialError` means nothing was written.
    """
    description: list[str] = []
    if d.hook.enabled:
        _require_hook_trial(d)
        description.append(
            "Hook trial: passed (harmless command let through, denied command denied)."
        )
    sandbox_count = 0
    local = local_rules(d)
    if local is None:
        description.append(
            f"No local config ({d.local_file}): {LOCAL_SETTINGS} unchanged, writing only the "
            "project part."
        )
        new_local = None
    else:
        local_file = directory / LOCAL_SETTINGS
        merged, added = merge_local(read_settings(local_file), local)
        paths = local_sandbox(d)
        if paths is not None:
            merged, added_paths = merge_sandbox(merged, paths)
            sandbox_count = len(added_paths)
        new_local = (local_file, to_json(merged), len(added))
    text = project_settings_text(d)
    # After everything that can fail on reading, so that an error leaves the workspace as it was.
    created = _results_directory(d)
    if created is not None:
        description.append(created)
    if new_local is not None:
        local_file, content, count = new_local
        if count or sandbox_count or not local_file.exists():
            write_atomic(local_file, content)
            description.append(f"{LOCAL_SETTINGS}: added {count} rules to deny")
            if sandbox_count:
                description.append(
                    f"{LOCAL_SETTINGS}: added {sandbox_count} paths to {'.'.join(DENY_READ_PATH)}"
                )
        else:
            description.append(f"{LOCAL_SETTINGS}: unchanged")
    write_atomic(directory / PROJECT_SETTINGS, text)
    description.append(f"{PROJECT_SETTINGS}: written")
    return description


def _show(d: Deployment) -> None:
    sys.stdout.write(f"# {SETTINGS_DIR}/{PROJECT_SETTINGS}\n{project_settings_text(d)}")
    local = local_rules(d)
    sys.stdout.write(f"\n# {SETTINGS_DIR}/{LOCAL_SETTINGS}: permissions.deny\n")
    if local is None:
        sys.stdout.write(f"(no local config {d.local_file})\n")
    else:
        sys.stdout.write(to_json(local))
    paths = local_sandbox(d)
    if paths is not None:
        sys.stdout.write(f"\n# {SETTINGS_DIR}/{LOCAL_SETTINGS}: {'.'.join(DENY_READ_PATH)}\n")
        sys.stdout.write(to_json(paths))


def main(
    argv: list[str],
    *,
    deployment: Deployment | None = None,
    local_config_variable: str = LOCAL_CONFIG_ENV,
) -> int:
    """`local_config_variable`: the variable the caller's config reader takes the local file
    from, named by `--check` when the file is missing (`check`)."""
    layout = deployment.layout if deployment is not None else Layout()
    parser = argparse.ArgumentParser(
        prog=layout.command(layout.rules), add_help=True, allow_abbrev=False
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--show", action="store_true", help="print the results (default)")
    mode.add_argument(
        "--check",
        action="store_true",
        help="compare with the saved files and look for files that shadow the engine",
    )
    mode.add_argument(WRITE_FLAG, action="store_true", help="write the settings files")
    parser.add_argument("--dir", type=Path, help="settings directory (default .claude)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_:
        return 0 if exit_.code in (0, None) else EXIT_USAGE
    try:
        d = deployment if deployment is not None else load()
        directory = args.dir or (d.root / SETTINGS_DIR)
        if args.check:
            problems, notes = check(d, directory, local_config_variable=local_config_variable)
            # Also outside `check`: its note on where the engine loads from comes in every
            # workspace without a copy of the engine.
            shadowing, shadowing_notes = engine_shadowing(d)
            problems.extend(shadowing)
            # The note stays out of `check`, whose notes other callers compare; it changes no
            # exit code.
            sandbox_note = (UNIX_SOCKET_NOTE,) if d.sandbox.enabled else ()
            for line in (*notes, *shadowing_notes, *sandbox_note):
                sys.stdout.write(f"{line}\n")
            trial = hook_trial(d)
            if d.hook.enabled:
                sys.stdout.write(f"Hook trial: {'; '.join(trial) if trial else 'passed'}\n")
            if problems or trial:
                if problems:
                    sys.stdout.write("\n".join(problems) + "\n")
                return EXIT_ERROR
            sys.stdout.write("Settings match the deployment config.\n")
            return 0
        if args.write:
            for line in write(d, directory):
                sys.stdout.write(f"{line}\n")
            return 0
        _show(d)
        return 0
    except (DeploymentError, SettingsError, HookTrialError) as error:
        sys.stderr.write(f"Error: {error}\n")
        return EXIT_ERROR
