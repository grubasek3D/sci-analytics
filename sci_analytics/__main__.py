"""Command line of the engine: `python -m sci_analytics <command> [options]`.

Commands: `config` (deployment values for shell scripts), `rules` (permission rules generator),
`probe` (denial probe), `machine` (machine setup), `credentials` (database credentials in the
system credential store), `database` (database container), `scan` (pre-commit and pre-send scan),
`evals` (agent evals in new sessions), `closed` (closed paths for review roles), `export` (copy
of the public engine tree) and `demo` (the gate on synthetic data). A command is shown and run
only when its module exists, so a copy of the engine with fewer modules offers fewer commands.

The dispatcher reads the deployment config with `deployment.load()` and hands it to the `main`
of the command module, which returns the exit code. A config error ends with the exit code the
command module uses for it. A command marked as not needing the config (`demo`) gets only its
arguments, and the dispatcher loads no config for it. Command modules load lazily.

A `BelowFloorWarning` (masking threshold below the floor) raised while a command runs goes to
stderr as one `Warning:` line, each time it is raised.
"""

from __future__ import annotations

import importlib
import importlib.util
import shlex
import sys
import warnings
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TextIO

from sci_analytics.deployment import (
    BelowFloorWarning,
    Deployment,
    DeploymentError,
    load,
    shell_variables,
)

EXIT_ERROR = 1
EXIT_USAGE = 2
CONFIG = "config"
SHELL_FLAG = "--shell"
HELP_FLAGS = ("-h", "--help")


@dataclass(frozen=True)
class Command:
    """Engine command: module with `main(argv, *, deployment)` and the exit code the module
    returns on a deployment config error. With `needs_config` false the module has `main(argv)`
    and the dispatcher loads no config."""

    module: str
    config_error: int
    needs_config: bool = True


COMMANDS: dict[str, Command] = {
    "rules": Command("sci_analytics.rules", EXIT_ERROR),
    "probe": Command("sci_analytics.probe", EXIT_USAGE),
    "machine": Command("sci_analytics.machine", EXIT_ERROR),
    "credentials": Command("sci_analytics.credentials", EXIT_ERROR),
    "database": Command("sci_analytics.database", EXIT_ERROR),
    "scan": Command("sci_analytics.scan", EXIT_USAGE),
    "evals": Command("sci_analytics.evals", EXIT_USAGE),
    "closed": Command("sci_analytics.closed", EXIT_ERROR),
    "export": Command("sci_analytics.export", EXIT_ERROR),
    "demo": Command("sci_analytics.demo", EXIT_ERROR, needs_config=False),
}


def module_exists(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def available() -> list[str]:
    """Command names in usage order: `config`, then each command whose module exists."""
    return [CONFIG, *(name for name, c in COMMANDS.items() if module_exists(c.module))]


def _usage(commands: Sequence[str]) -> str:
    return f"Usage: python -m sci_analytics <{'|'.join(commands)}> [options]\n"


def _config(argv: Sequence[str]) -> int:
    """Prints `NAME=value`; with `--shell` the values are quoted for `eval` in a shell."""
    if any(a != SHELL_FLAG for a in argv):
        sys.stderr.write(f"Usage: python -m sci_analytics {CONFIG} [{SHELL_FLAG}]\n")
        return EXIT_USAGE
    try:
        pairs = shell_variables(load())
    except DeploymentError as error:
        sys.stderr.write(f"Deployment config error: {error}\n")
        return EXIT_ERROR
    quote: Callable[[str], str] = shlex.quote if SHELL_FLAG in argv else str
    for name, value in pairs.items():
        sys.stdout.write(f"{name}={quote(value)}\n")
    return 0


def _run(command: Command, argv: Sequence[str]) -> int:
    config: dict[str, Deployment] = {}
    if command.needs_config:
        try:
            config["deployment"] = load()
        except DeploymentError as error:
            sys.stderr.write(f"Deployment config error: {error}\n")
            return command.config_error
    module = importlib.import_module(command.module)
    code: int = module.main(list(argv), **config)
    return code


def _show_warning(
    message: Warning | str,
    category: type[Warning],
    filename: str,
    lineno: int,
    file: TextIO | None = None,
    line: str | None = None,
) -> None:
    """`BelowFloorWarning` as one line on stderr; any other warning in the standard format."""
    if issubclass(category, BelowFloorWarning):
        sys.stderr.write(f"Warning: {message}\n")
    else:
        text = warnings.formatwarning(message, category, filename, lineno, line)
        (file or sys.stderr).write(text)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    commands = available()
    if args and args[0] in HELP_FLAGS:
        sys.stdout.write(_usage(commands))
        return 0
    if not args or args[0] not in commands:
        sys.stderr.write(_usage(commands))
        return EXIT_USAGE
    name, rest = args[0], args[1:]
    with warnings.catch_warnings():
        warnings.showwarning = _show_warning
        # The command line shows this warning even when a filter from outside would hide it.
        warnings.simplefilter("always", BelowFloorWarning)
        if name == CONFIG:
            return _config(rest)
        return _run(COMMANDS[name], rest)


if __name__ == "__main__":
    sys.exit(main())
