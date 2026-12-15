"""Claude Code `PreToolUse` hook: the second line of defense behind the permission rules.

The program reads one tool call from standard input and denies it when:

- a shell command (tool `Bash`) matches a shell rule with the name of a closed program or a
  closed path. The patterns are the same `Bash(*...)` rules that `sci_analytics.rules` generates
  from the deployment config, but read from the config on every call, so the hook also works
  when the saved settings files are stale or a rule did not fire;
- a shell command arrives while the local deployment config is missing and the shared config
  does not declare a deployment without one (`hook.without_local_config`): the rules for the
  vault and the extra closed paths come from that file, so without it the hook cannot tell which
  command reaches them (`MISSING_LOCAL` chooses between this denial and a warning);
- a subagent call (tool `Agent`) carries no explicit model and its type is on the list
  `hook.require_subagent_model` of the deployment config (`"*"` means every call).

Input and output format according to https://code.claude.com/docs/en/hooks:

- input: a JSON object with the fields `tool_name` and `tool_input` ("PreToolUse input"); for
  `Bash` the field `tool_input.command`, for `Agent` the fields `prompt`, `description`,
  `subagent_type` and the optional `model`;
- denial: exit code 0 and a `hookSpecificOutput` object with `hookEventName: "PreToolUse"`,
  `permissionDecision: "deny"` and `permissionDecisionReason` ("PreToolUse decision control");
  the assistant reads the reason;
- no decision: exit code 0 without output, the call goes the usual permission way; the hook
  approves nothing;
- warning (only with `MISSING_LOCAL = WARN`): exit code 0 and an object with `systemMessage`,
  a "warning message shown to the user" ("JSON output"), and `hookSpecificOutput` with
  `additionalContext`, added to the assistant's context, without `permissionDecision`; the call
  goes the usual permission way;
- internal error: exit code 2 and a message on standard error, which also blocks the call
  ("Exit code 2").

The hook fails toward denial: unreadable input, a missing field, an unreadable config or a
missing local config end in a denial. The denial reason names the rule, never the command text.
The hook reads no file except the deployment config and writes nothing.

Run (the settings entry comes from `sci_analytics.rules.project_hooks`):
`python3 -I <root>/sci_analytics/hook.py`. Requires Python 3.11 or newer and only the standard
library.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, TextIO

if __package__ in (None, ""):
    # Run as a file: the workspace root goes to the end of the import path, after the standard
    # library, so that a file from the workspace cannot shadow a standard module.
    sys.path.append(str(Path(__file__).resolve().parent.parent))

from sci_analytics import deployment, rules
from sci_analytics.deployment import Deployment, DeploymentError

SHELL_TOOL = rules.SHELL_TOOL
SUBAGENT_TOOL = rules.SUBAGENT_TOOL
ANY_TYPE = "*"
RULE_PREFIX = f"{SHELL_TOOL}(*"
BLOCK_CODE = 2
PREAMBLE = "Hook denial (second line of defense)"
CLOSING = "Do not work around the denial; report it to the user."
CAUTION_PREAMBLE = "Hook warning (second line of defense)"
DENY = "deny"
WARN = "warn"
# Answer to a shell command when the local config is missing and the shared config does not
# declare a deployment without one. The other variant is a change of this line; with `WARN` the
# hook trial of `sci_analytics.rules` reports the warning as output that is not a decision
# object until its reader accepts output without `permissionDecision`.
MISSING_LOCAL = DENY


@dataclass(frozen=True)
class Denial:
    reason: str


@dataclass(frozen=True)
class Caution:
    """A warning without a decision: the call goes the usual permission way."""

    reason: str


def shell_rules(d: Deployment) -> tuple[str, ...]:
    """`Bash(*...)` rules from the generator: closed programs and closed paths.

    Prefix rules (`Bash(python:*)`) stay with the permission system: they need parsing of a
    compound command, which the hook does not pretend to do.
    """
    every = [*rules.project_rules(d)["deny"], *(rules.local_rules(d) or [])]
    return tuple(r for r in every if r.startswith(RULE_PREFIX) and r.endswith(")"))


def _regex(rule: str) -> re.Pattern[str]:
    """Rule pattern as a regular expression: `*` is any text, multi-line too."""
    pattern = rule[len(SHELL_TOOL) + 1 : -1]
    return re.compile(".*".join(re.escape(part) for part in pattern.split("*")), re.DOTALL)


def matching_rule(command: str, candidates: Sequence[str]) -> str | None:
    """First rule the whole command matches; `None` when none does."""
    for rule in candidates:
        if _regex(rule).fullmatch(command):
            return rule
    return None


def _denial(text: str) -> Denial:
    return Denial(f"{PREAMBLE}: {text}. {CLOSING}")


def _missing_local(d: Deployment) -> Denial | Caution | None:
    """Answer when the local config is missing and the shared config does not declare a
    deployment without one; `None` otherwise."""
    if d.local is not None or d.hook.without_local_config:
        return None
    missing = "the local config is missing and with it the vault and extra-path rules"
    # The path goes last: the hook trial of `sci_analytics.rules` shows only the start of a
    # reason, and the switch must stay in it.
    switch = (
        "where no local config exists by design, set `[hook] without_local_config = true` in "
        f"{d.layout.config_file}; missing file: {d.local_file}"
    )
    if MISSING_LOCAL == WARN:
        return Caution(f"{CAUTION_PREAMBLE}: {missing}; only the shared rules apply; {switch}.")
    return _denial(f"{missing}, so every shell command is denied; {switch}")


def _shell(tool_input: object, d: Deployment) -> Denial | Caution | None:
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return _denial("shell call without a readable `command` field")
    rule = matching_rule(command, shell_rules(d))
    if rule is None:
        return _missing_local(d)
    return _denial(f"the shell command matches the closed zone rule {rule}")


def _subagent(tool_input: object, d: Deployment) -> Denial | None:
    required = d.hook.require_subagent_model
    if not required:
        return None
    if not isinstance(tool_input, dict):
        return _denial("subagent call without a readable `tool_input` field")
    kind = tool_input.get("subagent_type")
    if kind is not None and not isinstance(kind, str):
        return _denial("subagent call with an unreadable `subagent_type` field")
    if ANY_TYPE not in required and kind not in required:
        return None
    model = tool_input.get("model")
    if isinstance(model, str) and model.strip():
        return None
    return _denial(
        "subagent call without an explicit model (`model` field); set the model from the review "
        "profile or the project rules"
    )


def decide(data: object, d: Deployment) -> Denial | Caution | None:
    """Decision for one hook input; `None` means no decision (the usual permission way), and so
    does a `Caution`, which only adds a warning."""
    if not isinstance(data, dict):
        return _denial("hook input is not a JSON object")
    tool = data.get("tool_name")
    if not isinstance(tool, str):
        return _denial("hook input without a `tool_name` field")
    if tool == SHELL_TOOL:
        return _shell(data.get("tool_input"), d)
    if tool == SUBAGENT_TOOL:
        return _subagent(data.get("tool_input"), d)
    return None


def denial_output(denial: Denial) -> str:
    """Decision object in plain ASCII, so that the encoding of the process output does not
    matter."""
    return (
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": denial.reason,
                }
            }
        )
        + "\n"
    )


def caution_output(caution: Caution) -> str:
    """Warning object in plain ASCII: the same text for the user and for the assistant."""
    return (
        json.dumps(
            {
                "systemMessage": caution.reason,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": caution.reason,
                },
            }
        )
        + "\n"
    )


def output(decision: Denial | Caution) -> str:
    if isinstance(decision, Caution):
        return caution_output(decision)
    return denial_output(decision)


def _resolve(raw: bytes) -> Denial | Caution | None:
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return _denial("hook input is not valid JSON in UTF-8")
    try:
        return decide(data, deployment.load())
    except DeploymentError as error:
        return _denial(f"the deployment config is unreadable ({error})")


def main(stdin: BinaryIO | None = None, stdout: TextIO | None = None) -> int:
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        decision = _resolve(stdin.read())
        if decision is not None:
            stdout.write(output(decision))
        return 0
    except Exception as error:  # noqa: BLE001 - every hook error must block the call
        # The message gives only the error kind: its text could repeat the command.
        sys.stderr.write(f"{PREAMBLE}: internal hook error ({type(error).__name__}).\n")
        return BLOCK_CODE


if __name__ == "__main__":
    sys.exit(main())
