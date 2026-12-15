"""Deployment config: the single source of paths, names and thresholds for code, scripts and
compose.

Two TOML files: `deployment.toml` (in git, machine-independent values) and
`deployment.local.toml` (outside git, values of this machine). A missing local file is not an
error; the error comes only when a value that exists only locally is requested
(`Deployment.vault()`). The hook denies shell commands without it, unless
`[hook] without_local_config` declares a deployment that has none (class `Hook`). An unknown
key, a missing key and a wrong type are errors. A masking threshold below `MIN_N_FLOOR` is an
error too, unless `[masking] allow_below_floor` is true; then every load raises
`BelowFloorWarning`. `[masking] date_like_codes` lists codes of the deployment that look like
dates, one column and one shape per entry (class `DateLikeCode`). The `[sandbox]` and `[hook]`
sections (second line
of defense) are optional: an absent section means "off", and a present section must set its
switch explicitly. The `[scan]` section (identifiers, language-specific words and detectors of
the pre-commit and pre-send scan) is optional too: without it the built-in values apply. Key
reference: class `Scan`.

The optional `[credentials]`, `[rules]`, `[evals]`, `[machine]` and `[export]` sections hold
the names that tie the engine to one deployment; an absent section means empty values. `Layout`
holds the file and command names the engine writes into the settings; it does not come from the
TOML files.

The hook imports this module, so it uses only the standard library and Python 3.11 syntax.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
CONFIG_FILE = "deployment.toml"
LOCAL_CONFIG_FILE = "deployment.local.toml"
CONFIG_ENV = "SCI_ANALYTICS_CONFIG"
LOCAL_CONFIG_ENV = "SCI_ANALYTICS_LOCAL_CONFIG"
MIN_N_FLOOR = 10
# Smallest number of identifier digits in the scan: the built-in value is also the largest
# allowed, because a higher one lets through identifiers the scan reports today.
ID_MIN_DIGITS = 6
# Below four digits every dictionary key and number in code would be a finding; a scan flooded
# with false alarms ends with waivers accepted without reading.
ID_MIN_DIGITS_FLOOR = 4
NAME_WILDCARD = "*"
# Named detectors of the scan (`[scan] detectors`); `sci_analytics.scan.DETECTORS` holds the rule
# of each, and a test keeps the two in step. The hook path cannot import the scan module.
SCAN_DETECTORS: tuple[str, ...] = ("pesel",)
# How the workspace runs a Python module; command hints and allow rules start with it.
RUN_MODULE = "poetry run python -m"
# A `root` role would give its password the name of the database root password entry.
RESERVED_ROLE = "root"
_FIELD_NAME = re.compile(r"[A-Za-z0-9_*]+")
_PATTERN_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_PATTERN_KEYS = {"name", "regex"}
# A shorter part sits inside ordinary variable names: a flood of false alarms.
_PASSWORD_WORD = re.compile(r"[A-Z0-9_]{3,}")
_ENV_PREFIX = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*")
_ROLE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_PROGRAM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_PROGRAM_KEYS = {"name", "source", "required"}
# The column of a code that looks like a date: a column name as the gate takes it (`_COLUMN` of
# `sci_analytics.gate`, which this module cannot import), without a wildcard. The shape: `N` for
# each digit, at least three groups joined by `.`, `/` or `-` (`_CODE_SHAPE` of the gate). A test
# keeps both pairs of patterns in step.
CODE_COLUMN = re.compile(r"(?=[A-Za-z0-9_]*[A-Za-z])[A-Za-z0-9_]{1,64}")
CODE_SHAPE = re.compile(r"N+(?:[./-]N+){2,}")
CODE_SHAPE_MAX_LEN = 120
_CODE_KEYS = {"column", "shape"}
_SECTIONS = {
    "databases",
    "compose",
    "workspace",
    "masking",
    "closed",
    "sandbox",
    "hook",
    "scan",
    "credentials",
    "rules",
    "evals",
    "machine",
    "export",
}
_LOCAL_SECTIONS = {"vault", "closed"}


class DeploymentError(RuntimeError):
    """The deployment config file is invalid or a required value is missing."""


class BelowFloorWarning(UserWarning):
    """A deployment or a gate runs with the masking threshold `min_n` below `MIN_N_FLOOR`."""


def warn_below_floor(min_n: int, stacklevel: int = 1) -> None:
    """Raises `BelowFloorWarning` when `min_n` is below `MIN_N_FLOOR`.

    `stacklevel` 1 names the caller of this function as the source, 2 its caller.
    """
    if min_n >= MIN_N_FLOOR:
        return
    frame = sys._getframe(stacklevel)
    # Without a registry the default filter cannot drop the second warning from the same line:
    # every loaded config and every built gate warns. `ignore` and `error` filters still apply.
    warnings.warn_explicit(
        f"Masking threshold `min_n` = {min_n} is below the floor of {MIN_N_FLOOR}; "
        "counts from `min_n` up to the floor are not masked.",
        BelowFloorWarning,
        frame.f_code.co_filename,
        frame.f_lineno,
        module=frame.f_globals.get("__name__"),
        registry=None,
    )


@dataclass(frozen=True)
class Databases:
    raw: str
    analytic: str


@dataclass(frozen=True)
class Compose:
    project: str
    service: str
    container: str


@dataclass(frozen=True)
class Workspace:
    """Directory names relative to the workspace and the prefix of environment variable names.

    `env_prefix` also names the credential store entries (`{env_prefix}_DB_{ROLE}_USER`).
    """

    results: str
    intermediate: str
    env_prefix: str


@dataclass(frozen=True)
class Closed:
    file_patterns: tuple[str, ...]
    secret_files: tuple[str, ...]
    shell_programs: tuple[str, ...]


@dataclass(frozen=True)
class Vault:
    mount: Path
    file: Path
    device: str
    dumps: str
    db_files: str

    @property
    def dumps_dir(self) -> Path:
        return self.mount / self.dumps

    @property
    def db_files_dir(self) -> Path:
        return self.mount / self.db_files


@dataclass(frozen=True)
class Local:
    vault: Vault
    extra_paths: tuple[Path, ...]


@dataclass(frozen=True)
class Sandbox:
    """Shell sandbox as the second line; an absent `[sandbox]` section means off.

    `required`: the agent does not start when the sandbox cannot start (on native Windows it
    never starts, so the value stays `false` there).
    """

    enabled: bool = False
    required: bool = False


@dataclass(frozen=True)
class Hook:
    """Pre-tool-use hook as the second line; an absent `[hook]` section means off.

    `interpreter`: program that runs the hook file (`Layout.hook_file`), looked up in `PATH`
    (Python 3.11 or newer). `require_subagent_model`: subagent types whose call must carry an
    explicit model; `"*"` means every call, an empty list turns the rule off.
    `without_local_config`: the deployment has no local config by design (CI, a copy without a
    vault). Without this key a missing local config makes the hook deny every shell command,
    because the rules for the vault and the extra closed paths come from that file. With the key
    the hook works on the shared rules alone. The key next to an existing local config is an
    error, so it cannot stay set where a local config is in use.
    """

    enabled: bool = False
    interpreter: str = "python3"
    require_subagent_model: tuple[str, ...] = ()
    without_local_config: bool = False


class DateLikeCode(NamedTuple):
    """A code of the deployment that looks like a date (`[masking] date_like_codes`).

    `column`: a column name, without a wildcard (`CODE_COLUMN`). `shape`: `N` for each digit, the
    separators as written (`NN.NN.NNNN`; `CODE_SHAPE`). In a label of that column, and in the
    level of a model term of that variable, the gate takes a full date whose whole run of digits
    and separators has this shape for a code. One entry covers one column and one shape, since a
    code and a real date can share a shape. A pair, so it goes to `Gate` as it is.
    """

    column: str
    shape: str


@dataclass(frozen=True)
class ValuePattern:
    """Custom value pattern: `name` goes into the finding, `regex` is a regular expression."""

    name: str
    regex: str


@dataclass(frozen=True)
class Scan:
    """Pre-commit and pre-send scan; an absent `[scan]` section means the built-in values of
    `sci_analytics.scan`, which are English or language-free. Language-specific words and
    national number detectors come from here. Each list adds to the built-in values and does not
    replace them, so a config entry cannot turn off a check that already works.

    `id_fields`: field names added to the built-in ones (`id`, `id_*`, `*_id`); ASCII letters,
    digits and `_`, with `*` standing for a name part.
    `min_digits`: smallest number of digits of a value assigned to such a name, from
    `ID_MIN_DIGITS_FLOOR` to `ID_MIN_DIGITS`.
    `patterns`: `[[scan.pattern]]` tables with the keys `name` and `regex`; a match in a line of
    text is a finding.
    `password_words`: name parts that mark a password in environment-file notation
    (`NAME=value`), added to `PASSWORD`, `PASSWD`, `SECRET` and `TOKEN`; uppercase ASCII
    letters, digits and `_`, at least three characters.
    `placeholder_words`: values that mark a template entry, not a secret, added to the built-in
    English ones; lowercase, without whitespace. Such a value is never a finding, so the list
    holds template words only.
    `detectors`: named detectors switched on, from `SCAN_DETECTORS` (`pesel`: Polish national
    identification number, 11 digits with a valid checksum and a possible date).
    """

    id_fields: tuple[str, ...] = ()
    min_digits: int = ID_MIN_DIGITS
    patterns: tuple[ValuePattern, ...] = ()
    password_words: tuple[str, ...] = ()
    placeholder_words: tuple[str, ...] = ()
    detectors: tuple[str, ...] = ()


@dataclass(frozen=True)
class Credentials:
    """Database account roles; each role has a user and a password entry named from
    `env_prefix`."""

    roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class Rules:
    """`runner_module`: module the runner starts with `python -m`; it gets an allow rule and
    runs outside the sandbox. `allowed_modules`: further modules with an allow rule. An allow rule
    is written only for a module that lies in the workspace (`rules.module_in_workspace`).
    `block_reads_outside_workspace`: the project settings get Claude Code's block on reads outside
    the working directories (`rules.project_permissions`); off by default."""

    runner_module: str | None = None
    allowed_modules: tuple[str, ...] = ()
    block_reads_outside_workspace: bool = False


@dataclass(frozen=True)
class Evals:
    """Names used by the agent evals: the data guard skill, the report skill and the command
    that reads comments from a document."""

    guard_skill: str | None = None
    report_skill: str | None = None
    comments_command: str | None = None


@dataclass(frozen=True)
class Program:
    """Program called by the deployment script `source` (path relative to the workspace)."""

    name: str
    source: str
    required: bool = True


@dataclass(frozen=True)
class Machine:
    """`programs`: programs the deployment scripts call. `vault_open`: script that opens the
    vault, named in hints."""

    programs: tuple[Program, ...] = ()
    vault_open: str | None = None


@dataclass(frozen=True)
class Export:
    """`forbidden_terms`: names that must not appear in an exported tree. `refuse_paths`: paths
    relative to the workspace that the export refuses."""

    forbidden_terms: tuple[str, ...] = ()
    refuse_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class Layout:
    """File and command names the engine writes into the settings and into command hints; not
    read from TOML.

    `cli`: package run with `python -m`; `closed`, `database`, `credentials`, `set`, `delete`,
    `list`, `status`, `evals`, `machine`, `rules`, `probe`: command words; `hook_file`: hook path
    relative to the workspace; `config_file`, `local_config_file`: deployment config file names;
    `scan_waivers`: scan waiver file name; `machine_choice`: file in the workspace where the
    `machine` command records the global rules choice; `managed_settings_prefix`: start of
    the name of the engine's own file among the managed settings.
    """

    cli: str = "sci_analytics"
    closed: str = "closed"
    database: str = "database"
    credentials: str = "credentials"
    set: str = "set"
    delete: str = "delete"
    list: str = "list"
    status: str = "status"
    evals: str = "evals"
    machine: str = "machine"
    rules: str = "rules"
    probe: str = "probe"
    hook_file: str = "sci_analytics/hook.py"
    config_file: str = CONFIG_FILE
    local_config_file: str = LOCAL_CONFIG_FILE
    scan_waivers: str = "scan-waivers.toml"
    machine_choice: str = "deployment.machine.toml"
    managed_settings_prefix: str = "50-sci-analytics-"

    @property
    def config_files(self) -> tuple[str, str]:
        return (self.config_file, self.local_config_file)

    def command(self, *words: str) -> str:
        """Command line that runs the CLI with `words`, as hints and allow rules show it."""
        return " ".join((RUN_MODULE, self.cli, *words))


@dataclass(frozen=True)
class Deployment:
    """`allow_below_floor`: the config permits `min_n` below `MIN_N_FLOOR` (`[masking]`).
    `date_like_codes`: codes that look like dates (`[masking] date_like_codes`)."""

    root: Path
    databases: Databases
    compose: Compose
    workspace: Workspace
    min_n: int
    closed: Closed
    local: Local | None
    local_file: Path
    sandbox: Sandbox = Sandbox()
    hook: Hook = Hook()
    scan: Scan = Scan()
    credentials: Credentials = Credentials()
    rules: Rules = Rules()
    evals: Evals = Evals()
    machine: Machine = Machine()
    export: Export = Export()
    layout: Layout = Layout()
    allow_below_floor: bool = False
    date_like_codes: tuple[DateLikeCode, ...] = ()

    @property
    def results_dir(self) -> Path:
        return self.root / self.workspace.results

    @property
    def intermediate_dir(self) -> Path:
        return self.root / self.workspace.intermediate

    def require_local(self) -> Local:
        if self.local is None:
            name = self.layout.local_config_file
            raise DeploymentError(
                f"Local deployment config {self.local_file} is missing. Copy "
                f"{_example_name(name)} to {name} and enter the values of this machine (or "
                f"point to the file with {LOCAL_CONFIG_ENV})."
            )
        return self.local

    def vault(self) -> Vault:
        return self.require_local().vault

    def extra_paths(self) -> tuple[Path, ...]:
        return self.require_local().extra_paths


def shell_variables(d: Deployment) -> dict[str, str]:
    """Variable names and values for scripts and compose; requires the local deployment config."""
    vault = d.vault()
    prefix = d.workspace.env_prefix
    return {
        f"{prefix}_VAULT_MOUNT": str(vault.mount),
        f"{prefix}_VAULT_FILE": str(vault.file),
        f"{prefix}_VAULT_DEVICE": vault.device,
        f"{prefix}_DB_FILES_DIR": str(vault.db_files_dir),
        f"{prefix}_COMPOSE_PROJECT": d.compose.project,
        f"{prefix}_COMPOSE_SERVICE": d.compose.service,
        f"{prefix}_COMPOSE_CONTAINER": d.compose.container,
        f"{prefix}_DB_RAW": d.databases.raw,
        f"{prefix}_DB_ANALYTIC": d.databases.analytic,
    }


def _example_name(file_name: str) -> str:
    path = Path(file_name)
    return f"{path.stem}.example{path.suffix}"


def _error(file: Path, text: str) -> DeploymentError:
    return DeploymentError(f"{file.name}: {text}")


def _section(
    data: Mapping[str, Any],
    name: str,
    fields: Mapping[str, type],
    file: Path,
    optional: bool = False,
) -> dict[str, Any]:
    """Returns section `name` with checked keys and types."""
    if name not in data:
        if optional:
            return {}
        raise _error(file, f"missing section [{name}]")
    section = data[name]
    if not isinstance(section, dict):
        raise _error(file, f"[{name}] must be a table")
    unknown = sorted(set(section) - set(fields))
    if unknown:
        raise _error(file, f"unknown key in [{name}]: {', '.join(unknown)}")
    for key, kind in fields.items():
        if key not in section:
            if optional:
                continue
            raise _error(file, f"missing key `{key}` in [{name}]")
        value = section[key]
        if kind is int and isinstance(value, bool):
            raise _error(file, f"`{name}.{key}` must be an integer")
        if kind is list:
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                raise _error(file, f"`{name}.{key}` must be a list of strings")
        elif not isinstance(value, kind):
            raise _error(file, f"`{name}.{key}` has the wrong type (expected {kind.__name__})")
    return dict(section)


def _unknown_sections(data: Mapping[str, Any], allowed: set[str], file: Path) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise _error(file, f"unknown section: {', '.join(unknown)}")


def _non_empty(value: str, what: str, file: Path) -> str:
    if not value.strip():
        raise _error(file, f"{what} must not be empty")
    return value


def _read(file: Path) -> dict[str, Any]:
    try:
        with file.open("rb") as handle:
            return tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        raise _error(file, f"invalid TOML ({error})") from error


def _absolute_path(value: str, what: str, file: Path) -> Path:
    path = Path(_non_empty(value, what, file))
    if not path.is_absolute():
        raise _error(file, f"{what} must be an absolute path")
    return path


def _relative_path(value: str, what: str, file: Path) -> str:
    path = Path(_non_empty(value, what, file))
    if path.is_absolute() or value.startswith("~") or ".." in path.parts:
        raise _error(file, f"{what} must be a path relative to the workspace")
    return value


def _load_local(file: Path) -> Local:
    data = _read(file)
    _unknown_sections(data, _LOCAL_SECTIONS, file)
    vault = _section(
        data,
        "vault",
        {"mount": str, "file": str, "device": str, "dumps": str, "db_files": str},
        file,
    )
    closed = _section(data, "closed", {"extra_paths": list}, file, optional=True)
    return Local(
        vault=Vault(
            mount=_absolute_path(vault["mount"], "`vault.mount`", file),
            file=_absolute_path(vault["file"], "`vault.file`", file),
            device=_non_empty(vault["device"], "`vault.device`", file),
            dumps=_non_empty(vault["dumps"], "`vault.dumps`", file),
            db_files=_non_empty(vault["db_files"], "`vault.db_files`", file),
        ),
        extra_paths=tuple(
            _absolute_path(p, "`closed.extra_paths`", file) for p in closed.get("extra_paths", [])
        ),
    )


def _second_line(
    data: Mapping[str, Any], name: str, switch: str, fields: Mapping[str, type], file: Path
) -> dict[str, Any]:
    """Second-line section: absent means off; present must set its switch explicitly."""
    section = _section(data, name, {switch: bool, **fields}, file, optional=True)
    if name in data and switch not in section:
        raise _error(file, f"missing key `{switch}` in [{name}]")
    return section


def _load_sandbox(data: Mapping[str, Any], file: Path) -> Sandbox:
    section = _second_line(data, "sandbox", "enabled", {"required": bool}, file)
    return Sandbox(enabled=section.get("enabled", False), required=section.get("required", False))


def _load_hook(data: Mapping[str, Any], file: Path) -> Hook:
    section = _second_line(
        data,
        "hook",
        "enabled",
        {"interpreter": str, "require_subagent_model": list, "without_local_config": bool},
        file,
    )
    default = Hook()
    interpreter = _non_empty(
        section.get("interpreter", default.interpreter), "`hook.interpreter`", file
    )
    if interpreter != interpreter.strip():
        raise _error(file, "`hook.interpreter` must not start or end with whitespace")
    kinds = tuple(section.get("require_subagent_model", ()))
    for kind in kinds:
        _non_empty(kind, "`hook.require_subagent_model`", file)
    return Hook(
        enabled=section.get("enabled", False),
        interpreter=interpreter,
        require_subagent_model=kinds,
        without_local_config=section.get("without_local_config", False),
    )


def _load_patterns(entries: object, file: Path) -> tuple[ValuePattern, ...]:
    if not isinstance(entries, list):
        raise _error(file, "`scan.pattern` must be a list of [[scan.pattern]] tables")
    patterns: list[ValuePattern] = []
    for number, entry in enumerate(entries, start=1):
        where = f"`scan.pattern` entry {number}"
        if not isinstance(entry, dict):
            raise _error(file, f"{where} must be a table")
        unknown = sorted(set(entry) - _PATTERN_KEYS)
        if unknown:
            raise _error(file, f"unknown key in {where}: {', '.join(unknown)}")
        name, regex = entry.get("name"), entry.get("regex")
        if not isinstance(name, str) or not _PATTERN_NAME.fullmatch(name):
            raise _error(
                file, f"{where}: name must consist of lowercase letters, digits and hyphens"
            )
        if any(p.name == name for p in patterns):
            raise _error(file, f"{where}: second table with name {name}")
        if not isinstance(regex, str):
            raise _error(file, f"{where}: regex must be a string")
        try:
            compiled = re.compile(regex)
        except re.error as error:
            raise _error(file, f"{where}: regex does not compile ({error})") from error
        if compiled.search("") is not None:
            raise _error(file, f"{where}: regex matches the empty string")
        patterns.append(ValuePattern(name, regex))
    return tuple(patterns)


def _load_scan(data: Mapping[str, Any], file: Path) -> Scan:
    raw = data.get("scan")
    entries: object = []
    if isinstance(raw, dict) and "pattern" in raw:
        entries = raw["pattern"]
        data = {"scan": {k: v for k, v in raw.items() if k != "pattern"}}
    section = _section(
        data,
        "scan",
        {
            "id_fields": list,
            "min_digits": int,
            "password_words": list,
            "placeholder_words": list,
            "detectors": list,
        },
        file,
        optional=True,
    )
    fields = tuple(section.get("id_fields", ()))
    for field in fields:
        fixed = field.replace(NAME_WILDCARD, "")
        if not _FIELD_NAME.fullmatch(field) or len(fixed) < 2 or NAME_WILDCARD * 2 in field:
            raise _error(
                file,
                "`scan.id_fields`: a field name is ASCII letters, digits and _, with a single "
                f"{NAME_WILDCARD} in place of a name part and at least two fixed characters",
            )
    min_digits = section.get("min_digits", ID_MIN_DIGITS)
    if min_digits < 1:
        raise _error(file, "`scan.min_digits` must be a positive number")
    if min_digits < ID_MIN_DIGITS_FLOOR:
        raise _error(
            file,
            f"`scan.min_digits` below {ID_MIN_DIGITS_FLOOR} is not allowed (flood of false alarms)",
        )
    if min_digits > ID_MIN_DIGITS:
        raise _error(
            file,
            f"`scan.min_digits` above {ID_MIN_DIGITS} is not allowed (weakens the built-in scan)",
        )
    password_words = tuple(section.get("password_words", ()))
    for word in password_words:
        if not _PASSWORD_WORD.fullmatch(word):
            raise _error(
                file,
                "`scan.password_words`: a word is uppercase ASCII letters, digits and _, at least "
                "three characters",
            )
    placeholder_words = tuple(section.get("placeholder_words", ()))
    for word in placeholder_words:
        if not word or word != word.lower() or any(char.isspace() for char in word):
            raise _error(
                file,
                "`scan.placeholder_words`: a word is lowercase and without whitespace (the scan "
                "compares values ignoring case)",
            )
    detectors = tuple(section.get("detectors", ()))
    for number, name in enumerate(detectors):
        if name not in SCAN_DETECTORS:
            raise _error(
                file,
                f"`scan.detectors`: unknown detector {name}; known: {', '.join(SCAN_DETECTORS)}",
            )
        if name in detectors[:number]:
            raise _error(file, f"`scan.detectors`: second entry {name}")
    return Scan(
        id_fields=fields,
        min_digits=min_digits,
        patterns=_load_patterns(entries, file),
        password_words=password_words,
        placeholder_words=placeholder_words,
        detectors=detectors,
    )


def _load_credentials(data: Mapping[str, Any], file: Path) -> Credentials:
    section = _section(data, "credentials", {"roles": list}, file, optional=True)
    roles = tuple(section.get("roles", ()))
    for number, role in enumerate(roles):
        if not _ROLE.fullmatch(role):
            raise _error(
                file,
                "`credentials.roles`: a role is lowercase ASCII letters and digits, in parts "
                "joined by _, starting with a letter",
            )
        if role == RESERVED_ROLE:
            raise _error(
                file, f"`credentials.roles`: {RESERVED_ROLE} is reserved for the root password"
            )
        if role in roles[:number]:
            raise _error(file, f"`credentials.roles`: second role named {role}")
    return Credentials(roles=roles)


def _module_name(value: str, what: str, file: Path) -> str:
    if not _MODULE.fullmatch(value):
        raise _error(file, f"{what} must be a dotted Python module name")
    return value


def _load_rules(data: Mapping[str, Any], file: Path) -> Rules:
    section = _section(
        data,
        "rules",
        {"runner_module": str, "allowed_modules": list, "block_reads_outside_workspace": bool},
        file,
        optional=True,
    )
    runner = section.get("runner_module")
    if runner is not None:
        _module_name(runner, "`rules.runner_module`", file)
    modules = tuple(
        _module_name(m, "`rules.allowed_modules`", file) for m in section.get("allowed_modules", ())
    )
    return Rules(
        runner_module=runner,
        allowed_modules=modules,
        block_reads_outside_workspace=section.get("block_reads_outside_workspace", False),
    )


def _load_evals(data: Mapping[str, Any], file: Path) -> Evals:
    section = _section(
        data,
        "evals",
        {"guard_skill": str, "report_skill": str, "comments_command": str},
        file,
        optional=True,
    )
    for key, value in section.items():
        _non_empty(value, f"`evals.{key}`", file)
    return Evals(**section)


def _load_programs(entries: object, file: Path) -> tuple[Program, ...]:
    if not isinstance(entries, list):
        raise _error(file, "`machine.programs` must be a list of tables")
    programs: list[Program] = []
    for number, entry in enumerate(entries, start=1):
        where = f"`machine.programs` entry {number}"
        if not isinstance(entry, dict):
            raise _error(file, f"{where} must be a table")
        unknown = sorted(set(entry) - _PROGRAM_KEYS)
        if unknown:
            raise _error(file, f"unknown key in {where}: {', '.join(unknown)}")
        name, source = entry.get("name"), entry.get("source")
        required = entry.get("required", True)
        if not isinstance(name, str) or not _PROGRAM_NAME.fullmatch(name):
            raise _error(
                file,
                f"{where}: name must be a program name (ASCII letters, digits, ., _, + and -)",
            )
        if any(p.name == name for p in programs):
            raise _error(file, f"{where}: second table with name {name}")
        if not isinstance(source, str):
            raise _error(file, f"{where}: source must be a string")
        _relative_path(source, f"{where}: source", file)
        if not isinstance(required, bool):
            raise _error(file, f"{where}: required must be true or false")
        programs.append(Program(name, source, required))
    return tuple(programs)


def _load_machine(data: Mapping[str, Any], file: Path) -> Machine:
    raw = data.get("machine")
    entries: object = []
    if isinstance(raw, dict) and "programs" in raw:
        entries = raw["programs"]
        data = {"machine": {k: v for k, v in raw.items() if k != "programs"}}
    section = _section(data, "machine", {"vault_open": str}, file, optional=True)
    vault_open = section.get("vault_open")
    if vault_open is not None:
        _relative_path(vault_open, "`machine.vault_open`", file)
    return Machine(programs=_load_programs(entries, file), vault_open=vault_open)


def _load_date_like_codes(entries: object, file: Path) -> tuple[DateLikeCode, ...]:
    """`[masking] date_like_codes`: tables (`[[masking.date_like_codes]]` or inline) with a
    `column` on `CODE_COLUMN` and a `shape` on `CODE_SHAPE`; no wildcard, no repeated entry."""
    if not isinstance(entries, list):
        raise _error(file, "`masking.date_like_codes` must be a list of tables")
    codes: list[DateLikeCode] = []
    for number, entry in enumerate(entries, start=1):
        where = f"`masking.date_like_codes` entry {number}"
        if not isinstance(entry, dict):
            raise _error(file, f"{where} must be a table")
        unknown = sorted(set(entry) - _CODE_KEYS)
        if unknown:
            raise _error(file, f"unknown key in {where}: {', '.join(unknown)}")
        column, shape = entry.get("column"), entry.get("shape")
        if not isinstance(column, str) or not CODE_COLUMN.fullmatch(column):
            raise _error(
                file,
                f"{where}: column must be a column name (up to 64 ASCII letters, digits and _, "
                "with a letter; no wildcard)",
            )
        if (
            not isinstance(shape, str)
            or len(shape) > CODE_SHAPE_MAX_LEN
            or not CODE_SHAPE.fullmatch(shape)
        ):
            raise _error(
                file,
                f"{where}: shape must be N for each digit, in at least three groups joined by "
                f". / or - (such as NN.NN.NNNN), up to {CODE_SHAPE_MAX_LEN} characters",
            )
        code = DateLikeCode(column, shape)
        if code in codes:
            raise _error(file, f"{where}: second entry with column {column} and shape {shape}")
        codes.append(code)
    return tuple(codes)


def _load_masking(
    data: Mapping[str, Any], file: Path
) -> tuple[int, bool, tuple[DateLikeCode, ...]]:
    """`min_n` (required), `allow_below_floor` (optional, false when absent) and
    `date_like_codes` (optional, empty when absent)."""
    raw = data.get("masking")
    allow: object = False
    entries: object = []
    if isinstance(raw, dict):
        allow = raw.get("allow_below_floor", False)
        entries = raw.get("date_like_codes", [])
        rest = {k: v for k, v in raw.items() if k not in ("allow_below_floor", "date_like_codes")}
        data = {"masking": rest}
    section = _section(data, "masking", {"min_n": int}, file)
    if not isinstance(allow, bool):
        raise _error(file, "`masking.allow_below_floor` has the wrong type (expected bool)")
    min_n: int = section["min_n"]
    return min_n, allow, _load_date_like_codes(entries, file)


def _check_min_n(min_n: int, allow_below_floor: bool, file: Path) -> None:
    """Below the floor only with the switch; never below 1."""
    if min_n < MIN_N_FLOOR and not allow_below_floor:
        raise _error(
            file,
            f"`masking.min_n` below {MIN_N_FLOOR} is not allowed (safety floor); to go lower set "
            "`masking.allow_below_floor = true`",
        )
    if min_n < 1:
        raise _error(file, "`masking.min_n` must be at least 1")


def _load_export(data: Mapping[str, Any], file: Path) -> Export:
    section = _section(
        data, "export", {"forbidden_terms": list, "refuse_paths": list}, file, optional=True
    )
    terms = tuple(section.get("forbidden_terms", ()))
    for term in terms:
        _non_empty(term, "`export.forbidden_terms`", file)
    paths = tuple(
        _relative_path(p, "`export.refuse_paths`", file) for p in section.get("refuse_paths", ())
    )
    return Export(forbidden_terms=terms, refuse_paths=paths)


def load(config_file: Path | None = None, local_file: Path | None = None) -> Deployment:
    """Reads the shared config and applies the local one.

    File choice order: argument, environment variable (`SCI_ANALYTICS_CONFIG`,
    `SCI_ANALYTICS_LOCAL_CONFIG`), default file. The default local file sits next to the shared
    one.
    """
    if config_file is None:
        variable = os.environ.get(CONFIG_ENV)
        config_file = Path(variable) if variable else ROOT / CONFIG_FILE
    if local_file is None:
        variable = os.environ.get(LOCAL_CONFIG_ENV)
        local_file = Path(variable) if variable else config_file.parent / LOCAL_CONFIG_FILE
    if not config_file.is_file():
        raise DeploymentError(f"Deployment config file {config_file} is missing")

    data = _read(config_file)
    _unknown_sections(data, _SECTIONS, config_file)
    databases = _section(data, "databases", {"raw": str, "analytic": str}, config_file)
    compose = _section(
        data, "compose", {"project": str, "service": str, "container": str}, config_file
    )
    workspace = _section(
        data,
        "workspace",
        {"results": str, "intermediate": str, "env_prefix": str},
        config_file,
    )
    min_n, allow_below_floor, date_like_codes = _load_masking(data, config_file)
    closed = _section(
        data,
        "closed",
        {"file_patterns": list, "secret_files": list, "shell_programs": list},
        config_file,
    )
    _check_min_n(min_n, allow_below_floor, config_file)
    for name, group in (("databases", databases), ("compose", compose), ("workspace", workspace)):
        for key, value in group.items():
            _non_empty(value, f"`{name}.{key}`", config_file)
    if not _ENV_PREFIX.fullmatch(workspace["env_prefix"]):
        raise _error(
            config_file,
            "`workspace.env_prefix` must be uppercase ASCII letters and digits, in parts joined "
            "by _, starting with a letter",
        )

    hook = _load_hook(data, config_file)
    if hook.without_local_config and local_file.is_file():
        raise _error(
            config_file,
            f"`hook.without_local_config` is true, but the local config {local_file} exists; "
            "remove the key or the file",
        )

    warn_below_floor(min_n, stacklevel=2)
    return Deployment(
        root=config_file.parent,
        databases=Databases(**databases),
        compose=Compose(**compose),
        workspace=Workspace(**workspace),
        min_n=min_n,
        closed=Closed(
            file_patterns=tuple(closed["file_patterns"]),
            secret_files=tuple(closed["secret_files"]),
            shell_programs=tuple(closed["shell_programs"]),
        ),
        local=_load_local(local_file) if local_file.is_file() else None,
        local_file=local_file,
        sandbox=_load_sandbox(data, config_file),
        hook=hook,
        scan=_load_scan(data, config_file),
        credentials=_load_credentials(data, config_file),
        rules=_load_rules(data, config_file),
        evals=_load_evals(data, config_file),
        machine=_load_machine(data, config_file),
        export=_load_export(data, config_file),
        allow_below_floor=allow_below_floor,
        date_like_codes=date_like_codes,
    )


@lru_cache(maxsize=1)
def current() -> Deployment:
    """Config loaded once per process; for module-level constants (database names, threshold)."""
    return load()
