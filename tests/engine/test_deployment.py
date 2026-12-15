from __future__ import annotations

import ast
import re
import sys
import warnings
from dataclasses import replace
from pathlib import Path

import pytest

from sci_analytics import deployment
from sci_analytics.deployment import (
    Closed,
    Compose,
    Credentials,
    Databases,
    DateLikeCode,
    Deployment,
    DeploymentError,
    Evals,
    Export,
    Hook,
    Layout,
    Local,
    Machine,
    Program,
    Rules,
    Sandbox,
    Scan,
    ValuePattern,
    Vault,
    Workspace,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = Path(deployment.__file__)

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
min_n = {min_n}

[closed]
file_patterns = ["*.xlsx"]
secret_files = [".secret"]
shell_programs = ["dbclient"]
"""

LOCAL = """
[vault]
mount = "/srv/example-vault"
file = "/srv/example-vault.img"
device = "example"
dumps = "dumps"
db_files = "db"

[closed]
extra_paths = ["/srv/example-other"]
"""

DATABASES_BLOCK = '[databases]\nraw = "example_raw"\nanalytic = "example_analytic"\n'


def _write(
    directory: Path, shared: str = SHARED.format(min_n=10), local: str | None = LOCAL
) -> tuple[Path, Path]:
    config = directory / "deployment.toml"
    config.write_text(shared, encoding="utf-8")
    local_file = directory / "deployment.local.toml"
    if local is not None:
        local_file.write_text(local, encoding="utf-8")
    return config, local_file


def _with(addition: str) -> str:
    """Shared config plus `addition`; a fragment without a table header goes first."""
    if addition.startswith("["):
        return SHARED.format(min_n=10) + "\n" + addition
    return addition + SHARED.format(min_n=10)


def test_fixture_files_give_every_field() -> None:
    d = deployment.load(FIXTURES / "deployment.toml", FIXTURES / "local.toml")

    assert d == Deployment(
        root=FIXTURES,
        databases=Databases(raw="example_raw", analytic="example_analytic"),
        compose=Compose(project="example", service="db", container="example-db"),
        workspace=Workspace(results="results", intermediate="intermediate", env_prefix="EXAMPLE"),
        min_n=12,
        closed=Closed(
            file_patterns=("*.xlsx", "dump_*.sql"),
            secret_files=(".secret", "*.secret"),
            shell_programs=("dbclient", "containerctl"),
        ),
        local=Local(
            vault=Vault(
                mount=Path("/srv/example-vault"),
                file=Path("/srv/example-vault.img"),
                device="example-vault",
                dumps="dumps",
                db_files="db",
            ),
            extra_paths=(Path("/srv/example-old-data"), Path("/srv/example-other/raw")),
        ),
        local_file=FIXTURES / "local.toml",
        sandbox=Sandbox(enabled=True, required=True),
        hook=Hook(enabled=True, interpreter="python3.12", require_subagent_model=("*", "reviewer")),
        scan=Scan(
            id_fields=("record_no", "number_*"),
            min_digits=5,
            patterns=(
                ValuePattern("ledger-number", "[0-9]{4}/[0-9]{2,6}"),
                ValuePattern("card2", r"(?i)card-[a-z]{3}\d+"),
            ),
            password_words=("PASSPHRASE", "PIN_CODE"),
            placeholder_words=("fill_in", "to_be_set"),
            detectors=("pesel",),
        ),
        credentials=Credentials(roles=("load", "reader")),
        rules=Rules(runner_module="example_pipeline.run", allowed_modules=("example_report",)),
        evals=Evals(
            guard_skill="example-guard",
            report_skill="example-report",
            comments_command="poetry run python -m example_report comments",
        ),
        machine=Machine(
            programs=(
                Program("cryptsetup", "scripts/vault-open.sh"),
                Program("curl", "scripts/fetch.sh", required=False),
            ),
            vault_open="scripts/vault-open.sh",
        ),
        export=Export(
            forbidden_terms=("Example Clinic", "EXC"), refuse_paths=("docs/vault.md", "notes/")
        ),
        layout=Layout(),
        date_like_codes=(DateLikeCode("procedure_code", "NN.NN.NNNN"),),
    )


def test_merges_shared_and_local_files(tmp_path: Path) -> None:
    config, local = _write(tmp_path)

    d = deployment.load(config, local)

    assert d.databases.raw == "example_raw"
    assert d.compose.container == "example-db"
    assert d.root == tmp_path
    assert d.results_dir == tmp_path / "results"
    assert d.intermediate_dir == tmp_path / "intermediate"
    assert d.min_n == 10
    assert d.closed.shell_programs == ("dbclient",)
    assert d.vault().dumps_dir == Path("/srv/example-vault/dumps")
    assert d.vault().db_files_dir == Path("/srv/example-vault/db")
    assert d.extra_paths() == (Path("/srv/example-other"),)


def test_env_variables_override_both_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config, local = _write(tmp_path)
    monkeypatch.setenv(deployment.CONFIG_ENV, str(config))
    monkeypatch.setenv(deployment.LOCAL_CONFIG_ENV, str(local))

    d = deployment.load()

    assert d.databases.analytic == "example_analytic"
    assert d.vault().device == "example"


def test_config_named_by_the_environment_replaces_the_repository_config_unchecked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Limit: a config named by the variable replaces the repository one without any check, so
    another threshold, another root and no local config come in with it."""
    other = tmp_path / "deployment.toml"
    text = (FIXTURES / "deployment.toml").read_text(encoding="utf-8")
    other.write_text(text.replace("min_n = 12", "min_n = 10"), encoding="utf-8")
    monkeypatch.setenv(deployment.CONFIG_ENV, str(other))
    monkeypatch.delenv(deployment.LOCAL_CONFIG_ENV, raising=False)

    loaded = deployment.load()

    assert loaded.min_n == 10
    assert loaded.root == tmp_path
    assert loaded.local is None


def test_default_local_file_sits_next_to_shared_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, local = _write(tmp_path)
    monkeypatch.delenv(deployment.LOCAL_CONFIG_ENV, raising=False)

    d = deployment.load(config)

    assert d.local_file == local
    assert d.local is not None


def test_current_loads_once_per_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config, local = _write(tmp_path)
    monkeypatch.setenv(deployment.CONFIG_ENV, str(config))
    monkeypatch.setenv(deployment.LOCAL_CONFIG_ENV, str(local))
    deployment.current.cache_clear()
    try:
        first = deployment.current()
        config.write_text(SHARED.format(min_n=20), encoding="utf-8")
        assert deployment.current() is first
        assert first.min_n == 10
    finally:
        deployment.current.cache_clear()


def test_missing_local_file_is_error_only_when_local_value_requested(tmp_path: Path) -> None:
    config, local = _write(tmp_path, local=None)

    d = deployment.load(config, local)

    assert d.local is None
    assert d.databases.raw == "example_raw"
    with pytest.raises(DeploymentError, match="deployment.local.example.toml"):
        d.vault()
    with pytest.raises(DeploymentError, match=deployment.LOCAL_CONFIG_ENV):
        d.extra_paths()


def test_missing_local_file_message_follows_layout(tmp_path: Path) -> None:
    config, local = _write(tmp_path, local=None)
    d = deployment.load(config, local)
    layout = Layout(local_config_file="site.local.toml")

    with pytest.raises(DeploymentError, match="Copy site.local.example.toml to site.local.toml"):
        replace(d, layout=layout).require_local()


def test_missing_shared_file_is_error(tmp_path: Path) -> None:
    with pytest.raises(DeploymentError, match="is missing"):
        deployment.load(tmp_path / "none.toml", tmp_path / "none.local.toml")


def test_invalid_toml_is_error(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared="[databases\n")
    with pytest.raises(DeploymentError, match="invalid TOML"):
        deployment.load(config, local)


@pytest.mark.parametrize(
    ("fragment", "message"),
    [
        ('[databases]\nraw = "a"\nanalytic = "b"\nother = "c"\n', "unknown key"),
        ("[other]\nx = 1\n", "unknown section"),
        ('[databases]\nraw = "a"\n', "missing key `analytic` in \\[databases\\]"),
        ("", "missing section \\[databases\\]"),
        ('databases = "a"\n', "\\[databases\\] must be a table"),
    ],
)
def test_unknown_or_missing_key_or_section_in_shared_file_is_error(
    tmp_path: Path, fragment: str, message: str
) -> None:
    text = SHARED.format(min_n=10).replace(DATABASES_BLOCK, "")
    config, local = _write(tmp_path, shared=fragment + "\n" + text)

    with pytest.raises(DeploymentError, match=message):
        deployment.load(config, local)


def test_unknown_key_in_local_file_is_error(tmp_path: Path) -> None:
    config, local = _write(tmp_path, local=LOCAL + '\n[vault2]\nx = "y"\n')
    with pytest.raises(DeploymentError, match="unknown section"):
        deployment.load(config, local)

    config, local = _write(
        tmp_path, local=LOCAL.replace('db_files = "db"', 'db_files = "db"\nother = "x"')
    )
    with pytest.raises(DeploymentError, match="unknown key"):
        deployment.load(config, local)


def test_wrong_type_is_error(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n='"ten"'))
    with pytest.raises(DeploymentError, match="masking.min_n"):
        deployment.load(config, local)

    config, local = _write(tmp_path, shared=SHARED.format(min_n="true"))
    with pytest.raises(DeploymentError, match="masking.min_n"):
        deployment.load(config, local)

    config, local = _write(
        tmp_path, shared=SHARED.format(min_n=10).replace('["dbclient"]', '"dbclient"')
    )
    with pytest.raises(DeploymentError, match="closed.shell_programs` must be a list of strings"):
        deployment.load(config, local)


@pytest.mark.parametrize("key", ["raw", "project", "results", "env_prefix"])
def test_empty_names_are_rejected(tmp_path: Path, key: str) -> None:
    text = SHARED.format(min_n=10)
    start = text.index(f"\n{key} = ") + len(f"\n{key} = ")
    end = text.index("\n", start)
    config, local = _write(tmp_path, shared=text[:start] + '"  "' + text[end:])

    with pytest.raises(DeploymentError, match=f"\\.{key}` must not be empty"):
        deployment.load(config, local)


@pytest.mark.parametrize("prefix", ["example", "1EXAMPLE", "EXAMPLE_", "EX__AMPLE", "EX-AMPLE"])
def test_invalid_env_prefix_is_rejected(tmp_path: Path, prefix: str) -> None:
    config, local = _write(
        tmp_path, shared=SHARED.format(min_n=10).replace('"EXAMPLE"', f'"{prefix}"')
    )
    with pytest.raises(DeploymentError, match="workspace.env_prefix"):
        deployment.load(config, local)


def test_relative_local_path_is_error(tmp_path: Path) -> None:
    config, local = _write(
        tmp_path, local=LOCAL.replace("/srv/example-vault.img", "example-vault.img")
    )
    with pytest.raises(DeploymentError, match="vault.file` must be an absolute path"):
        deployment.load(config, local)

    config, local = _write(tmp_path, local=LOCAL.replace("/srv/example-other", "other"))
    with pytest.raises(DeploymentError, match="closed.extra_paths` must be an absolute path"):
        deployment.load(config, local)


@pytest.mark.parametrize("min_n", [0, 1, 9])
def test_masking_threshold_below_ten_is_rejected(tmp_path: Path, min_n: int) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=min_n))
    with pytest.raises(DeploymentError, match="safety floor"):
        deployment.load(config, local)


def test_masking_threshold_above_ten_is_accepted(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=20))
    assert deployment.load(config, local).min_n == 20


def test_optional_sections_are_off_or_empty_when_absent(tmp_path: Path) -> None:
    config, local = _write(tmp_path)

    d = deployment.load(config, local)

    assert d.sandbox == Sandbox(enabled=False, required=False)
    assert d.hook == Hook(enabled=False, interpreter="python3", require_subagent_model=())
    assert d.scan == Scan(
        id_fields=(),
        min_digits=6,
        patterns=(),
        password_words=(),
        placeholder_words=(),
        detectors=(),
    )
    assert d.credentials == Credentials(roles=())
    assert d.rules == Rules(runner_module=None, allowed_modules=())
    assert d.evals == Evals(guard_skill=None, report_skill=None, comments_command=None)
    assert d.machine == Machine(programs=(), vault_open=None)
    assert d.export == Export(forbidden_terms=(), refuse_paths=())
    assert d.layout == Layout()


def test_second_line_sections_are_read(tmp_path: Path) -> None:
    addition = (
        "\n[sandbox]\nenabled = true\nrequired = true\n"
        '\n[hook]\nenabled = true\ninterpreter = "py"\nrequire_subagent_model = ["*", "reviewer"]\n'
    )
    config, local = _write(tmp_path, shared=SHARED.format(min_n=10) + addition)

    d = deployment.load(config, local)

    assert d.sandbox == Sandbox(enabled=True, required=True)
    assert d.hook == Hook(enabled=True, interpreter="py", require_subagent_model=("*", "reviewer"))


def test_second_line_optional_keys_have_defaults(tmp_path: Path) -> None:
    addition = "\n[sandbox]\nenabled = true\n\n[hook]\nenabled = false\n"
    config, local = _write(tmp_path, shared=SHARED.format(min_n=10) + addition)

    d = deployment.load(config, local)

    assert d.sandbox == Sandbox(enabled=True, required=False)
    assert d.hook == Hook()


@pytest.mark.parametrize(
    ("addition", "message"),
    [
        ("[sandbox]\nrequired = true\n", "missing key `enabled`"),
        ("[sandbox]\n", "missing key `enabled`"),
        ('[sandbox]\nenabled = "yes"\n', "sandbox.enabled"),
        ("[sandbox]\nenabled = 1\n", "sandbox.enabled"),
        ("[sandbox]\nenabled = true\nrequired = 0\n", "sandbox.required"),
        ("[sandbox]\nenabled = true\nother = true\n", "unknown key"),
        ("sandbox = true\n", "must be a table"),
        ('[hook]\ninterpreter = "python3"\n', "missing key `enabled`"),
        ("[hook]\nenabled = 1\n", "hook.enabled"),
        ('[hook]\nenabled = true\ninterpreter = ""\n', "hook.interpreter"),
        ('[hook]\nenabled = true\ninterpreter = " python3"\n', "hook.interpreter"),
        ("[hook]\nenabled = true\ninterpreter = 3\n", "hook.interpreter"),
        ('[hook]\nenabled = true\nrequire_subagent_model = "*"\n', "hook.require_subagent_model"),
        ("[hook]\nenabled = true\nrequire_subagent_model = [1]\n", "hook.require_subagent_model"),
        ('[hook]\nenabled = true\nrequire_subagent_model = [""]\n', "hook.require_subagent_model"),
        ("[hook]\nenabled = true\nother = 1\n", "unknown key"),
        ("[hook]\nenabled = true\nwithout_local_config = 1\n", "hook.without_local_config"),
        ('[hook]\nenabled = true\nwithout_local_config = "yes"\n', "hook.without_local_config"),
    ],
)
def test_invalid_second_line_values_are_rejected(
    tmp_path: Path, addition: str, message: str
) -> None:
    config, local = _write(tmp_path, shared=_with(addition))

    with pytest.raises(DeploymentError, match=message):
        deployment.load(config, local)


WITHOUT_LOCAL = "[hook]\nenabled = true\nwithout_local_config = {value}\n"


def test_hook_without_local_config_is_read_and_off_by_default(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=_with(WITHOUT_LOCAL.format(value="true")), local=None)

    d = deployment.load(config, local)

    assert d.local is None
    assert d.hook == Hook(enabled=True, without_local_config=True)
    assert Hook().without_local_config is False


def test_hook_without_local_config_next_to_a_local_config_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The switch cannot stay set where a local config is in use, also when the variable names
    the local file."""
    config, local = _write(tmp_path, shared=_with(WITHOUT_LOCAL.format(value="true")))
    message = "`hook.without_local_config` is true, but the local config .* exists"

    with pytest.raises(DeploymentError, match=message):
        deployment.load(config, local)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    local.rename(elsewhere / "site.local.toml")
    assert deployment.load(config, local).local is None
    monkeypatch.setenv(deployment.CONFIG_ENV, str(config))
    monkeypatch.setenv(deployment.LOCAL_CONFIG_ENV, str(elsewhere / "site.local.toml"))
    with pytest.raises(DeploymentError, match=message):
        deployment.load()
    config.write_text(_with(WITHOUT_LOCAL.format(value="false")), encoding="utf-8")
    assert deployment.load().local is not None


@pytest.mark.parametrize(
    "section",
    ["sandbox", "hook", "scan", "credentials", "rules", "evals", "machine", "export"],
)
def test_shared_sections_are_not_accepted_in_local_file(tmp_path: Path, section: str) -> None:
    config, local = _write(tmp_path, local=LOCAL + f"\n[{section}]\nenabled = true\n")

    with pytest.raises(DeploymentError, match="unknown section"):
        deployment.load(config, local)


SCAN = """
[scan]
id_fields = ["record_no", "number_*", "MRN"]
min_digits = 5
password_words = ["PASSPHRASE", "PIN_CODE"]
placeholder_words = ["fill_in", "\\u00e0_remplir"]
detectors = ["pesel"]

[[scan.pattern]]
name = "ledger-number"
regex = "[0-9]{4}/[0-9]{2,6}"

[[scan.pattern]]
name = "card2"
regex = "(?i)card-[a-z]{3}[0-9]+"
"""


def test_scan_section_absent_or_empty_means_built_in_values(tmp_path: Path) -> None:
    config, local = _write(tmp_path)
    assert deployment.load(config, local).scan == Scan(id_fields=(), min_digits=6, patterns=())

    config, local = _write(tmp_path, shared=SHARED.format(min_n=10) + "\n[scan]\n")
    assert deployment.load(config, local).scan == Scan()


def test_scan_section_is_read(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=10) + SCAN)

    scan = deployment.load(config, local).scan

    assert scan.id_fields == ("record_no", "number_*", "MRN")
    assert scan.min_digits == 5
    assert scan.password_words == ("PASSPHRASE", "PIN_CODE")
    # A non-ASCII word comes as a TOML escape, so the config file can stay ASCII.
    assert scan.placeholder_words == ("fill_in", "\u00e0_remplir")
    assert scan.detectors == ("pesel",)
    assert scan.patterns == (
        ValuePattern("ledger-number", "[0-9]{4}/[0-9]{2,6}"),
        ValuePattern("card2", "(?i)card-[a-z]{3}[0-9]+"),
    )


@pytest.mark.parametrize("min_digits", [deployment.ID_MIN_DIGITS_FLOOR, deployment.ID_MIN_DIGITS])
def test_scan_digit_minimum_bounds_are_accepted(tmp_path: Path, min_digits: int) -> None:
    addition = f"\n[scan]\nmin_digits = {min_digits}\n"
    config, local = _write(tmp_path, shared=SHARED.format(min_n=10) + addition)
    assert deployment.load(config, local).scan.min_digits == min_digits


def _pattern(**keys: str) -> str:
    lines = "".join(f"{key} = {value}\n" for key, value in keys.items())
    return "[[scan.pattern]]\n" + lines


@pytest.mark.parametrize(
    ("addition", "message"),
    [
        ("[scan]\nother = 1\n", "unknown key in \\[scan\\]: other"),
        ('scan = "yes"\n', "must be a table"),
        ("[scan]\nmin_digits = 0\n", "min_digits` must be a positive number"),
        ("[scan]\nmin_digits = -6\n", "min_digits` must be a positive number"),
        ("[scan]\nmin_digits = 3\n", "min_digits` below 4"),
        ("[scan]\nmin_digits = 7\n", "min_digits` above 6"),
        ("[scan]\nmin_digits = true\n", "scan.min_digits"),
        ('[scan]\nmin_digits = "6"\n', "scan.min_digits"),
        ('[scan]\nid_fields = "id"\n', "scan.id_fields"),
        ("[scan]\nid_fields = [1]\n", "scan.id_fields"),
        ('[scan]\nid_fields = [""]\n', "scan.id_fields"),
        ('[scan]\nid_fields = ["*"]\n', "scan.id_fields"),
        ('[scan]\nid_fields = ["a*"]\n', "scan.id_fields"),
        ('[scan]\nid_fields = ["no**x"]\n', "scan.id_fields"),
        ('[scan]\nid_fields = ["record no"]\n', "scan.id_fields"),
        ('[scan]\nid_fields = ["no|.*"]\n', "scan.id_fields"),
        ('[scan]\npassword_words = "TOKEN"\n', "scan.password_words` must be a list of strings"),
        ('[scan]\npassword_words = ["passphrase"]\n', "scan.password_words`: a word is uppercase"),
        ('[scan]\npassword_words = ["PW"]\n', "scan.password_words`: a word is uppercase"),
        ('[scan]\npassword_words = ["PASS-PHRASE"]\n', "scan.password_words`: a word is"),
        ('[scan]\npassword_words = [""]\n', "scan.password_words`: a word is"),
        ("[scan]\nplaceholder_words = [1]\n", "scan.placeholder_words` must be a list"),
        ('[scan]\nplaceholder_words = ["Fill_in"]\n', "scan.placeholder_words`: a word is lower"),
        ('[scan]\nplaceholder_words = ["fill in"]\n', "scan.placeholder_words`: a word is"),
        ('[scan]\nplaceholder_words = [""]\n', "scan.placeholder_words`: a word is"),
        ('[scan]\ndetectors = "pesel"\n', "scan.detectors` must be a list of strings"),
        ('[scan]\ndetectors = ["ssn"]\n', "scan.detectors`: unknown detector ssn; known: pesel"),
        ('[scan]\ndetectors = ["PESEL"]\n', "scan.detectors`: unknown detector PESEL"),
        ('[scan]\ndetectors = ["pesel", "pesel"]\n', "scan.detectors`: second entry pesel"),
        ('[scan]\npattern = "x"\n', "list of \\[\\[scan.pattern\\]\\] tables"),
        ('[scan]\npattern = ["x"]\n', "`scan.pattern` entry 1 must be a table"),
        (_pattern(name='"a"'), "entry 1: regex must be a string"),
        (_pattern(regex='"[0-9]{9}"'), "entry 1: name"),
        (_pattern(name='"Bad Name"', regex='"[0-9]{9}"'), "entry 1: name"),
        (_pattern(name='"a"', regex="9"), "regex must be a string"),
        (_pattern(name='"a"', regex='"[0-9"'), "regex does not compile"),
        (_pattern(name='"a"', regex='""'), "matches the empty string"),
        (_pattern(name='"a"', regex='"[0-9]*"'), "matches the empty string"),
        (_pattern(name='"a"', regex='"x|"'), "matches the empty string"),
        (_pattern(name='"a"', regex='"x"', other="1"), "unknown key in `scan.pattern` entry 1"),
        (
            _pattern(name='"a"', regex='"x"') + _pattern(name='"a"', regex='"y"'),
            "entry 2: second table with name a",
        ),
    ],
)
def test_invalid_scan_section_is_rejected(tmp_path: Path, addition: str, message: str) -> None:
    config, local = _write(tmp_path, shared=_with(addition))

    with pytest.raises(DeploymentError, match=message):
        deployment.load(config, local)


@pytest.mark.parametrize(
    ("addition", "message"),
    [
        ('[credentials]\nroles = "load"\n', "credentials.roles` must be a list of strings"),
        ('[credentials]\nroles = ["Load"]\n', "credentials.roles`: a role is"),
        ('[credentials]\nroles = ["load_"]\n', "credentials.roles`: a role is"),
        ('[credentials]\nroles = [""]\n', "credentials.roles`: a role is"),
        ('[credentials]\nroles = ["root"]\n', "root is reserved"),
        ('[credentials]\nroles = ["load", "load"]\n', "second role named load"),
        ("[credentials]\nother = 1\n", "unknown key in \\[credentials\\]"),
        ("[rules]\nrunner_module = 1\n", "rules.runner_module` has the wrong type"),
        ('[rules]\nrunner_module = "pipeline run"\n', "rules.runner_module` must be a dotted"),
        ('[rules]\nrunner_module = "pipeline."\n', "rules.runner_module` must be a dotted"),
        ('[rules]\nallowed_modules = ["-x"]\n', "rules.allowed_modules` must be a dotted"),
        (
            "[rules]\nblock_reads_outside_workspace = 1\n",
            "rules.block_reads_outside_workspace` has the wrong type",
        ),
        (
            '[rules]\nblock_reads_outside_workspace = "yes"\n',
            "rules.block_reads_outside_workspace` has the wrong type",
        ),
        ('[evals]\nguard_skill = " "\n', "evals.guard_skill` must not be empty"),
        ("[evals]\nreport_skill = 1\n", "evals.report_skill` has the wrong type"),
        ('[machine]\nvault_open = "/srv/open.sh"\n', "vault_open` must be a path relative"),
        ('[machine]\nvault_open = "../open.sh"\n', "vault_open` must be a path relative"),
        ('[machine]\nvault_open = "~/open.sh"\n', "vault_open` must be a path relative"),
        ('[machine]\nprograms = "curl"\n', "machine.programs` must be a list of tables"),
        ('[machine]\nprograms = ["curl"]\n', "programs` entry 1 must be a table"),
        (
            '[[machine.programs]]\nname = "curl"\nsource = "s.sh"\nother = 1\n',
            "unknown key in `machine.programs` entry 1",
        ),
        ('[[machine.programs]]\nsource = "s.sh"\n', "entry 1: name must be a program name"),
        (
            '[[machine.programs]]\nname = "bin/curl"\nsource = "s.sh"\n',
            "entry 1: name must be a program name",
        ),
        ('[[machine.programs]]\nname = "curl"\n', "entry 1: source must be a string"),
        (
            '[[machine.programs]]\nname = "curl"\nsource = "/usr/s.sh"\n',
            "entry 1: source must be a path relative",
        ),
        (
            '[[machine.programs]]\nname = "curl"\nsource = "s.sh"\nrequired = "no"\n',
            "entry 1: required must be true or false",
        ),
        (
            (
                '[[machine.programs]]\nname = "curl"\nsource = "a.sh"\n'
                '[[machine.programs]]\nname = "curl"\nsource = "b.sh"\n'
            ),
            "entry 2: second table with name curl",
        ),
        ('[export]\nforbidden_terms = [" "]\n', "export.forbidden_terms` must not be empty"),
        ('[export]\nrefuse_paths = ["/etc"]\n', "export.refuse_paths` must be a path relative"),
        ("[export]\nother = 1\n", "unknown key in \\[export\\]"),
    ],
)
def test_invalid_deployment_name_sections_are_rejected(
    tmp_path: Path, addition: str, message: str
) -> None:
    config, local = _write(tmp_path, shared=_with(addition))

    with pytest.raises(DeploymentError, match=message):
        deployment.load(config, local)


def test_programs_accept_inline_tables(tmp_path: Path) -> None:
    addition = (
        "[machine]\nprograms = [\n"
        '    { name = "curl", source = "scripts/fetch.sh", required = false },\n'
        '    { name = "jq", source = "scripts/fetch.sh" },\n'
        "]\n"
    )
    config, local = _write(tmp_path, shared=_with(addition))

    assert deployment.load(config, local).machine == Machine(
        programs=(
            Program("curl", "scripts/fetch.sh", required=False),
            Program("jq", "scripts/fetch.sh", required=True),
        )
    )


def test_default_layout_uses_engine_names() -> None:
    layout = Layout()

    assert (layout.cli, layout.closed, layout.database) == ("sci_analytics", "closed", "database")
    assert (layout.credentials, layout.set, layout.delete) == ("credentials", "set", "delete")
    assert (layout.list, layout.status, layout.evals) == ("list", "status", "evals")
    assert layout.hook_file == "sci_analytics/hook.py"
    assert layout.config_files == (deployment.CONFIG_FILE, deployment.LOCAL_CONFIG_FILE)
    assert layout.scan_waivers == "scan-waivers.toml"


def test_layout_command_joins_the_cli_and_the_words() -> None:
    assert (
        Layout().command("database", "status")
        == "poetry run python -m sci_analytics database status"
    )
    assert Layout(cli="site_tool").command() == "poetry run python -m site_tool"


def test_shell_variables_use_env_prefix(tmp_path: Path) -> None:
    config, local = _write(tmp_path)

    assert deployment.shell_variables(deployment.load(config, local)) == {
        "EXAMPLE_VAULT_MOUNT": "/srv/example-vault",
        "EXAMPLE_VAULT_FILE": "/srv/example-vault.img",
        "EXAMPLE_VAULT_DEVICE": "example",
        "EXAMPLE_DB_FILES_DIR": "/srv/example-vault/db",
        "EXAMPLE_COMPOSE_PROJECT": "example",
        "EXAMPLE_COMPOSE_SERVICE": "db",
        "EXAMPLE_COMPOSE_CONTAINER": "example-db",
        "EXAMPLE_DB_RAW": "example_raw",
        "EXAMPLE_DB_ANALYTIC": "example_analytic",
    }


def test_shell_variables_require_local_file(tmp_path: Path) -> None:
    config, local = _write(tmp_path, local=None)
    with pytest.raises(DeploymentError, match="Local deployment config"):
        deployment.shell_variables(deployment.load(config, local))


# The hook and the modules it imports: the standard library and each other only, Python 3.11
# syntax.
HOOK_PATH = ("deployment", "rules", "hook")


def _imports(path: Path) -> set[str]:
    """Full names of the imported modules; `from sci_analytics import x` gives
    `sci_analytics.x`."""
    imported: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            module = node.module or ""
            if module == MODULE.parent.name:
                imported.update(f"{module}.{alias.name}" for alias in node.names)
            else:
                imported.add(module)
    return imported


@pytest.mark.parametrize("name", HOOK_PATH)
def test_hook_path_module_imports_only_standard_library_and_hook_path_modules(name: str) -> None:
    imported = _imports(MODULE.parent / f"{name}.py")

    outside = {n for n in imported if n.split(".")[0] not in sys.stdlib_module_names}
    assert outside <= {f"{MODULE.parent.name}.{m}" for m in HOOK_PATH if m != name}


def test_hook_imports_rules_and_deployment_and_rules_imports_deployment_only() -> None:
    assert {n for n in _imports(MODULE) if n.startswith("sci_analytics")} == set()
    assert {n for n in _imports(MODULE.parent / "rules.py") if n.startswith("sci_analytics")} == {
        "sci_analytics.deployment"
    }
    assert {n for n in _imports(MODULE.parent / "hook.py") if n.startswith("sci_analytics")} == {
        "sci_analytics.deployment",
        "sci_analytics.rules",
    }


@pytest.mark.parametrize("name", HOOK_PATH)
def test_hook_path_module_parses_as_python_3_11_and_is_ascii(name: str) -> None:
    source = (MODULE.parent / f"{name}.py").read_text(encoding="utf-8")

    ast.parse(source, feature_version=(3, 11))
    assert source.isascii()


# ------------------------------------------------------------------------ below the floor

BELOW_FLOOR = "{min_n}\nallow_below_floor = true"


def test_refusal_below_ten_names_the_switch(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=9))
    with pytest.raises(DeploymentError, match="set `masking.allow_below_floor = true`"):
        deployment.load(config, local)


def test_switch_is_off_when_absent_or_false(tmp_path: Path) -> None:
    config, local = _write(tmp_path)
    assert deployment.load(config, local).allow_below_floor is False
    config, local = _write(tmp_path, shared=SHARED.format(min_n="9\nallow_below_floor = false"))
    with pytest.raises(DeploymentError, match="safety floor"):
        deployment.load(config, local)


@pytest.mark.parametrize("min_n", [1, 5, 9])
def test_switch_allows_any_threshold_from_one_and_load_warns(tmp_path: Path, min_n: int) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=BELOW_FLOOR.format(min_n=min_n)))
    with pytest.warns(deployment.BelowFloorWarning) as caught:
        d = deployment.load(config, local)
    assert (d.min_n, d.allow_below_floor) == (min_n, True)
    text = (
        f"Masking threshold `min_n` = {min_n} is below the floor of 10; "
        "counts from `min_n` up to the floor are not masked."
    )
    assert [str(w.message) for w in caught] == [text]
    assert caught[0].filename == __file__


@pytest.mark.parametrize("min_n", [0, -3])
def test_switch_does_not_allow_a_threshold_below_one(tmp_path: Path, min_n: int) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=BELOW_FLOOR.format(min_n=min_n)))
    with pytest.raises(DeploymentError, match="`masking.min_n` must be at least 1"):
        deployment.load(config, local)


def test_switch_with_threshold_at_floor_does_not_warn(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=BELOW_FLOOR.format(min_n=10)))
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        d = deployment.load(config, local)
    assert (d.min_n, d.allow_below_floor) == (10, True)


@pytest.mark.parametrize("value", ['"yes"', "1"])
def test_switch_must_be_a_boolean(tmp_path: Path, value: str) -> None:
    shared = SHARED.format(min_n=f"10\nallow_below_floor = {value}")
    config, local = _write(tmp_path, shared=shared)
    with pytest.raises(DeploymentError, match="masking.allow_below_floor` has the wrong type"):
        deployment.load(config, local)


def test_masking_still_needs_min_n_and_rejects_unknown_keys(tmp_path: Path) -> None:
    text = SHARED.format(min_n=10)
    config, local = _write(tmp_path, shared=text.replace("min_n = 10", "allow_below_floor = true"))
    with pytest.raises(DeploymentError, match=r"missing key `min_n` in \[masking\]"):
        deployment.load(config, local)
    config, local = _write(tmp_path, shared=text.replace("min_n = 10", "min_n = 10\nother = 1"))
    with pytest.raises(DeploymentError, match=r"unknown key in \[masking\]: other"):
        deployment.load(config, local)
    config, local = _write(tmp_path, shared=text.replace("min_n = 10", "date_like_codes = []"))
    with pytest.raises(DeploymentError, match=r"missing key `min_n` in \[masking\]"):
        deployment.load(config, local)


# ------------------------------------------------------------------------ date-like codes


def _codes(entries: str) -> str:
    """Shared config with `date_like_codes = <entries>` in `[masking]`."""
    return SHARED.format(min_n=f"10\ndate_like_codes = {entries}")


def test_date_like_codes_are_empty_when_absent(tmp_path: Path) -> None:
    config, local = _write(tmp_path)
    assert deployment.load(config, local).date_like_codes == ()


def test_date_like_codes_are_read_as_tables_or_inline(tmp_path: Path) -> None:
    tables = (
        '[[masking.date_like_codes]]\ncolumn = "procedure_code"\nshape = "NN.NN.NNNN"\n'
        '[[masking.date_like_codes]]\ncolumn = "batch"\nshape = "N.N.NNNN-NN"\n'
    )
    inline = _codes(
        '[{ column = "procedure_code", shape = "NN.NN.NNNN" },'
        ' { column = "batch", shape = "N.N.NNNN-NN" }]'
    )
    expected = (
        DateLikeCode("procedure_code", "NN.NN.NNNN"),
        DateLikeCode("batch", "N.N.NNNN-NN"),
    )
    for shared in (_with(tables), inline):
        config, local = _write(tmp_path, shared=shared)
        assert deployment.load(config, local).date_like_codes == expected


# Columns and shapes of a code entry the loader takes, and those it refuses.
CODE_COLUMNS = ["code", "1b_code", "Code_2", "x" * 64]
CODE_SHAPES = [
    "N.N.N",
    "NN.NN.NNNN",
    "N/N/NNNN",
    "NNNN-NN-NN",
    "N.NN.NN.NNNN",
    "NN.NN.NNNN-NN.NN.NNNN",
    "N." * 59 + "N",
]
NOT_CODE_COLUMNS = [
    "code*",
    "*_code",
    "co*de",
    "co de",
    "co-de",
    "2024",
    "",
    "x" * 65,
    "cod" + chr(0xE9),
]
NOT_CODE_SHAPES = [
    "NN.NN",
    "NNNNNNNN",
    "DD.MM.YYYY",
    "12.03.2024",
    "nn.nn.nnnn",
    "NN,NN,NNNN",
    "NN:NN:NNNN",
    "NN NN NNNN",
    "NN..NN.NNNN",
    ".NN.NN.NNNN",
    "NN.NN.NNNN.",
    "NN.NN.NNNN ",
    "",
    "N." * 60 + "N",
]


def _entry(column: str, shape: str) -> str:
    return f'[{{ column = "{column}", shape = "{shape}" }}]'


@pytest.mark.parametrize("column", CODE_COLUMNS)
@pytest.mark.parametrize("shape", CODE_SHAPES)
def test_date_like_code_on_the_patterns_is_read(tmp_path: Path, column: str, shape: str) -> None:
    config, local = _write(tmp_path, shared=_codes(_entry(column, shape)))
    assert deployment.load(config, local).date_like_codes == (DateLikeCode(column, shape),)


@pytest.mark.parametrize("column", NOT_CODE_COLUMNS)
def test_date_like_code_column_outside_the_pattern_is_rejected(tmp_path: Path, column: str) -> None:
    config, local = _write(tmp_path, shared=_codes(_entry(column, "NN.NN.NNNN")))
    with pytest.raises(DeploymentError, match="entry 1: column must be a column name"):
        deployment.load(config, local)


@pytest.mark.parametrize("shape", NOT_CODE_SHAPES)
def test_date_like_code_shape_outside_the_pattern_is_rejected(tmp_path: Path, shape: str) -> None:
    config, local = _write(tmp_path, shared=_codes(_entry("code", shape)))
    with pytest.raises(DeploymentError, match="entry 1: shape must be N for each digit"):
        deployment.load(config, local)


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ('"code"', "`masking.date_like_codes` must be a list of tables"),
        ('["code"]', "`masking.date_like_codes` entry 1 must be a table"),
        (
            '[{ column = "code", shape = "NN.NN.NNNN", other = 1 }]',
            "unknown key in `masking.date_like_codes` entry 1: other",
        ),
        ('[{ shape = "NN.NN.NNNN" }]', "entry 1: column must be a column name"),
        ('[{ column = 1, shape = "NN.NN.NNNN" }]', "entry 1: column must be a column name"),
        ('[{ column = "code" }]', "entry 1: shape must be N"),
        ('[{ column = "code", shape = ["NN.NN.NNNN"] }]', "entry 1: shape must be N"),
        (
            _entry("code", "NN.NN.NNNN")[:-1] + ", " + _entry("code", "NN.NN.NNNN")[1:],
            "entry 2: second entry with column code and shape NN.NN.NNNN",
        ),
    ],
)
def test_invalid_date_like_codes_are_rejected(tmp_path: Path, entries: str, message: str) -> None:
    config, local = _write(tmp_path, shared=_codes(entries))
    with pytest.raises(DeploymentError, match=re.escape(message)):
        deployment.load(config, local)


def test_every_load_below_floor_warns_under_the_default_filter(tmp_path: Path) -> None:
    config, local = _write(tmp_path, shared=SHARED.format(min_n=BELOW_FLOOR.format(min_n=5)))
    with warnings.catch_warnings(record=True) as caught:
        warnings.resetwarnings()
        warnings.simplefilter("default")
        for _ in range(3):
            deployment.load(config, local)
    assert [w.category for w in caught] == [deployment.BelowFloorWarning] * 3
