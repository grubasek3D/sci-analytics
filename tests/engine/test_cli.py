"""Dispatcher `python -m sci_analytics` on the synthetic fixture config.

Command modules are replaced by fakes, except where a test runs a command that only prints; no
test writes outside `tmp_path`. Tests that reach a command module run for the modules present in
this copy of the engine (`PRESENT`), so a copy with fewer modules passes them too.
"""

from __future__ import annotations

import importlib
import subprocess
import sys
import warnings
from pathlib import Path

import pytest

from sci_analytics import __main__ as cli
from sci_analytics.deployment import CONFIG_ENV, LOCAL_CONFIG_ENV, Deployment, Layout, load

FIXTURES = Path(__file__).resolve().parent / "fixtures"
EVERY_COMMAND = [cli.CONFIG, *cli.COMMANDS]
PRESENT = [name for name, command in cli.COMMANDS.items() if cli.module_exists(command.module)]
CONFIGURED = [name for name in PRESENT if cli.COMMANDS[name].needs_config]
# Smallest valid arguments of each command that reads the config; with a missing config the module
# stops at loading it.
MINIMAL_ARGV: dict[str, list[str]] = {
    "rules": [],
    "probe": ["--list"],
    "machine": ["--global-rules", "decline"],
    "credentials": ["list"],
    "database": ["status"],
    "scan": ["--staged"],
    "evals": ["--list"],
    "closed": [],
    "export": ["--dry-run", "--to", "unused"],
}


@pytest.fixture(autouse=True)
def fixture_config(monkeypatch: pytest.MonkeyPatch) -> Deployment:
    monkeypatch.setenv(CONFIG_ENV, str(FIXTURES / "deployment.toml"))
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(FIXTURES / "local.toml"))
    return load()


def _missing_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CONFIG_ENV, str(tmp_path / "missing.toml"))


Calls = list[tuple[list[str], Deployment | None]]


def _fake_main(monkeypatch: pytest.MonkeyPatch, name: str, code: int = 7) -> Calls:
    calls: Calls = []

    def fake(argv: list[str], *, deployment: Deployment | None = None) -> int:
        calls.append((argv, deployment))
        return code

    module = importlib.import_module(cli.COMMANDS[name].module)
    monkeypatch.setattr(module, "main", fake)
    return calls


# ------------------------------------------------------------------------------------ usage


def test_usage_lists_every_command_whose_module_exists(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert {"rules", "probe"} <= set(PRESENT)
    assert cli.available() == [cli.CONFIG, *PRESENT]
    monkeypatch.setattr(cli, "module_exists", lambda name: True)

    assert cli.available() == EVERY_COMMAND
    assert cli.main([]) == cli.EXIT_USAGE

    assert capsys.readouterr().err == (
        "Usage: python -m sci_analytics "
        "<config|rules|probe|machine|credentials|database|scan|evals|closed|export|demo> [options]\n"
    )


@pytest.mark.parametrize("flag", cli.HELP_FLAGS)
def test_help_prints_usage_and_exits_0(flag: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([flag]) == 0

    out = capsys.readouterr()
    assert out.out.startswith("Usage: python -m sci_analytics <config|rules|")
    assert out.err == ""


@pytest.mark.parametrize("argv", [["unknown"], ["RULES"], ["--rules"]])
def test_unknown_command_exits_with_2(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(argv) == cli.EXIT_USAGE
    assert capsys.readouterr().err.startswith("Usage: ")


def test_command_without_module_is_hidden_and_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(cli.COMMANDS, "missing", cli.Command("sci_analytics.no_such_module", 1))

    assert "missing" not in cli.available()
    assert cli.main(["missing", "--to", "x"]) == cli.EXIT_USAGE
    assert "missing" not in capsys.readouterr().err


def test_engine_copy_with_fewer_modules_offers_fewer_commands(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    present = {"sci_analytics.rules", "sci_analytics.probe"}
    monkeypatch.setattr(cli, "module_exists", lambda name: name in present)
    calls = _fake_main(monkeypatch, "rules")

    assert cli.available() == ["config", "rules", "probe"]
    assert cli.main(["database", "status"]) == cli.EXIT_USAGE
    assert "<config|rules|probe>" in capsys.readouterr().err
    assert cli.main(["rules", "--show"]) == 7
    assert [argv for argv, _ in calls] == [["--show"]]


def test_command_words_of_the_default_layout_are_commands() -> None:
    """Hints and allow rules name commands with `Layout` words; each must be a command."""
    layout = Layout()
    words = (
        layout.closed,
        layout.database,
        layout.credentials,
        layout.evals,
        layout.machine,
        layout.rules,
        layout.probe,
    )

    assert set(words) <= set(cli.COMMANDS)
    assert layout.cli == cli.__package__


# ------------------------------------------------------------------------- command modules


def test_every_command_that_reads_the_config_has_minimal_arguments() -> None:
    assert set(MINIMAL_ARGV) == {n for n, c in cli.COMMANDS.items() if c.needs_config}


def test_command_without_config_gets_only_its_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _missing_config(tmp_path, monkeypatch)
    without = [name for name, command in cli.COMMANDS.items() if not command.needs_config]
    assert without == ["demo"]

    for name in (name for name in without if name in PRESENT):
        calls = _fake_main(monkeypatch, name)
        assert cli.main([name, "--out", "x"]) == 7
        assert calls == [(["--out", "x"], None)]
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("name", CONFIGURED)
def test_command_reaches_module_main_with_the_loaded_config(
    name: str, monkeypatch: pytest.MonkeyPatch, fixture_config: Deployment
) -> None:
    calls = _fake_main(monkeypatch, name)

    assert cli.main([name, "--flag", "value"]) == 7

    [(argv, deployment)] = calls
    assert argv == ["--flag", "value"]
    assert deployment == fixture_config
    assert deployment is not None and deployment.layout == Layout()


@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_exit_code_passes_through(code: int, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_main(monkeypatch, "rules", code)

    assert cli.main(["rules", "--check"]) == code


@pytest.mark.parametrize("name", CONFIGURED)
def test_config_error_ends_with_the_exit_code_of_the_module(
    name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _missing_config(tmp_path, monkeypatch)
    module = importlib.import_module(cli.COMMANDS[name].module)

    own_code = module.main(MINIMAL_ARGV[name])
    capsys.readouterr()
    calls = _fake_main(monkeypatch, name)

    assert cli.main([name, *MINIMAL_ARGV[name]]) == cli.COMMANDS[name].config_error == own_code
    assert calls == []
    assert "Deployment config error" in capsys.readouterr().err


@pytest.mark.parametrize(("name", "word"), [("probe", "probe"), ("rules", "rules")])
def test_usage_of_a_command_names_the_layout_command(
    name: str, word: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main([name, "--no-such-flag"]) == cli.EXIT_USAGE
    assert f"usage: poetry run python -m sci_analytics {word}" in capsys.readouterr().err


def test_rules_show_runs_the_generator_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = tmp_path / "settings"

    assert cli.main(["rules", "--show", "--dir", str(directory)]) == 0

    out = capsys.readouterr().out
    # The fixture workspace has no module behind the `closed` command, so no allow rule names it.
    assert "Bash(poetry run python -m sci_analytics closed)" not in out
    assert "Bash(poetry run pytest:*)" in out
    assert "Bash(*sci_analytics credentials set*)" in out
    assert not directory.exists()


# ------------------------------------------------------------------------------------ config


def test_config_prints_name_equals_value(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([cli.CONFIG]) == 0

    assert capsys.readouterr().out == (
        "EXAMPLE_VAULT_MOUNT=/srv/example-vault\n"
        "EXAMPLE_VAULT_FILE=/srv/example-vault.img\n"
        "EXAMPLE_VAULT_DEVICE=example-vault\n"
        "EXAMPLE_DB_FILES_DIR=/srv/example-vault/db\n"
        "EXAMPLE_COMPOSE_PROJECT=example\n"
        "EXAMPLE_COMPOSE_SERVICE=db\n"
        "EXAMPLE_COMPOSE_CONTAINER=example-db\n"
        "EXAMPLE_DB_RAW=example_raw\n"
        "EXAMPLE_DB_ANALYTIC=example_analytic\n"
    )


def test_config_shell_output_survives_eval_with_space_and_apostrophe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mount = "/srv/example vault/o'brien"
    local = tmp_path / "local.toml"
    local.write_text(
        (FIXTURES / "local.toml")
        .read_text(encoding="utf-8")
        .replace('mount = "/srv/example-vault"', f'mount = "{mount}"'),
        encoding="utf-8",
    )
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(local))

    assert cli.main([cli.CONFIG, cli.SHELL_FLAG]) == 0

    result = subprocess.run(
        [
            "bash",
            "-c",
            'eval "$1"; printf %s "$EXAMPLE_VAULT_MOUNT|$EXAMPLE_DB_FILES_DIR"',
            "_",
            capsys.readouterr().out,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == f"{mount}|{mount}/db"


def test_config_without_local_file_exits_with_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(LOCAL_CONFIG_ENV, str(tmp_path / "missing.local.toml"))

    assert cli.main([cli.CONFIG, cli.SHELL_FLAG]) == cli.EXIT_ERROR

    out = capsys.readouterr()
    assert out.out == ""
    assert "Local deployment config" in out.err


def test_config_error_and_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main([cli.CONFIG, "--other"]) == cli.EXIT_USAGE
    assert capsys.readouterr().err == "Usage: python -m sci_analytics config [--shell]\n"

    _missing_config(tmp_path, monkeypatch)
    assert cli.main([cli.CONFIG]) == cli.EXIT_ERROR
    assert "Deployment config error" in capsys.readouterr().err


# ------------------------------------------------------------------------- below the floor

BELOW_FLOOR_LINE = (
    "Warning: Masking threshold `min_n` = 5 is below the floor of 10; "
    "counts from `min_n` up to the floor are not masked.\n"
)


def _below_floor_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = (FIXTURES / "deployment.toml").read_text(encoding="utf-8")
    assert "min_n = 12\n" in text
    config = tmp_path / "deployment.toml"
    config.write_text(
        text.replace("min_n = 12\n", "min_n = 5\nallow_below_floor = true\n"), encoding="utf-8"
    )
    monkeypatch.setenv(CONFIG_ENV, str(config))


def test_command_below_floor_prints_the_warning_on_stderr_each_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _below_floor_config(tmp_path, monkeypatch)
    calls = _fake_main(monkeypatch, "rules")

    for _ in range(2):
        assert cli.main(["rules"]) == 7
        assert capsys.readouterr().err == BELOW_FLOOR_LINE
    assert [d.min_n for _, d in calls if d is not None] == [5, 5]


def test_config_command_below_floor_warns_and_keeps_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main([cli.CONFIG]) == 0
    expected = capsys.readouterr()
    assert expected.err == ""
    _below_floor_config(tmp_path, monkeypatch)

    assert cli.main([cli.CONFIG]) == 0

    out = capsys.readouterr()
    assert out.err == BELOW_FLOOR_LINE
    assert out.out == expected.out


def test_command_line_restores_the_warning_display(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _below_floor_config(tmp_path, monkeypatch)
    _fake_main(monkeypatch, "rules")
    before = warnings.showwarning

    cli.main(["rules"])

    assert warnings.showwarning is before


def test_process_below_floor_shows_the_warning_under_default_filters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The child process inherits the variables that point to the config.
    _below_floor_config(tmp_path, monkeypatch)
    monkeypatch.delenv("PYTHONWARNINGS", raising=False)

    result = subprocess.run(
        [sys.executable, "-m", "sci_analytics", cli.CONFIG],
        capture_output=True,
        text=True,
        cwd=Path(cli.__file__).resolve().parent.parent,
        check=False,
    )

    assert result.returncode == 0
    assert result.stderr == BELOW_FLOOR_LINE
