from __future__ import annotations

import ast
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from sci_analytics import gate as gate_module
from sci_analytics import sentinel

LEAKS = (
    "print(df.head())",
    "pprint(rows)",
    "display(df)",
    "df.to_csv('x.csv')",
    "df.to_sql('t', engine)",
    "df.to_excel('x.xlsx')",
    "fig.savefig('x.png')",
    "open('x.txt', 'w')",
    "open('x.txt', mode='a')",
    "open('x.txt', mode)",
    "path.open('w')",
    "path.write_text(value)",
    "path.write_bytes(data)",
    "json.dump(payload, handle)",
    "import logging",
    "from logging import getLogger",
    "import subprocess",
    "import pickle",
    "import shutil",
    "import warnings",
    "import pprint",
    "sys.stdout.write(value)",
    "sys.stderr.write(value)",
    "os.system(command)",
    "breakpoint()",
    "eval(code)",
    "exec(code)",
    "df.to_parquet('x.parquet')",
)


@pytest.mark.parametrize("source", LEAKS)
def test_leaks_detected(source: str) -> None:
    assert sentinel.check_source(source, "step.py") != []


@pytest.mark.parametrize(
    "source",
    [
        "open('x.txt')",
        "open('x.txt', 'r')",
        "path.read_text(encoding='utf-8')",
        "gate.write_table('t', df, dims=['unit'])",
        "df.groupby('unit').size()",
    ],
)
def test_allowed_code_passes(source: str) -> None:
    assert sentinel.check_source(source, "step.py") == []


def test_violation_reports_file_and_line() -> None:
    assert sentinel.check_source("x = 1\nprint(x)\n", "steps/a.py") == ["steps/a.py:2: print()"]


def test_allowed_descriptions_are_skipped() -> None:
    source = "open(p, 'w')\nprint(1)\n"
    assert sentinel.check_source(source, "a.py", sentinel.FILE_WRITES) == ["a.py:2: print()"]


def test_without_lists_nothing_is_exempt(tmp_path: Path) -> None:
    (tmp_path / "gate.py").write_text("print(1)\n", encoding="utf-8")
    (tmp_path / "writer.py").write_text("open(p, 'w')\n", encoding="utf-8")
    assert sentinel.violations(tmp_path) == [
        "gate.py:1: print()",
        "writer.py:1: open() for writing",
    ]


def test_file_writer_may_write_files_and_nothing_else(tmp_path: Path) -> None:
    (tmp_path / "reference.py").write_text(
        "open(p, 'w')\npath.write_text(v)\nprint(1)\nimport logging\n", encoding="utf-8"
    )
    (tmp_path / "steps").mkdir()
    (tmp_path / "steps" / "reference.py").write_text("open(p, 'w')\n", encoding="utf-8")
    (tmp_path / "other.py").write_text("open(p, 'w')\n", encoding="utf-8")
    found = sentinel.violations(tmp_path, file_writers=frozenset({"reference.py"}))
    assert found == [
        "other.py:1: open() for writing",
        "reference.py:3: print()",
        "reference.py:4: import logging",
        "steps/reference.py:1: open() for writing",
    ]


def test_exempt_only_at_top_level(tmp_path: Path) -> None:
    (tmp_path / "gate.py").write_text("print(1)\n", encoding="utf-8")
    (tmp_path / "steps").mkdir()
    (tmp_path / "steps" / "gate.py").write_text("print(1)\n", encoding="utf-8")
    found = sentinel.violations(tmp_path, exempt=frozenset({"gate.py", "runner.py"}))
    assert found == ["steps/gate.py:1: print()"]


def test_module_imported_from_outside_the_package_is_not_seen(tmp_path: Path) -> None:
    """Limit: the sentinel reads only the package it is given, so a module a step imports from
    elsewhere is never checked."""
    package = tmp_path / "package"
    package.mkdir()
    (package / "step.py").write_text("import helper\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "helper.py").write_text("print(1)\n", encoding="utf-8")

    assert sentinel.violations(package) == []
    assert sentinel.violations(elsewhere) == ["helper.py:1: print()"]


# --- module functions named open ------------------------------------------------------------


MODULE_OPEN_WRITES = (
    "gzip.open('res.gz', 'wt')",
    "io.open('res.csv', 'w')",
    "bz2.open('res.bz2', 'wb')",
    "lzma.open('res.lz', 'at')",
    "codecs.open('res.csv', 'w', 'utf-8')",
    "builtins.open('res.csv', 'w')",
    "gzip.open('res.gz', mode)",
    "import gzip as gz\ngz.open('res.gz', 'wt')",
)


@pytest.mark.parametrize("source", MODULE_OPEN_WRITES)
def test_module_open_reads_the_mode_from_the_second_argument(source: str) -> None:
    found = sentinel.check_source(source, "step.py")
    assert [line.rsplit(": ", 1)[1] for line in found] == [".open() for writing"]


def test_module_open_imported_by_name_reads_the_second_argument() -> None:
    source = "from gzip import open as gopen\ngopen('res.gz', 'wt')\n"
    assert sentinel.check_source(source, "step.py") == ["step.py:2: open() for writing"]


@pytest.mark.parametrize(
    "source",
    [
        "gzip.open('res.gz')",
        "gzip.open('res.gz', 'rt')",
        "io.open('wax.csv')",
        "io.open('wax.csv', mode='r')",
        "codecs.open('wax.csv', 'r', 'utf-8')",
        "path.open()",
        "path.open('r')",
    ],
)
def test_module_open_for_reading_passes(source: str) -> None:
    assert sentinel.check_source(source, "step.py") == []


# --- more names on the lists ----------------------------------------------------------------


NAMED_LEAKS = (
    ("numpy.save('a.npy', values)", "numpy.save"),
    ("numpy.savetxt('a.txt', values)", "numpy.savetxt"),
    ("numpy.savez('a.npz', values)", "numpy.savez"),
    ("numpy.savez_compressed('a.npz', values)", "numpy.savez_compressed"),
    ("os.execl(path, path)", "os.execl"),
    ("os.execle(path, path, environ)", "os.execle"),
    ("os.execlp(name, name)", "os.execlp"),
    ("os.execlpe(name, name, environ)", "os.execlpe"),
    ("os.execv(path, args)", "os.execv"),
    ("os.execve(path, args, environ)", "os.execve"),
    ("os.execvp(name, args)", "os.execvp"),
    ("os.execvpe(name, args, environ)", "os.execvpe"),
    ("os.spawnl(mode, path, path)", "os.spawnl"),
    ("os.spawnle(mode, path, path, environ)", "os.spawnle"),
    ("os.spawnlp(mode, name, name)", "os.spawnlp"),
    ("os.spawnlpe(mode, name, name, environ)", "os.spawnlpe"),
    ("os.spawnv(mode, path, args)", "os.spawnv"),
    ("os.spawnve(mode, path, args, environ)", "os.spawnve"),
    ("os.spawnvp(mode, name, args)", "os.spawnvp"),
    ("os.spawnvpe(mode, name, args, environ)", "os.spawnvpe"),
    ("os.posix_spawn(path, args, environ)", "os.posix_spawn"),
    ("os.posix_spawnp(name, args, environ)", "os.posix_spawnp"),
    ("os.popen(command)", "os.popen"),
    ("os.write(descriptor, data)", "os.write"),
    ("sys.__stdout__.write(value)", "sys.__stdout__"),
    ("sys.__stderr__.write(value)", "sys.__stderr__"),
    ("import socket", "import socket"),
    ("import urllib.request", "import urllib.request"),
    ("from urllib.request import urlopen", "import urllib.request"),
    ("import multiprocessing", "import multiprocessing"),
    ("from multiprocessing import Pool", "import multiprocessing"),
    ("import tempfile", "import tempfile"),
    ("import sqlite3", "import sqlite3"),
    ("import http.client", "import http.client"),
    ("from ftplib import FTP", "import ftplib"),
    ("import smtplib", "import smtplib"),
    ("os.fdopen(descriptor, 'w')", "os.fdopen"),
    ("from os import fdopen", "os.fdopen"),
)


@pytest.mark.parametrize(("source", "description"), NAMED_LEAKS)
def test_numpy_writers_process_starts_and_network_modules_detected(
    source: str, description: str
) -> None:
    assert sentinel.check_source(source, "step.py") == [f"step.py:1: {description}"]


PANDAS_WRITERS = (
    "to_hdf('x.h5', 'k')",
    "to_orc('x.orc')",
    "to_xml('x.xml')",
    "to_string('x.txt')",
    "to_json('x.json')",
    "to_pickle('x.pkl')",
    "to_html('x.html')",
    "to_markdown('x.md')",
    "to_latex('x.tex')",
    "to_clipboard()",
    "to_feather('x.feather')",
    "to_stata('x.dta')",
)


@pytest.mark.parametrize("writer", PANDAS_WRITERS)
def test_more_pandas_writers_detected(writer: str) -> None:
    name = writer.split("(")[0]
    assert sentinel.check_source(f"df.{writer}", "step.py") == [f"step.py:1: .{name}()"]


def test_every_name_on_the_sentinel_lists_has_a_detection_case() -> None:
    """A name added to a list of the sentinel without a case above turns this test red."""
    sources = [
        *LEAKS,
        *MODULE_OPEN_WRITES,
        *(source for source, _ in NAMED_LEAKS),
        *(f"df.{writer}" for writer in PANDAS_WRITERS),
    ]
    found = {
        source: {line.rsplit(": ", 1)[1] for line in sentinel.check_source(source, "step.py")}
        for source in sources
    }
    reported: set[str] = set().union(*found.values())
    expected = {
        *(f"{name}()" for name in sentinel.BANNED_CALLS),
        *(f".{name}()" for name in sentinel.BANNED_METHODS),
        *(f"{owner}.{name}" for owner, name in sentinel.BANNED_ATTRIBUTES),
        *sentinel.FILE_WRITES,
    }
    missing = sorted(expected - reported)
    missing += sorted(
        f"import {module}"
        for module in sentinel.BANNED_MODULES
        if not any(description.split(".")[0] == f"import {module}" for description in reported)
    )
    missing += sorted(
        f"{module}.open()"
        for module in sentinel.MODULE_OPENS
        if not any(
            source.startswith(f"{module}.open(") and ".open() for writing" in descriptions
            for source, descriptions in found.items()
        )
    )
    assert missing == []


# --- aliases --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("import os as o\no.system(command)\n", ["step.py:2: os.system"]),
        ("from os import system\nsystem(command)\n", ["step.py:1: os.system"]),
        ("from os import execv as start\nstart(path, args)\n", ["step.py:1: os.execv"]),
        ("from os import *\nsystem(command)\n", ["step.py:1: from os import *"]),
        ("from sys import stdout\nstdout.write(value)\n", ["step.py:1: sys.stdout"]),
        ("import sys as s\ns.stderr.write(value)\n", ["step.py:2: sys.stderr"]),
        ("import numpy as np\nnp.save('a.npy', values)\n", ["step.py:2: numpy.save"]),
        ("from numpy import savetxt\n", ["step.py:1: numpy.savetxt"]),
        ("from builtins import print as say\nsay(df)\n", ["step.py:2: print()"]),
        ("import builtins\nbuiltins.print(df)\n", ["step.py:2: print()"]),
    ],
)
def test_import_aliases_are_resolved(source: str, found: list[str]) -> None:
    assert sentinel.check_source(source, "step.py") == found


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("p = print\np(df)\n", ["step.py:1: alias of print()"]),
        ("show: object = display\n", ["step.py:1: alias of display()"]),
        ("if (run := eval):\n    pass\n", ["step.py:1: alias of eval()"]),
        ("save = df.to_csv\nsave('x.csv')\n", ["step.py:1: alias of .to_csv()"]),
        ("import builtins\nsay = builtins.print\n", ["step.py:2: alias of print()"]),
    ],
)
def test_name_bound_to_a_banned_callable_is_reported_at_the_binding(
    source: str, found: list[str]
) -> None:
    assert sentinel.check_source(source, "step.py") == found


@pytest.mark.parametrize(
    "source",
    [
        "import os as o\no.path.join(a, b)\n",
        "from os import path\npath.join(a, b)\n",
        "from os.path import join\n",
        "import numpy as np\nnp.load('a.npy')\n",
        "from numpy import mean\n",
        "size = len\n",
        (
            "from sci_analytics.gate import Gate\n\n\ndef step(gate: Gate) -> None:\n"
            "    gate.write_table('t', df, dims=['unit'])\n"
        ),
    ],
)
def test_harmless_aliases_pass(source: str) -> None:
    assert sentinel.check_source(source, "step.py") == []


# --- a gate built by step code --------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("Gate(lambda: out, 10)\n", ["step.py:1: Gate()"]),
        ("from sci_analytics.gate import Gate as G\nG(out_dir, 10)\n", ["step.py:2: Gate()"]),
        ("from sci_analytics import gate\ngate.Gate(out_dir, 10)\n", ["step.py:2: Gate()"]),
        ("from .gate import Gate as G\nG(out_dir, 10)\n", ["step.py:2: Gate()"]),
        ("Gate.from_deployment()\n", ["step.py:1: Gate.from_deployment()"]),
        ("make = Gate\n", ["step.py:1: alias of Gate()"]),
        ("build(out_dir, 1, allow_below_floor=True)\n", ["step.py:1: allow_below_floor"]),
        ("flag = settings.allow_below_floor\n", ["step.py:1: allow_below_floor"]),
        ("flag = getattr(settings, 'allow_below_floor')\n", ["step.py:1: allow_below_floor"]),
    ],
)
def test_own_gate_and_floor_switch_are_reported(source: str, found: list[str]) -> None:
    assert sentinel.check_source(source, "step.py") == found


@pytest.mark.parametrize(
    ("source", "found"),
    [
        (
            "from sci_analytics.gate import Gate\n\n\nclass Own(Gate):\n    pass\n",
            ["step.py:4: subclass of Gate"],
        ),
        (
            "from sci_analytics import gate\n\n\nclass Own(gate.Gate):\n    pass\n",
            ["step.py:4: subclass of Gate"],
        ),
        (
            "from sci_analytics.gate import Gate as G\n\n\nclass Own(G, object):\n    pass\n",
            ["step.py:4: subclass of Gate"],
        ),
        (
            "from sci_analytics.gate import Gate\n\nGate._suppress = lambda *args: None\n",
            ["step.py:3: assignment to a Gate attribute"],
        ),
        (
            "from sci_analytics import gate\n\ngate.Gate._suppress = None\n",
            ["step.py:3: assignment to a Gate attribute"],
        ),
        ("gate.min_n = 1\n", ["step.py:1: assignment to min_n"]),
        ("gate.min_n -= 1\n", ["step.py:1: assignment to min_n"]),
        ("self.gate.min_n: int = 1\n", ["step.py:1: assignment to min_n"]),
        ("a, (b.min_n, c) = 1, (2, 3)\n", ["step.py:1: assignment to min_n"]),
    ],
)
def test_changed_gate_is_reported(source: str, found: list[str]) -> None:
    assert sentinel.check_source(source, "step.py") == found


@pytest.mark.parametrize(
    "source",
    [
        "class Own(Base):\n    pass\n",
        "min_n = 10\n",
        "def f(min_n: int = 10) -> int:\n    return min_n\n",
        "limit = gate.min_n\n",
        "table.size = 1\n",
        "other.Gates = 1\n",
        "found = gate.written()\n",
    ],
)
def test_reading_the_threshold_and_unrelated_changes_pass(source: str) -> None:
    assert sentinel.check_source(source, "step.py") == []


@pytest.mark.parametrize(
    ("source", "member"),
    [
        ("gate._suppress = lambda *args: None\n", "_suppress"),
        ("gate.forbidden_columns = re.compile('^$')\n", "forbidden_columns"),
        ("gate._out_dir = lambda: elsewhere\n", "_out_dir"),
        ("self.gate.write_table = write\n", "write_table"),
        ("gate._written += [path]\n", "_written"),
        ("gate.write_table += extra\n", "write_table"),
        ("gate.written += 1\n", "written"),
        ("gate.run_manifest: str = 'elsewhere'\n", "run_manifest"),
        ("a, gate.null_share_notes = 1, ('', '')\n", "null_share_notes"),
    ],
)
def test_assignment_to_a_gate_member_on_any_object_is_reported(source: str, member: str) -> None:
    expected = [f"step.py:1: assignment to Gate member {member}"]
    assert sentinel.check_source(source, "step.py") == expected


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("from sci_analytics import gate as g\n\ng.MAX_ROWS = 10**9\n", "step.py:3: MAX_ROWS"),
        (
            "import sci_analytics.gate\n\nsci_analytics.gate.MIN_N_FLOOR = 1\n",
            "step.py:3: MIN_N_FLOOR",
        ),
        ("g._FULL_DATE = never\n", "step.py:1: _FULL_DATE"),
        ("g.MAX_DIMS += 1\n", "step.py:1: MAX_DIMS"),
        ("g._dump = save\n", "step.py:1: _dump"),
        ("g._dump += save\n", "step.py:1: _dump"),
        ("g.GateError += other\n", "step.py:1: GateError"),
    ],
)
def test_assignment_to_a_gate_module_name_is_reported(source: str, found: str) -> None:
    place, _, name = found.rpartition(": ")
    expected = [f"{place}: assignment to gate module name {name}"]
    assert sentinel.check_source(source, "step.py") == expected


@pytest.mark.parametrize(
    "source",
    [
        "setattr(gate, '_suppress', None)\n",
        "vars(gate)['min_n'] = 1\n",
        "gate.__dict__['forbidden_columns'] = None\n",
        "del gate._suppress\n",
        "write_table += extra\n",
        "vars(gate)['write_table'] += extra\n",
    ],
)
def test_gate_change_through_setattr_vars_dict_or_del_is_not_seen(source: str) -> None:
    """Pinned limit: only an assignment statement to an attribute is read."""
    assert sentinel.check_source(source, "step.py") == []


def _own_names(namespace: Mapping[str, object]) -> set[str]:
    return {name for name in namespace if not (name.startswith("__") and name.endswith("__"))}


def test_gate_member_list_holds_every_member_of_the_gate_class(tmp_path: Path) -> None:
    """The sentinel reads the members from the gate source, so a new member needs no change."""
    members = _own_names(vars(gate_module.Gate))
    instance = set(vars(gate_module.Gate(lambda: tmp_path, 10)))
    assert members | instance <= sentinel.GATE_MEMBERS


def test_gate_module_name_list_holds_every_top_level_name_of_the_gate_module() -> None:
    source = Path(gate_module.__file__)
    assert source == Path(sentinel.__file__).with_name("gate.py")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported.update((alias.asname or alias.name).split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.update(alias.asname or alias.name for alias in node.names)
    assert _own_names(vars(gate_module)) - imported <= sentinel.GATE_MODULE_NAMES
    assert sentinel.GATE_MODULE_NAMES.isdisjoint(imported)


def test_gate_rule_skips_the_exempt_modules(tmp_path: Path) -> None:
    source = "Gate(lambda: out, 1, allow_below_floor=True)\n"
    (tmp_path / "adapter.py").write_text(source, encoding="utf-8")
    (tmp_path / "steps").mkdir()
    (tmp_path / "steps" / "step.py").write_text(source, encoding="utf-8")
    found = sentinel.violations(tmp_path, exempt=frozenset({"adapter.py"}))
    assert found == ["steps/step.py:1: Gate()", "steps/step.py:1: allow_below_floor"]


def test_sentinel_imports_only_stdlib() -> None:
    source = Path(sentinel.__file__).read_text(encoding="utf-8")
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            names.add(node.module.split(".")[0])
    assert names <= set(sys.stdlib_module_names)
