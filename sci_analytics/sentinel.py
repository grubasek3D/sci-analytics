"""Sentinel: AST analysis of a package. Outside the gate and the runner nothing prints to the
terminal, writes files or builds its own gate.

The caller names the exempt modules (`exempt`, typically the gate adapter and the runner) and the
modules that may write files (`file_writers`, for example writers of public reference data); all
other bans apply to the latter as to any module. Both lists match top-level modules of the package
only. Only exempt modules may build a `Gate` or name its `allow_below_floor` switch.

The checks match names from fixed lists. Imports are resolved for the whole file, whatever the
scope: a module alias (`import os as o`), a from-import (`from os import system`, reported at the
import) and a star import from a module with banned names. A name bound to a banned callable
(`p = print`) is reported at the binding. There is no data-flow analysis, so these stay unseen: a
banned callable passed as an argument (`map(print, rows)`), returned or kept in a container; a name
rebound after its import; `getattr`, `globals()`, `__import__` and `importlib`; a change made
through `setattr`, `vars()`, `__dict__`, `del` or a subclass of an alias of `Gate`; writers,
network modules and process starts not on the lists; data in the text of an exception.

A subclass of `Gate` and an assignment to an attribute of `Gate` (a replaced method) are reported;
the name `Gate` is resolved through imports. So is an assignment to an attribute of any object
when the attribute is named like a member of `Gate` (method, property, attribute set on the
instance, such as `gate._suppress` or `gate.min_n`) or like a top-level name of the gate module
(constant, function or class, such as `gate_module.MAX_ROWS`). Both name lists are read from the
source of the gate module next to this one, so a new member is covered without a change here. An
augmented assignment (`+=`) counts as an assignment, also to a name that only `def` or `class`
defines: `obj.attr += x` calls `__iadd__` or `__add__` and stores the result, so it can put another
callable in place. A counter field of another object that shares such a name is reported too; the
fix is to rename the field.

The result is only places in the code, so it can be shown on the terminal.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from pathlib import Path

FILE_WRITES = frozenset(
    {"open() for writing", ".open() for writing", ".write_text()", ".write_bytes()"}
)

BANNED_CALLS = frozenset({"print", "pprint", "breakpoint", "display", "exec", "eval"})
BANNED_METHODS = frozenset(
    {
        "to_csv",
        "to_sql",
        "to_excel",
        "to_parquet",
        "to_json",
        "to_pickle",
        "to_html",
        "to_markdown",
        "to_latex",
        "to_clipboard",
        "to_feather",
        "to_stata",
        "to_hdf",
        "to_orc",
        "to_xml",
        "to_string",
        "savefig",
        "write_text",
        "write_bytes",
        "dump",
    }
)
BANNED_MODULES = frozenset(
    {
        "logging",
        "subprocess",
        "pprint",
        "pickle",
        "shutil",
        "warnings",
        "socket",
        "urllib",
        "multiprocessing",
        "tempfile",
        "sqlite3",
        "http",
        "ftplib",
        "smtplib",
    }
)
_OS_PROCESS_STARTS = (
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
)
_NUMPY_WRITERS = ("save", "savetxt", "savez", "savez_compressed")
BANNED_ATTRIBUTES = frozenset(
    {
        ("sys", "stdout"),
        ("sys", "stderr"),
        ("sys", "__stdout__"),
        ("sys", "__stderr__"),
        ("os", "system"),
        ("os", "write"),
        ("os", "popen"),
        ("os", "fdopen"),
        *(("os", name) for name in _OS_PROCESS_STARTS),
        *(("numpy", name) for name in _NUMPY_WRITERS),
    }
)
# `<module>.open(file, mode)` takes the mode second, like the built-in `open`; a method such as
# `Path.open(mode)` takes it first.
MODULE_OPENS = frozenset({"builtins", "io", "codecs", "gzip", "bz2", "lzma"})
_MODULE_OPEN_FUNCTIONS = frozenset(f"{module}.open" for module in MODULE_OPENS)
_MODULES_WITH_BANNED_NAMES = frozenset(module for module, _ in BANNED_ATTRIBUTES)
_GATE = "Gate"
_GATE_FACTORY = "from_deployment"
_SWITCH = "allow_below_floor"
_MIN_N = "min_n"
_ALIAS = "alias of "
_WRITE_MODE_CHARS = frozenset("wax+")
_GATE_SOURCE = Path(__file__).with_name("gate.py")
_NESTED_SCOPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


def _bound_names(scope: ast.AST) -> tuple[set[str], set[str]]:
    """Names bound in the scope of `scope`, nested scopes and imports left out: those that `def`
    or `class` binds, and the others."""
    defined: set[str] = set()
    stored: set[str] = set()
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            stored.add(node.id)
        elif not isinstance(node, _NESTED_SCOPES):
            pending.extend(ast.iter_child_nodes(node))
    return defined, stored


def _instance_attributes(cls: ast.ClassDef) -> set[str]:
    """Attributes the methods of `cls` set on their first parameter (`self`, `cls`)."""
    found: set[str] = set()
    for method in cls.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in method.decorator_list):
            continue
        parameters = [*method.args.posonlyargs, *method.args.args]
        if not parameters:
            continue
        first = parameters[0].arg
        for node in ast.walk(method):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Store)
                and isinstance(node.value, ast.Name)
                and node.value.id == first
            ):
                found.add(node.attr)
    return found


def _gate_names(source: str) -> tuple[frozenset[str], frozenset[str]]:
    """Members of `Gate` and top-level names of the gate module, read from its source."""
    module = ast.parse(source)
    module_defined, module_stored = _bound_names(module)
    members: set[str] = set()
    for node in module.body:
        if isinstance(node, ast.ClassDef) and node.name == _GATE:
            class_defined, class_stored = _bound_names(node)
            members |= class_defined | class_stored | _instance_attributes(node)
    return frozenset(members), frozenset(module_defined | module_stored)


GATE_MEMBERS, GATE_MODULE_NAMES = _gate_names(_GATE_SOURCE.read_text(encoding="utf-8"))


def _open_mode_writes(call: ast.Call, mode_position: int) -> bool:
    mode: ast.expr | None = call.args[mode_position] if len(call.args) > mode_position else None
    for keyword in call.keywords:
        if keyword.arg == "mode":
            mode = keyword.value
    if mode is None:
        return False
    if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
        return bool(_WRITE_MODE_CHARS & set(mode.value))
    return True  # a mode unknown statically counts as writing


def _imported_names(tree: ast.AST) -> dict[str, str]:
    """Local name bound by an import, mapped to the dotted name it imports."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is not None:
                    names[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level + (f"{node.module}." if node.module else "")
            for alias in node.names:
                if alias.name != "*":
                    names[alias.asname or alias.name] = f"{prefix}{alias.name}"
    return names


def _dotted(node: ast.expr, names: Mapping[str, str]) -> str | None:
    """`a.b.c` as text with `a` resolved through the imports; None for other expressions."""
    if isinstance(node, ast.Name):
        return names.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value, names)
        return None if base is None else f"{base}.{node.attr}"
    return None


def _banned_callable(node: ast.expr, names: Mapping[str, str]) -> str | None:
    """Description of the banned callable that `node` names, or None."""
    if isinstance(node, ast.Name) and node.id in BANNED_CALLS:
        return f"{node.id}()"
    if isinstance(node, ast.Attribute) and node.attr in BANNED_METHODS:
        return f".{node.attr}()"
    dotted = _dotted(node, names)
    if dotted is None:
        return None
    owner, _, name = dotted.rpartition(".")
    if owner == "builtins" and name in BANNED_CALLS:
        return f"{name}()"
    if name == _GATE:
        return f"{_GATE}()"
    if name == _GATE_FACTORY and owner.rpartition(".")[2] == _GATE:
        return f"{_GATE}.{_GATE_FACTORY}()"
    return None


def _check_import_from(node: ast.ImportFrom) -> str | None:
    if node.module is None:
        return None
    if node.module.split(".")[0] in BANNED_MODULES:
        return f"import {node.module}"
    if node.level > 0:
        return None
    for alias in node.names:
        if alias.name == "*" and node.module in _MODULES_WITH_BANNED_NAMES:
            return f"from {node.module} import *"
        if (node.module, alias.name) in BANNED_ATTRIBUTES:
            return f"{node.module}.{alias.name}"
    return None


def _check_attribute(node: ast.Attribute, names: Mapping[str, str]) -> str | None:
    if node.attr == _SWITCH:
        return _SWITCH
    # The name as written is checked too, so an import that rebinds `os` hides nothing.
    written = node.value.id if isinstance(node.value, ast.Name) else None
    for owner in (written, _dotted(node.value, names)):
        if owner is not None and (owner, node.attr) in BANNED_ATTRIBUTES:
            return f"{owner}.{node.attr}"
    return None


def _check_call(node: ast.Call, names: Mapping[str, str]) -> str | None:
    func = node.func
    banned = _banned_callable(func, names)
    if banned is not None:
        return banned
    if isinstance(func, ast.Name):
        opens = func.id == "open" or _dotted(func, names) in _MODULE_OPEN_FUNCTIONS
        if opens and _open_mode_writes(node, 1):
            return "open() for writing"
    elif isinstance(func, ast.Attribute) and func.attr == "open":
        position = 1 if _dotted(func.value, names) in MODULE_OPENS else 0
        if _open_mode_writes(node, position):
            return ".open() for writing"
    return None


def _names_switch(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id == _SWITCH
    if isinstance(node, (ast.keyword, ast.arg)):
        return node.arg == _SWITCH
    if isinstance(node, ast.Constant):
        return node.value == _SWITCH
    if isinstance(node, ast.alias):
        return _SWITCH in (node.name.rpartition(".")[2], node.asname)
    return False


def _assigned_attributes(node: ast.AST) -> list[ast.Attribute]:
    """Attributes that an assignment statement writes to, tuple targets included."""
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
        targets = [node.target]
    else:
        return []
    found: list[ast.Attribute] = []
    while targets:
        target = targets.pop()
        if isinstance(target, ast.Attribute):
            found.append(target)
        elif isinstance(target, (ast.Tuple, ast.List)):
            targets.extend(target.elts)
        elif isinstance(target, ast.Starred):
            targets.append(target.value)
    return found


def _check_gate_change(node: ast.AST, names: Mapping[str, str]) -> str | None:
    """A subclass of `Gate`, or an assignment to an attribute of `Gate` or to an attribute named
    like a member of `Gate` or a top-level name of the gate module."""
    if isinstance(node, ast.ClassDef):
        for base in node.bases:
            dotted = _dotted(base, names)
            if dotted is not None and dotted.rpartition(".")[2] == _GATE:
                return f"subclass of {_GATE}"
    for target in _assigned_attributes(node):
        if target.attr == _MIN_N:
            return f"assignment to {_MIN_N}"
        owner = _dotted(target.value, names)
        if owner is not None and owner.rpartition(".")[2] == _GATE:
            return f"assignment to a {_GATE} attribute"
        if target.attr in GATE_MEMBERS:
            return f"assignment to {_GATE} member {target.attr}"
        if target.attr in GATE_MODULE_NAMES:
            return f"assignment to gate module name {target.attr}"
    return None


def _check_node(node: ast.AST, names: Mapping[str, str]) -> str | None:
    changed = _check_gate_change(node, names)
    if changed is not None:
        return changed
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name.split(".")[0] in BANNED_MODULES:
                return f"import {alias.name}"
    elif isinstance(node, ast.ImportFrom):
        return _check_import_from(node)
    elif isinstance(node, ast.Attribute):
        return _check_attribute(node, names)
    elif isinstance(node, ast.Call):
        return _check_call(node, names)
    elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
        bound = _banned_callable(node.value, names)
        return None if bound is None else f"{_ALIAS}{bound}"
    elif _names_switch(node):
        return _SWITCH
    return None


def check_source(source: str, label: str, allowed: frozenset[str] = frozenset()) -> list[str]:
    """Violations in one source file as `file:line: description`, without those in `allowed`."""
    tree = ast.parse(source)
    names = _imported_names(tree)
    found: list[str] = []
    for node in ast.walk(tree):
        problem = _check_node(node, names)
        if problem is not None and problem not in allowed:
            found.append(f"{label}:{getattr(node, 'lineno', 0)}: {problem}")
    return sorted(found)


def violations(
    package_dir: Path,
    *,
    exempt: frozenset[str] = frozenset(),
    file_writers: frozenset[str] = frozenset(),
) -> list[str]:
    """Violations in the whole package, skipping the top-level modules named in `exempt`.

    Top-level modules named in `file_writers` may write files; the other bans apply to them.
    """
    found: list[str] = []
    for path in sorted(package_dir.rglob("*.py")):
        relative = path.relative_to(package_dir)
        top_level = len(relative.parts) == 1
        if top_level and relative.name in exempt:
            continue
        allowed = FILE_WRITES if top_level and relative.name in file_writers else frozenset()
        found.extend(check_source(path.read_text(encoding="utf-8"), relative.as_posix(), allowed))
    return found
