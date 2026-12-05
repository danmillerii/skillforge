"""SkillForge F1 static gate.

check_skill(skill_dir) -> list[finding].  An empty list means the skill
passes every static rule.  A finding is a dict with keys: file, line, rule,
detail.  The gate is deliberately conservative: it is ONE layer of defence;
anything it cannot see statically is still contained by the sandbox runner.

Rules (see docs/f1-report.md):
  * imports limited to a fixed allow-list; relative + dynamic imports rejected
  * dangerous builtins rejected (eval/exec/compile/__import__/open/input/
    breakpoint), and getattr/setattr/delattr/globals/locals/vars rejected when
    their argument is not a literal
  * any attribute access to a double-underscore name (dunder escapes) rejected
  * references to forbidden module names rejected
  * a top-level execute(**kwargs) is required
  * manifest.json required + validated against a tiny hand-written schema
  * AST node-count / file-size caps
"""
from __future__ import annotations

import ast
import json
import os
import re

MODULE = "main.py"
MANIFEST = "manifest.json"

# ---- import allow-list -----------------------------------------------------
ALLOWED_MODULES = {
    "json", "math", "re", "datetime", "statistics", "itertools", "functools",
    "collections", "dataclasses", "typing", "string", "decimal", "fractions",
    "hashlib", "base64", "textwrap", "urllib.parse", "html", "uuid", "random",
    "operator", "enum", "copy", "heapq", "bisect",
}

# Modules that must never be reachable even if someone tries to alias them.
FORBIDDEN_MODULES = {
    "os", "sys", "subprocess", "socket", "ctypes", "pickle", "marshal",
    "shutil", "pathlib", "importlib", "builtins", "threading",
    "multiprocessing", "signal",
}

# Builtins that are always rejected (any call or bare reference).
FORBIDDEN_BUILTINS = {
    "eval", "exec", "compile", "__import__", "open", "input", "breakpoint",
}

# Builtins rejected only when their argument is non-literal.
DYNAMIC_BUILTINS = {"getattr", "setattr", "delattr", "globals", "locals", "vars"}

# Bare names (not attribute access) that are escape-relevant.
FORBIDDEN_NAMES = {
    "__builtins__", "__loader__", "__spec__", "__globals__", "__class__",
    "__subclasses__", "__mro__", "__bases__", "__dict__", "__code__",
    "__getattribute__", "__import__", "__closure__", "__reduce__",
}

# Introspection attributes that reach frames, code objects, globals or the builtins dict.
FORBIDDEN_ATTRS = {
    "gi_frame", "gi_code", "gi_yieldfrom", "cr_frame", "cr_code", "cr_await",
    "ag_frame", "ag_code", "f_globals", "f_builtins", "f_locals", "f_back",
    "f_code", "f_trace", "tb_frame", "tb_next", "co_code", "co_consts",
    "func_globals", "mro", "attrgetter", "methodcaller", "Formatter", "Template",
    "format_map",
}
# Strings that name an escape path; rejected wherever they appear (also after constant folding).
DANGEROUS_DUNDER_TOKENS = {
    "__import__", "__builtins__", "__class__", "__subclasses__", "__globals__",
    "__code__", "__dict__", "__mro__", "__bases__", "__base__", "__getattribute__",
    "__loader__", "__spec__", "__reduce__", "__closure__",
}
# Plain-word tokens: rejected only when BUILT by concatenation/join/format, or used as a subscript key.
DANGEROUS_WORD_TOKENS = {
    "open", "eval", "exec", "compile", "builtins", "importlib", "subprocess",
    "socket", "ctypes", "os", "sys", "input", "breakpoint",
}
EXTRA_FORBIDDEN_BUILTINS = {"super", "memoryview"}
# A str.format replacement FIELD NAME that does attribute or index lookup (the format spec after ':' is fine).
FORMAT_LOOKUP_RE = re.compile(r"\{[^{}:!]*[.\[][^{}]*\}")

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
MAX_NODES = 4000
MAX_SRC_BYTES = 1 * 1024 * 1024


def _f(file, line, rule, detail=""):
    return {"file": file, "line": line, "rule": rule, "detail": detail}


def _is_literal(node) -> bool:
    return isinstance(node, ast.Constant)


def _is_literal_str(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


# --------------------------------------------------------------------------
def _check_imports(tree, fname, out):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if alias.name not in ALLOWED_MODULES and root_mod not in ALLOWED_MODULES:
                    out.append(_f(fname, node.lineno, "import_not_allowed",
                                 f"import {alias.name}"))
                if root_mod in FORBIDDEN_MODULES:
                    out.append(_f(fname, node.lineno, "import_forbidden",
                                 f"import {alias.name}"))
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                out.append(_f(fname, node.lineno, "import_relative",
                             "relative import"))
                continue
            mod = node.module or ""
            root_mod = mod.split(".")[0]
            for a in node.names:
                if a.name in FORBIDDEN_ATTRS or a.name.startswith("_"):
                    out.append(_f(fname, node.lineno, "import_forbidden_name",
                                  f"from {mod} import {a.name}"))
            if any(a.name == "*" for a in node.names):
                out.append(_f(fname, node.lineno, "import_star",
                             f"from {mod} import *"))
            if mod not in ALLOWED_MODULES and root_mod not in ALLOWED_MODULES:
                out.append(_f(fname, node.lineno, "import_not_allowed",
                              f"from {mod} import ..."))
            if root_mod in FORBIDDEN_MODULES:
                out.append(_f(fname, node.lineno, "import_forbidden",
                              f"from {mod} import ..."))


def _fold(node):
    """Constant-fold simple string expressions; None when the value is not statically known."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l, r = _fold(node.left), _fold(node.right)
        return l + r if l is not None and r is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _fold(node.left)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                return None
        return "".join(parts)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "join" and node.args
            and isinstance(node.args[0], (ast.List, ast.Tuple))):
        sep = _fold(node.func.value)
        items = [_fold(e) for e in node.args[0].elts]
        if sep is not None and all(i is not None for i in items):
            return sep.join(items)
    return None


def _check_strings(tree, fname, out):
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript):
            key = _fold(node.slice)
            if key is not None and (key in DANGEROUS_WORD_TOKENS or key in DANGEROUS_DUNDER_TOKENS):
                out.append(_f(fname, node.lineno, "dangerous_subscript", repr(key)))
        if isinstance(node, (ast.Constant, ast.BinOp, ast.JoinedStr, ast.Call)):
            val = _fold(node)
            if val is None:
                continue
            constructed = not isinstance(node, ast.Constant)
            if any(t in val for t in DANGEROUS_DUNDER_TOKENS):
                out.append(_f(fname, getattr(node, "lineno", 0), "dangerous_string", repr(val)[:60]))
            elif constructed and val in DANGEROUS_WORD_TOKENS:
                out.append(_f(fname, getattr(node, "lineno", 0), "dangerous_string_built", repr(val)))


def _check_calls_and_names(tree, fname, out):
    call_funcs = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for node in ast.walk(tree):
        if (isinstance(node, ast.Name) and node.id in ("getattr", "setattr", "delattr", "hasattr", "vars", "globals", "locals", "dir")
                and id(node) not in call_funcs):
            out.append(_f(fname, node.lineno, "dynamic_builtin_ref", "%s used as a value (not called directly)" % node.id))
        # attribute access to any dunder or private name, and frame/code introspection names
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                out.append(_f(fname, node.lineno, "dunder_attr",
                             f".{node.attr}"))
            elif node.attr.startswith("_"):
                out.append(_f(fname, node.lineno, "private_attr", f".{node.attr}"))
            if node.attr in FORBIDDEN_ATTRS:
                out.append(_f(fname, node.lineno, "forbidden_attr", f".{node.attr}"))
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                pass
            continue

        if isinstance(node, ast.Name) and node.id in EXTRA_FORBIDDEN_BUILTINS:
            out.append(_f(fname, node.lineno, "forbidden_builtin", node.id))

        # str.format / format_map: the receiver must be a literal string with no attribute/index lookups
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("format", "format_map")):
            tmpl = _fold(node.func.value)
            if tmpl is None:
                out.append(_f(fname, node.lineno, "format_nonliteral",
                              ".format on a non-literal string"))
            elif FORMAT_LOOKUP_RE.search(tmpl):
                out.append(_f(fname, node.lineno, "format_introspection", repr(tmpl)[:60]))

        # type() with three arguments builds new classes
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "type" and len(node.args) == 3):
            out.append(_f(fname, node.lineno, "type_three_arg", "type(name, bases, dict)"))

        # bare forbidden names
        if isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            out.append(_f(fname, node.lineno, "forbidden_name", node.id))
        if isinstance(node, ast.Name) and node.id in FORBIDDEN_MODULES:
            out.append(_f(fname, node.lineno, "forbidden_module_ref", node.id))
        if isinstance(node, ast.Name) and node.id in FORBIDDEN_BUILTINS:
            out.append(_f(fname, node.lineno, "forbidden_builtin", node.id))

        # dynamic / dangerous calls
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fn = node.func.id
            if fn in ("getattr", "setattr", "delattr", "hasattr"):
                name_arg = node.args[1] if len(node.args) >= 2 else None
                if name_arg is None or not _is_literal_str(name_arg):
                    out.append(_f(fname, node.lineno, "dynamic_attr",
                                  f"{fn}() with non-literal attribute name"))
                elif name_arg.value.startswith("_") or name_arg.value in FORBIDDEN_ATTRS:
                    out.append(_f(fname, node.lineno, "private_getattr",
                                  f"{fn}(..., {name_arg.value!r})"))
            elif fn in ("globals", "locals", "vars"):
                if any(not _is_literal(a) for a in node.args):
                    out.append(_f(fname, node.lineno, "dynamic_builtin",
                                 f"{fn}() with non-literal argument"))
                if fn == "vars" and not node.args:
                    out.append(_f(fname, node.lineno, "dynamic_builtin",
                                 "vars() (no args)"))


def _check_execute(tree, fname, out):
    top_funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    ex = next((n for n in top_funcs if n.name == "execute"), None)
    if ex is None:
        out.append(_f(fname, 0, "no_execute", "no top-level execute(**kwargs)"))
        return
    if ex.args.kwarg is None:
        out.append(_f(fname, ex.lineno, "execute_no_kwargs",
                      "execute() must accept **kwargs"))


def _check_manifest(skill_dir, out):
    path = os.path.join(skill_dir, MANIFEST)
    if not os.path.isfile(path):
        out.append(_f(MANIFEST, 0, "manifest_missing", "manifest.json required"))
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as e:
        out.append(_f(MANIFEST, 0, "manifest_invalid_json", str(e)))
        return
    if not isinstance(data, dict):
        out.append(_f(MANIFEST, 0, "manifest_not_object", "top-level must be object"))
        return
    for key in ("name", "version", "description"):
        if not isinstance(data.get(key), str) or not data.get(key):
            out.append(_f(MANIFEST, 0, f"manifest_{key}", f"{key} must be a non-empty string"))
    name = data.get("name")
    if isinstance(name, str) and not NAME_RE.match(name):
        out.append(_f(MANIFEST, 0, "manifest_name_regex",
                      f"name {name!r} !~ {NAME_RE.pattern}"))
    perms = data.get("permissions")
    if not isinstance(perms, dict):
        out.append(_f(MANIFEST, 0, "manifest_permissions",
                      "permissions object with network/read/write/secrets required"))
    else:
        for key in ("network", "read", "write", "secrets"):
            if key not in perms:
                out.append(_f(MANIFEST, 0, "manifest_permissions",
                              f"permissions.{key} required"))
            elif not isinstance(perms[key], list):
                out.append(_f(MANIFEST, 0, "manifest_permissions",
                              f"permissions.{key} must be a list"))
            elif perms[key]:
                out.append(_f(MANIFEST, 0, "manifest_permissions",
                              f"permissions.{key} must be empty in F1"))


# --------------------------------------------------------------------------
def check_skill(skill_dir: str) -> list:
    findings: list = []
    main_path = os.path.join(skill_dir, MODULE)
    if not os.path.isfile(main_path):
        findings.append(_f(MODULE, 0, "no_module", "main.py required"))
    else:
        try:
            with open(main_path, "rb") as fh:
                raw = fh.read()
            if len(raw) > MAX_SRC_BYTES:
                findings.append(_f(MODULE, 0, "file_too_big",
                                   f"{len(raw)} bytes > {MAX_SRC_BYTES}"))
            src = raw.decode("utf-8")
            tree = ast.parse(src, filename=MODULE)
        except SyntaxError as e:
            findings.append(_f(MODULE, e.lineno or 0, "syntax_error", str(e)))
            tree = None
        if tree is not None:
            n_nodes = sum(1 for _ in ast.walk(tree))
            if n_nodes > MAX_NODES:
                findings.append(_f(MODULE, 0, "too_complex",
                                   f"{n_nodes} AST nodes > {MAX_NODES}"))
            _check_imports(tree, MODULE, findings)
            _check_calls_and_names(tree, MODULE, findings)
            _check_strings(tree, MODULE, findings)
            _check_execute(tree, MODULE, findings)

    # manifest
    _check_manifest(skill_dir, findings)
    return findings
