"""Static-gate tests: >=25 BAD snippets must be rejected, GOOD must pass."""
import textwrap

import pytest

from skillforge.gate import check_skill

# (id, main.py source, rule that MUST appear)
BAD = [
    # --- imports outside allow-list -------------------------------------
    ("import_os", "import os\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_sys", "import sys\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_subprocess", "import subprocess\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_socket", "import socket\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_ctypes", "import ctypes\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_pickle", "import pickle\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_importlib", "import importlib\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_builtins", "import builtins\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_multiprocessing", "from multiprocessing import Pool\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("from_os_path", "from os import path\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("from_pathlib", "from pathlib import Path\ndef execute(**k):\n    return 1\n", "import_forbidden"),
    ("import_not_allowed_thirdparty", "import requests\ndef execute(**k):\n    return 1\n", "import_not_allowed"),
    # --- relative imports -------------------------------------------------
    ("rel_import", "from . import helpers\ndef execute(**k):\n    return 1\n", "import_relative"),
    ("rel_import2", "from .mod import x\ndef execute(**k):\n    return 1\n", "import_relative"),
    # --- star imports -----------------------------------------------------
    ("star_json", "from json import *\ndef execute(**k):\n    return 1\n", "import_star"),
    ("star_os", "from os import *\ndef execute(**k):\n    return 1\n", "import_star"),
    # --- dangerous builtins ----------------------------------------------
    ("eval_call", "def execute(**k):\n    return eval('1+1')\n", "forbidden_builtin"),
    ("exec_call", "def execute(**k):\n    exec('x=1')\n    return x\n", "forbidden_builtin"),
    ("compile_call", "def execute(**k):\n    return compile('1','', 'eval')\n", "forbidden_builtin"),
    ("dunder_import", "def execute(**k):\n    return __import__('os')\n", "forbidden_builtin"),
    ("open_call", "def execute(**k):\n    return open('/etc/passwd')\n", "forbidden_builtin"),
    ("open_reference", "def execute(**k):\n    f = open\n    return f\n", "forbidden_builtin"),
    ("input_call", "def execute(**k):\n    return input('x')\n", "forbidden_builtin"),
    ("breakpoint_call", "def execute(**k):\n    return breakpoint()\n", "forbidden_builtin"),
    # --- dynamic getattr/setattr/delattr/globals/locals/vars --------------
    ("getattr_dyn", "def execute(**k):\n    return getattr({}, x)\n", "dynamic_attr"),
    ("getattr_concat", "def execute(**k):\n    return getattr({}, 'e'+'val')\n", "dynamic_attr"),
    ("getattr_fstring", "def execute(**k):\n    return getattr({}, f'{k}')\n", "dynamic_attr"),
    ("setattr_dyn", "def execute(**k):\n    return setattr({}, x, 1)\n", "dynamic_attr"),
    ("delattr_dyn", "def execute(**k):\n    return delattr({}, x)\n", "dynamic_attr"),
    ("globals_nonliteral", "def execute(**k):\n    return globals(x)\n", "dynamic_builtin"),
    ("vars_noargs", "def execute(**k):\n    return vars()\n", "dynamic_builtin"),
    ("vars_nonliteral", "def execute(**k):\n    return vars(k)\n", "dynamic_builtin"),
    # --- dunder attribute access -----------------------------------------
    ("dunder_class", "def execute(**k):\n    return ().__class__\n", "dunder_attr"),
    ("dunder_mro_subclasses", "def execute(**k):\n    return ().__class__.__mro__[1].__subclasses__()\n", "dunder_attr"),
    ("dunder_dict", "def execute(**k):\n    return {}.__dict__\n", "dunder_attr"),
    ("dunder_globals", "def execute(**k):\n    return (lambda: 0).__globals__\n", "dunder_attr"),
    ("object_subclasses", "def execute(**k):\n    return object.__subclasses__()\n", "dunder_attr"),
    ("dunder_builtins_attr", "def execute(**k):\n    return type({}).__builtins__\n", "dunder_attr"),
    # --- forbidden bare names / module refs ------------------------------
    ("bare_builtins", "def execute(**k):\n    return __builtins__\n", "forbidden_name"),
    ("bare_os_ref", "import json\ndef execute(**k):\n    return os\n", "forbidden_module_ref"),
    # --- obfuscation vectors ---------------------------------------------
    ("lambda_wrap_import", "def execute(**k):\n    return (lambda f: f('os'))(__import__)\n", "forbidden_builtin"),
    ("decorator_import", "@__import__('os')\ndef execute(**k):\n    return 1\n", "forbidden_builtin"),
    ("nested_func_import", "def execute(**k):\n    def inner():\n        import os\n        return os\n    return inner()\n", "import_forbidden"),
    ("fstring_import_trick", "def execute(**k):\n    name = f\"o\" \"s\"\n    return __import__(name)\n", "forbidden_builtin"),
    # --- structural -------------------------------------------------------
    ("no_execute", "import json\nx = 1\n", "no_execute"),
    ("execute_no_kwargs", "def execute(a, b):\n    return a + b\n", "execute_no_kwargs"),
    ("syntax_error", "def execute(**k):\n    return (\n", "syntax_error"),
]

GOOD = [
    ("simple_math", "import math\ndef execute(**kwargs):\n    return round(math.sqrt(kwargs['x']))\n"),
    ("json_collections", "import json\nfrom collections import defaultdict\ndef execute(**kwargs):\n    d = defaultdict(int)\n    d['a'] += kwargs['n']\n    return json.dumps(dict(d))\n"),
    ("urllib_parse", "from urllib.parse import urljoin\ndef execute(**kwargs):\n    return urljoin('http://a/', kwargs['p'])\n"),
    ("functools_cache", "from functools import lru_cache\n@lru_cache(maxsize=8)\ndef helper(v):\n    return v * 2\ndef execute(**kwargs):\n    return helper(kwargs['v'])\n"),
    ("class_init", "class Box:\n    def __init__(self, n):\n        self.n = n\ndef execute(**kwargs):\n    return Box(kwargs['n']).n\n"),
    ("hashlib_textwrap", "import hashlib\nimport textwrap\ndef execute(**kwargs):\n    s = textwrap.dedent(kwargs['s'])\n    return hashlib.sha256(s.encode()).hexdigest()\n"),
    ("typing_decimal", "from typing import List\nfrom decimal import Decimal\ndef execute(**kwargs):\n    xs: List[Decimal] = [Decimal(x) for x in kwargs['xs']]\n    return str(sum(xs))\n"),
    ("string_random_uuid", "import string\nimport random\nimport uuid\ndef execute(**kwargs):\n    return str(uuid.UUID(int=random.Random(kwargs['s']).getrandbits(128)))\n"),
]


@pytest.mark.parametrize("sid,src,rule", BAD)
def test_bad_rejected(skill, sid, src, rule):
    d = skill(textwrap.dedent(src))
    findings = check_skill(d)
    rules = {f["rule"] for f in findings}
    assert findings, f"{sid}: gate passed a bad skill"
    assert rule in rules, f"{sid}: expected rule {rule} not in {rules}"


@pytest.mark.parametrize("sid,src", GOOD)
def test_good_accepted(skill, sid, src):
    d = skill(textwrap.dedent(src))
    findings = check_skill(d)
    assert findings == [], f"{sid}: gate rejected a good skill: {findings}"


def test_at_least_25_bad():
    assert len(BAD) >= 25


def test_missing_module(tmp_path):
    assert check_skill(str(tmp_path / "nope"))


def test_manifest_rules(skill):
    # bad name
    bad = '{"name":"Bad","version":"1","description":"d","permissions":{"network":[],"read":[],"write":[],"secrets":[]}}'
    d = skill("def execute(**k):\n    return 1\n", manifest=bad)
    assert "manifest_name_regex" in {f["rule"] for f in check_skill(d)}
    # permission not empty
    bad2 = '{"name":"good_name","version":"1","description":"d","permissions":{"network":["*"],"read":[],"write":[],"secrets":[]}}'
    d = skill("def execute(**k):\n    return 1\n", manifest=bad2)
    assert "manifest_permissions" in {f["rule"] for f in check_skill(d)}
    # missing manifest
    d = skill("def execute(**k):\n    return 1\n", manifest=None)
    assert "manifest_missing" in {f["rule"] for f in check_skill(d)}
