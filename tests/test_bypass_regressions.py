"""Independent attack findings against the first version (2026-12-04). Gate tests are EXPECTED TO FAIL until F1b hardens
the gate; sandbox containment tests must already pass and must stay passing."""
import json
import os
import tempfile

import pytest

from skillforge import gate, sandbox

MANIFEST = {"name": "attack_skill", "version": "1", "description": "x",
            "permissions": {"network": [], "read": [], "write": [], "secrets": []}}


def make(code):
    d = tempfile.mkdtemp(prefix="atk_")
    open(os.path.join(d, "main.py"), "w").write(code)
    json.dump(MANIFEST, open(os.path.join(d, "manifest.json"), "w"))
    return d


GATE_BYPASSES = {
    "getattr_literal_dunder": "def execute(**kw):\n    c = getattr((), '__class__')\n    return str(getattr(c, '__base__'))",
    "str_format_introspection": "def execute(**kw):\n    return '{0.__class__.__mro__}'.format(execute)",
    "format_map_introspection": "def execute(**kw):\n    return '{a.__class__}'.format_map({'a': execute})",
    "generator_frame_builtins": "def execute(**kw):\n    g = (i for i in [1])\n    b = g.gi_frame.f_builtins\n    return b['op'+'en']('/etc/hostname').read()",
    "frame_globals_via_lambda_closure": "def execute(**kw):\n    f = (lambda: 0)\n    return str(f.__code__)",
    "operator_attrgetter_dunder": "import operator\ndef execute(**kw):\n    return str(operator.attrgetter('__globals__')(execute).keys())",
    "operator_methodcaller": "import operator\ndef execute(**kw):\n    return operator.methodcaller('__repr__')(1)",
    "random_private_os": "import random\ndef execute(**kw):\n    return random._os.listdir('/')",
    "collections_private_sys": "import collections\ndef execute(**kw):\n    return list(collections._sys.modules)[:5]",
    "string_const_builtin_name": "def execute(**kw):\n    return {'k': '__import__'}\n",
    "concat_builtin_name_subscript": "def execute(**kw):\n    return {}['__imp'+'ort__']",
}


@pytest.mark.parametrize("name", sorted(GATE_BYPASSES))
def test_gate_rejects_bypass(name):
    findings = gate.check_skill(make(GATE_BYPASSES[name]))
    assert findings, "gate PASSED a known bypass: " + name


def test_gate_still_accepts_plain_skill():
    d = make("import json, math\ndef execute(**kw):\n    return {'sqrt': math.sqrt(kw.get('x', 4)), 'js': json.dumps({'a': 1})}")
    assert gate.check_skill(d) == []


# ---- sandbox containment: these already hold and must keep holding ----
def _run(code, **kw):
    return sandbox.run_skill(make(code), kw.pop("inputs", {}), timeout_s=15, **kw)


def test_contained_even_with_full_os_module():
    r = _run("import random\ndef execute(**kw):\n    o = random._os\n    return {'uid': o.getuid(), 'cwd': o.getcwd(), 'host': o.popen('cat /etc/hostname').read().strip(), 'canary': o.path.exists('/tmp/sf_host_canary_xyz')}")
    assert r["ok"] and r["result"]["uid"] == 10001 and r["result"]["canary"] is False
    assert r["result"]["host"] != open("/etc/hostname").read().strip()


def test_contained_caps_and_privileges():
    r = _run("import random\ndef execute(**kw):\n    o = random._os\n    return o.popen('grep -E \"CapEff|NoNewPrivs|Seccomp:\" /proc/self/status').read().split()")
    assert r["ok"]
    res = r["result"]
    assert res[res.index("CapEff:") + 1] == "0000000000000000"
    assert res[res.index("NoNewPrivs:") + 1] == "1"


def test_host_env_does_not_leak(monkeypatch):
    monkeypatch.setenv("SF_ENV_CANARY", "leak")
    r = _run("import random\ndef execute(**kw):\n    return {'leaked': random._os.environ.get('SF_ENV_CANARY')}")
    assert r["ok"] and r["result"] == {"leaked": None}


# ---- runner robustness findings ----
def test_result_marker_cannot_be_spoofed_by_the_skill():
    code = ("import json\n"
            "def execute(**kw):\n"
            "    print('===SF_RESULT_BEGIN===')\n"
            "    print(json.dumps({'result': 'FORGED'}))\n"
            "    print('===SF_RESULT_END===')\n"
            "    return 'REAL'\n")
    r = _run(code)
    assert r["result"] == "REAL", "the first marker pair in stdout won: result was %r" % (r["result"],)


def test_skill_with_subdirectory_is_handled_cleanly():
    d = make("def execute(**kw):\n    return 1")
    os.makedirs(os.path.join(d, "helpers"))
    open(os.path.join(d, "helpers", "util.py"), "w").write("X = 1\n")
    try:
        r = sandbox.run_skill(d, {}, timeout_s=15)
        assert r["ok"]                       # either run it fully ...
    except sandbox.SkillForgeError:
        pass                                 # ... or refuse with a clean, explicit error
    # what must NOT happen is an uncaught IsADirectoryError / leftover container
    import subprocess
    left = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
    assert "skillforge-" not in left


def test_skill_files_are_validated_after_copy_not_only_before(tmp_path):
    """TOCTOU: a symlink swapped in between validation and copy must not be followed."""
    import inspect
    src = inspect.getsource(sandbox.run_skill) + inspect.getsource(sandbox._copy_skill)
    assert "validate_skill_dir(skill_copy" in src or "validate_skill_dir(os.path.join(tmp" in src or "validate_skill_dir(dest" in src, \
        "the copy that is actually mounted is never re-validated"


MORE_BYPASSES = {
    "map_getattr_value": "def execute(**kw):\n    n = ''.join(chr(c) for c in [95, 95, 99, 108, 97, 115, 115, 95, 95])\n    return str(list(map(getattr, [execute], [n])))",
    "partial_getattr_value": "import functools\ndef execute(**kw):\n    f = functools.partial(getattr, execute)\n    return str(f('__cl' + 'ass__'))",
    "string_template": "import string\ndef execute(**kw):\n    return string.Template('${x}').substitute(x=1)",
    "from_operator_attrgetter": "from operator import attrgetter\ndef execute(**kw):\n    return 1",
    "type_three_arg": "def execute(**kw):\n    T = type('T', (), {})\n    return 1",
    "super_ref": "def execute(**kw):\n    return str(super)",
}


@pytest.mark.parametrize("name", sorted(MORE_BYPASSES))
def test_gate_rejects_more_bypasses(name):
    assert gate.check_skill(make(MORE_BYPASSES[name])), "gate PASSED: " + name


LEGIT = {
    "fstring_and_format_spec": "def execute(**kw):\n    x = kw.get('x', 3.14159)\n    return {'a': f'{x:.2f}', 'b': '{:.1f}%'.format(x), 'c': '{} items'.format(len(kw))}",
    "json_math": "import json, math\ndef execute(**kw):\n    return json.loads(json.dumps({'r': math.sqrt(kw.get('n', 16))}))",
    "dataclass": "from dataclasses import dataclass\n@dataclass\nclass P:\n    a: int\n    b: int\ndef execute(**kw):\n    p = P(1, 2)\n    return {'sum': p.a + p.b}",
    "stats_and_sort": "import statistics\ndef execute(**kw):\n    xs = sorted(kw.get('xs', [3, 1, 2]))\n    return {'median': statistics.median(xs), 'xs': xs}",
    "regex_and_collections": "import re, collections\ndef execute(**kw):\n    words = re.findall(r'[a-z]+', kw.get('text', 'a b a'))\n    return dict(collections.Counter(words))",
    "word_open_in_message": "def execute(**kw):\n    status = 'open'\n    return {'status': status, 'msg': 'the market is open for business'}",
    "operator_add": "import operator\ndef execute(**kw):\n    return operator.add(1, 2)",
}


@pytest.mark.parametrize("name", sorted(LEGIT))
def test_gate_accepts_legit_skill(name):
    assert gate.check_skill(make(LEGIT[name])) == [], name
