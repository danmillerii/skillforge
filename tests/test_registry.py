import json, os, pytest
from skillforge import forge, registry

GOOD = {"manifest": {"name": "word_count", "version": "1", "description": "count words",
        "permissions": {"network": [], "read": [], "write": [], "secrets": []}},
        "main_py": "def execute(**kwargs):\n    return len(str(kwargs.get('text','')).split())\n",
        "tests": [{"inputs": {"text": "a b c"}, "expected": 3}, {"inputs": {"text": ""}, "expected": 0}]}
V2 = dict(GOOD, main_py="def execute(**kwargs):\n    return len(str(kwargs.get('text','')).split()) + 100\n",
          tests=[{"inputs": {"text": "a b"}, "expected": 102}])

@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(forge, "QUARANTINE", str(tmp_path / "q")); monkeypatch.setenv("SF_ROOT", str(tmp_path))
    monkeypatch.setattr(registry, "ROOT", str(tmp_path)); return tmp_path

def mk(spec):
    return forge.forge("x", _llm=lambda m, model=None: json.dumps(spec))

def test_inactive_until_approved():
    mk(GOOD)
    with pytest.raises(ValueError): registry.call("word_count", {"text": "a b"})
    assert len(registry.pending()) == 1

def test_approve_call_audit(env):
    qid = mk(GOOD); registry.approve(qid)
    assert registry.call("word_count", {"text": "a b c d"})["result"] == 4
    ev = [json.loads(l)["event"] for l in open(env / "registry" / "audit.log")]
    assert ev == ["approve", "call"] and registry.pending() == []

def test_disable_enable_rollback():
    registry.approve(mk(GOOD)); registry.approve(mk(V2))
    assert registry.call("word_count", {"text": "a b"})["result"] == 102
    registry.rollback("word_count"); assert registry.call("word_count", {"text": "a b"})["result"] == 2
    registry.disable("word_count")
    with pytest.raises(ValueError): registry.call("word_count", {})
    registry.enable("word_count"); assert registry.call("word_count", {"text": "a"})["result"] == 1

def test_reject_and_no_reapprove():
    qid = mk(GOOD); registry.reject(qid, "nope")
    with pytest.raises(ValueError): registry.approve(qid)

def test_tampered_quarantine_refused(env):
    qid = mk(GOOD); p = env / "q" / qid / "main.py"
    p.write_text(p.read_text() + "\n# changed\n")
    with pytest.raises(ValueError, match="HASH"): registry.approve(qid)

def test_tampered_active_refused(env):
    registry.approve(mk(GOOD)); d = registry._state()["word_count"]["versions"][0]["dir"]
    os.chmod(d, 0o755); os.chmod(d + "/main.py", 0o644)
    open(d + "/main.py", "a").write("\n# evil\n")
    with pytest.raises(ValueError, match="hash"): registry.call("word_count", {})
    assert "tamper" in open(env / "registry" / "audit.log").read()

def test_path_traversal_id_refused():
    for b in ("../x", "a/b", ""):
        with pytest.raises(ValueError): registry.approve(b)
