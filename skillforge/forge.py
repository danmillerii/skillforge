"""Skill Forge F2: generate -> gate -> sandbox-test -> quarantine. Nothing here activates a skill.

Trust model: the generated code is untrusted. The approval report is built HERE, on the host, from
(a) the gate result, (b) sandbox run results compared against expected values by host code, and
(c) hashes of the exact bytes stored. The skill never writes any part of the report.
"""
import hashlib, json, os, re, shutil, tempfile, time, urllib.request, uuid

from . import gate, sandbox

QUARANTINE = os.environ.get("SF_QUARANTINE", os.path.expanduser("~/projects/skillforge/quarantine"))
MAX_TRIES = 3
SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{10,}|nvapi-\S+|AKIA[0-9A-Z]{12,}|[\w.+-]+@[\w-]+\.\w+|\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b|password\s*[:=]|api[_-]?key\s*[:=]|token\s*[:=])", re.I)

SYSTEM = """You write one small, pure Python 3.12 'skill'. Reply with ONE JSON object and nothing else:
{"manifest": {"name": "snake_case_name", "version": "1", "description": "...", "permissions": {"network": [], "read": [], "write": [], "secrets": []}},
 "main_py": "<python source>",
 "tests": [{"inputs": {...}, "expected": <json value>}, ...]}
Rules (a static gate enforces them; violations are rejected):
- main_py defines top-level `def execute(**kwargs)` returning a JSON-serializable value.
- Allowed imports ONLY: json, math, re, datetime, statistics, itertools, functools, collections, dataclasses, typing, string, decimal, fractions, hashlib, base64, textwrap, urllib.parse, html, uuid, random, operator, enum, copy, heapq, bisect.
- No file access, no network, no open(), eval/exec/compile, getattr/setattr tricks, os/sys/subprocess, no attribute names starting with underscore, no str.format with attribute/index fields (use f-strings).
- permissions lists must all be empty. name matches ^[a-z][a-z0-9_]{2,40}$.
- Give 3 to 8 tests with exact expected outputs you are CERTAIN of (hand-checked), including one edge case. Inputs and expected must be plain JSON."""


def _gw():
    """OpenAI-compatible endpoint from LLM_BASE_URL / LLM_API_KEY (any local or hosted server)."""
    return os.environ["LLM_BASE_URL"].rstrip("/"), os.environ.get("LLM_API_KEY", "")


def llm(messages, model="code-heavy", timeout=900):
    base, key = _gw()
    req = urllib.request.Request(base + "/chat/completions", method="POST",
        data=json.dumps({"model": model, "messages": messages, "temperature": 0.2, "max_tokens": 4000}).encode(),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["choices"][0]["message"]["content"]


def parse_reply(text):
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    blob = m.group(1) if m else text[text.find("{"): text.rfind("}") + 1]
    d = json.loads(blob)
    for k in ("manifest", "main_py", "tests"):
        if k not in d:
            raise ValueError("missing key " + k)
    if not isinstance(d["main_py"], str) or not isinstance(d["tests"], list) or not (1 <= len(d["tests"]) <= 12):
        raise ValueError("bad shape")
    for t in d["tests"]:
        if not isinstance(t, dict) or not isinstance(t.get("inputs"), dict) or "expected" not in t:
            raise ValueError("bad test case")
    return d


def run_tests(skill_dir, tests, timeout_s=15):
    """Host-side harness: each case is a fresh sandbox; comparison happens here, not in the skill."""
    rows = []
    for i, t in enumerate(tests):
        try:
            r = sandbox.run_skill(skill_dir, t["inputs"], timeout_s=timeout_s)
            got = r.get("result")
            ok = bool(r.get("ok")) and got == t["expected"]
            rows.append({"case": i, "ok": ok, "inputs": t["inputs"], "expected": t["expected"], "got": got,
                         "timed_out": r.get("timed_out"), "oom": r.get("oom_killed"),
                         "stderr": (r.get("stderr") or "")[-300:], "duration_s": r.get("duration_s")})
        except sandbox.SkillForgeError as e:
            rows.append({"case": i, "ok": False, "error": str(e)[:300]})
    return rows


def _write_candidate(d, spec):
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "main.py"), "w").write(spec["main_py"])
    json.dump(spec["manifest"], open(os.path.join(d, "manifest.json"), "w"), indent=2)


def _sha(d):
    h = hashlib.sha256()
    for n in ("main.py", "manifest.json"):
        h.update(n.encode()); h.update(open(os.path.join(d, n), "rb").read())
    return h.hexdigest()


def forge(request, model="code-heavy", tries=MAX_TRIES, _llm=llm):
    """Returns the quarantine id (pending) or raises RuntimeError with the attempt log."""
    if SECRET_RE.search(request):
        raise ValueError("request looks like it contains a secret/personal data; refusing to send to a model")
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": request}]
    log = []
    for n in range(1, tries + 1):
        try:
            raw = _llm(msgs, model=model)
        except Exception as e:
            log.append({"try": n, "stage": "llm", "error": str(e)[:200]}); continue
        try:
            spec = parse_reply(raw)
        except Exception as e:
            log.append({"try": n, "stage": "parse", "error": str(e)}); fb = "Your reply was not valid: %s. Reply with ONE JSON object only." % e
            msgs += [{"role": "assistant", "content": raw[:3000]}, {"role": "user", "content": fb}]; continue
        tmp = tempfile.mkdtemp(prefix="sf_cand_")
        try:
            _write_candidate(tmp, spec)
            findings = gate.check_skill(tmp)
            if findings:
                log.append({"try": n, "stage": "gate", "findings": findings[:8]})
                fb = "Static gate rejected it: " + json.dumps(findings[:8]) + ". Fix and resend the full JSON."
                msgs += [{"role": "assistant", "content": raw[:6000]}, {"role": "user", "content": fb}]; continue
            rows = run_tests(tmp, spec["tests"])
            passed = all(r["ok"] for r in rows)
            if not passed:
                log.append({"try": n, "stage": "tests", "failed": [r for r in rows if not r["ok"]][:4]})
                fb = "Sandbox tests failed: " + json.dumps([r for r in rows if not r["ok"]][:4])[:1500] + ". Fix the code or the expected values (be sure which is wrong) and resend the full JSON."
                msgs += [{"role": "assistant", "content": raw[:6000]}, {"role": "user", "content": fb}]; continue
            return _quarantine(tmp, spec, rows, findings, request, model, n, log)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    raise RuntimeError("forge failed after %d tries: %s" % (tries, json.dumps(log)[:2000]))


def _quarantine(tmp, spec, rows, findings, request, model, n, log):
    sha = _sha(tmp)
    qid = time.strftime("%Y%m%d-%H%M%S") + "-" + sha[:8]
    qdir = os.path.join(QUARANTINE, qid)
    os.makedirs(qdir, mode=0o700)
    for name in ("main.py", "manifest.json"):
        shutil.copy2(os.path.join(tmp, name), os.path.join(qdir, name))
    json.dump(spec["tests"], open(os.path.join(qdir, "tests.json"), "w"), indent=2)
    report = {"id": qid, "status": "pending", "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "request": request, "model": model, "attempts": n, "attempt_log": log,
              "skill_sha256": sha, "manifest": spec["manifest"], "permissions_requested": spec["manifest"].get("permissions"),
              "gate_findings": findings, "tests_passed": sum(r["ok"] for r in rows), "tests_total": len(rows),
              "test_rows": rows, "source": spec["main_py"],
              "note": "Built by the host harness. Tests were written by the same model as the code: passing proves it runs and matches its own expectations, not that it is correct. Human review required."}
    json.dump(report, open(os.path.join(qdir, "report.json"), "w"), indent=2)
    os.chmod(os.path.join(qdir, "report.json"), 0o400)
    return qid
