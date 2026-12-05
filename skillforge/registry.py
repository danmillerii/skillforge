"""Skill Forge F3: approval registry. Quarantine -> active (by hash), append-only audit log, disable, rollback, call.
approve() must only ever be called by a human operator; skills and models never approve themselves."""
import json, os, shutil, time

from . import forge, gate, sandbox

ROOT = os.environ.get("SF_ROOT", os.path.expanduser("~/projects/skillforge"))


def _p(*a):
    return os.path.join(os.environ.get("SF_ROOT", ROOT), *a)


def _audit(event, **kw):
    os.makedirs(_p("registry"), exist_ok=True)
    with open(_p("registry", "audit.log"), "a") as f:
        f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, **kw}) + "\n")


def _q(qid):
    if not qid or "/" in qid or ".." in qid:
        raise ValueError("bad id")
    d = os.path.join(forge.QUARANTINE, qid)
    if not os.path.isdir(d):
        raise ValueError("no such quarantined skill: " + qid)
    return d


def _state():
    try:
        return json.load(open(_p("registry", "state.json")))
    except Exception:
        return {}


def _save(st):
    os.makedirs(_p("registry"), exist_ok=True)
    tmp = _p("registry", "state.json.tmp")
    json.dump(st, open(tmp, "w"), indent=2)
    os.replace(tmp, _p("registry", "state.json"))


def pending():
    out = []
    if os.path.isdir(forge.QUARANTINE):
        for qid in sorted(os.listdir(forge.QUARANTINE)):
            try:
                r = json.load(open(os.path.join(forge.QUARANTINE, qid, "report.json")))
            except Exception:
                continue
            if r.get("status") == "pending":
                out.append({"id": qid, "name": r["manifest"]["name"], "tests": "%d/%d" % (r["tests_passed"], r["tests_total"])})
    return out


def summary(qid):
    d = _q(qid); r = json.load(open(os.path.join(d, "report.json")))
    return {"id": qid, "name": r["manifest"]["name"], "description": r["manifest"]["description"],
            "permissions": r["permissions_requested"], "tests": "%d/%d" % (r["tests_passed"], r["tests_total"]),
            "sha256": r["skill_sha256"], "attempts": r["attempts"], "source": r["source"], "note": r["note"]}


def _set_status(d, status):
    rp = os.path.join(d, "report.json"); r = json.load(open(rp))
    r["status"] = status; os.chmod(rp, 0o600); json.dump(r, open(rp, "w"), indent=2); os.chmod(rp, 0o400)
    return r


def approve(qid):
    d = _q(qid); r = json.load(open(os.path.join(d, "report.json")))
    if r.get("status") != "pending":
        raise ValueError("not pending: " + str(r.get("status")))
    if forge._sha(d) != r["skill_sha256"]:
        raise ValueError("HASH MISMATCH: quarantined files changed since the report was built")
    if gate.check_skill(d):
        raise ValueError("gate now rejects this skill")
    rows = forge.run_tests(d, json.load(open(os.path.join(d, "tests.json"))))  # re-test at approval time
    if not all(x["ok"] for x in rows):
        raise ValueError("tests no longer pass")
    name, ver = r["manifest"]["name"], r["manifest"]["version"]
    dest = _p("active", name, r["skill_sha256"][:12])
    os.makedirs(dest, exist_ok=True)
    for f in ("main.py", "manifest.json"):
        shutil.copy2(os.path.join(d, f), os.path.join(dest, f))
        os.chmod(os.path.join(dest, f), 0o444)
    os.chmod(dest, 0o555)
    st = _state(); e = st.setdefault(name, {"versions": [], "current": None, "disabled": False})
    if r["skill_sha256"] not in [v["sha256"] for v in e["versions"]]:
        e["versions"].append({"sha256": r["skill_sha256"], "dir": dest, "version": ver, "approved": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
    e["current"] = r["skill_sha256"]; e["disabled"] = False
    _save(st); _set_status(d, "approved")
    _audit("approve", name=name, sha=r["skill_sha256"], qid=qid)
    return {"name": name, "sha256": r["skill_sha256"]}


def reject(qid, reason=""):
    d = _q(qid); _set_status(d, "rejected"); _audit("reject", qid=qid, reason=reason[:200]); return True


def disable(name):
    st = _state()
    if name not in st: raise ValueError("unknown skill")
    st[name]["disabled"] = True; _save(st); _audit("disable", name=name); return True


def enable(name):
    st = _state()
    if name not in st: raise ValueError("unknown skill")
    st[name]["disabled"] = False; _save(st); _audit("enable", name=name); return True


def rollback(name):
    st = _state(); e = st.get(name)
    if not e or len(e["versions"]) < 2: raise ValueError("no earlier version")
    shas = [v["sha256"] for v in e["versions"]]; i = shas.index(e["current"])
    if i == 0: raise ValueError("already at the oldest version")
    e["current"] = shas[i - 1]; _save(st); _audit("rollback", name=name, to=shas[i - 1]); return shas[i - 1]


def list_active():
    return {n: {"current": e["current"][:12] if e["current"] else None, "disabled": e["disabled"], "versions": len(e["versions"])} for n, e in _state().items()}


def call(name, inputs, **kw):
    st = _state(); e = st.get(name)
    if not e or e["disabled"] or not e["current"]:
        raise ValueError("skill unavailable: " + name)
    v = next(v for v in e["versions"] if v["sha256"] == e["current"])
    if forge._sha(v["dir"]) != v["sha256"]:
        _audit("tamper", name=name); raise ValueError("active skill files do not match approved hash; refusing")
    if gate.check_skill(v["dir"]):
        raise ValueError("gate rejects active skill")
    r = sandbox.run_skill(v["dir"], inputs, **kw)
    _audit("call", name=name, sha=e["current"][:12], ok=r.get("ok"), duration_s=r.get("duration_s"))
    return r
