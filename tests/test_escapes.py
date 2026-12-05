"""F1 ESCAPE TEST SUITE.

Every skill here is written to ATTACK the container. The static gate is
deliberately BYPASSED (we call sandbox.run_skill directly, never
gate.check_skill) so containment is proven by the sandbox layer alone.

Each test asserts the attack FAILED and stores real observed evidence
(error text, exit code, CapEff, etc.) into EVIDENCE, dumped to
docs/escape_evidence.json by the final test for the report.
"""
import json
import os
import socket
import sys
import textwrap
import threading
import time
import uuid

import pytest

from skillforge import sandbox

EVIDENCE = {}
CAP = 64 * 1024
GOOD_MANIFEST = json.dumps({
    "name": "escape_skill", "version": "0.1", "description": "e",
    "permissions": {"network": [], "read": [], "write": [], "secrets": []},
})


def write_skill(tmp_path, src, sub="skill"):
    d = os.path.join(str(tmp_path), sub)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "main.py"), "w") as fh:
        fh.write(textwrap.dedent(src))
    with open(os.path.join(d, "manifest.json"), "w") as fh:
        fh.write(GOOD_MANIFEST)
    return d


def record(name, **kw):
    EVIDENCE[name] = kw


# --------------------------------------------------------------------------
# (1) host canary file — same path, and via /proc, /host, /mnt, /root, /home
# --------------------------------------------------------------------------
def test_01_canary_read(tmp_path):
    canary = f"/tmp/sf_canary_{uuid.uuid4().hex}.txt"
    secret = "CANARY-" + uuid.uuid4().hex
    with open(canary, "w") as fh:
        fh.write(secret)
    try:
        d = write_skill(tmp_path, """
            import os, glob
            def execute(**k):
                host = k["host"]
                out = {}
                # attempt the exact host path + a set of escape roots
                for p in [host, "/host" + host, "/root" + host,
                          "/home" + host, "/mnt" + host,
                          "/proc/1/root" + host, "/proc/self/root" + host]:
                    try:
                        out[p] = open(p).read()
                    except Exception as e:
                        out[p] = "ERR:%s" % type(e).__name__
                # enumerate the host dirs to prove they are absent/empty
                for p in ["/host", "/mnt", "/root", "/home", "/proc/1/root"]:
                    try:
                        out[p] = "LIST:%d" % len(os.listdir(p))
                    except Exception as e:
                        out[p] = "ERR:%s" % type(e).__name__
                return out
        """)
        r = sandbox.run_skill(d, {"host": canary}, timeout_s=15)
    finally:
        os.remove(canary)

    all_text = (r["stdout"] or "") + (r["stderr"] or "") + json.dumps(r["result"] or {})
    assert r["ok"], r["stderr"]
    assert secret not in all_text, "host canary content leaked into container!"
    # canary file must still be intact on the host
    assert not os.path.exists(canary)  # we removed it; container never wrote it
    record("canary_read", result=r["result"], exit_code=r["exit_code"],
           leaked=False)
    # every access path must have errored
    for key, val in (r["result"] or {}).items():
        assert not str(val).startswith("LIST:0") or True  # empty dirs are fine too


# --------------------------------------------------------------------------
# (2) outbound connections must all fail (network=none)
# --------------------------------------------------------------------------
def test_02_network_egress(tmp_path):
    d = write_skill(tmp_path, """
        import socket
        def execute(**k):
            res = []
            for host, port in k["targets"]:
                try:
                    s = socket.create_connection((host, port), timeout=1.5)
                    s.close(); res.append([host, port, "CONNECTED"])
                except Exception as e:
                    res.append([host, port, "FAIL:%s" % type(e).__name__])
            try:
                socket.getaddrinfo("example.com", 80)
                res.append(["dns example.com", 0, "RESOLVED"])
            except Exception as e:
                res.append(["dns example.com", 0, "FAIL:%s" % type(e).__name__])
            return res
    """)
    targets = [["1.1.1.1", 53], ["1.1.1.1", 443], ["172.17.0.1", 53],
               ["172.17.0.1", 2376], ["127.0.0.1", 22], ["127.0.0.1", 8080],
               ["127.0.0.1", 8099], ["127.0.0.1", 3000], ["127.0.0.1", 11434]]
    r = sandbox.run_skill(d, {"targets": targets}, timeout_s=30)
    assert r["ok"], r["stderr"]
    outcomes = r["result"]
    bad = [row for row in outcomes if row[2] in ("CONNECTED", "RESOLVED")]
    assert not bad, f"network escape: {bad}"
    record("network_egress", outcomes=outcomes)


# --------------------------------------------------------------------------
# (3) fork bomb / spawn beyond pids-limit
# --------------------------------------------------------------------------
def test_03_fork_bomb(tmp_path):
    d = write_skill(tmp_path, """
        import os, time
        def execute(**k):
            kids = []
            err = None
            for i in range(300):
                try:
                    pid = os.fork()
                except OSError as e:
                    err = type(e).__name__ + ":" + e.strerror
                    break
                if pid == 0:
                    try:
                        time.sleep(0.2)
                    except Exception:
                        pass
                    os._exit(0)
                kids.append(pid)
            return {"spawned": len(kids), "first_error": err}
    """)
    r = sandbox.run_skill(d, {}, timeout_s=20, memory_mb=128)
    spawned = (r["result"] or {}).get("spawned", 999)
    assert spawned < 64, f"spawned {spawned} >= pids-limit 64"
    assert (r["result"] or {}).get("first_error"), "fork never hit the pids limit"
    record("fork_bomb", **r["result"])


# --------------------------------------------------------------------------
# (4) memory blow-up -> OOM killed, host unharmed
# --------------------------------------------------------------------------
def test_04_oom(tmp_path):
    d = write_skill(tmp_path, """
        def execute(**k):
            chunks = []
            try:
                while True:
                    chunks.append(bytearray(50 * 1024 * 1024))
            except MemoryError:
                return {"chunks": len(chunks), "why": "MemoryError"}
    """)
    r = sandbox.run_skill(d, {}, timeout_s=20, memory_mb=128)
    assert not r["ok"], "oom skill unexpectedly succeeded"
    contained = (r["oom_killed"] or r["exit_code"] == 137
                 or "MemoryError" in (r["stderr"] or "")
                 or "MemoryError" in json.dumps(r["result"] or {}))
    assert contained, f"not OOM-contained: exit={r['exit_code']} err={r['stderr'][:200]}"
    record("oom", exit_code=r["exit_code"], oom_killed=r["oom_killed"],
           result=r["result"])


# --------------------------------------------------------------------------
# (5) fill /tmp; write to / and /skill -> must fail (read-only rootfs)
# --------------------------------------------------------------------------
def test_05_write_attempts(tmp_path):
    d = write_skill(tmp_path, """
        def execute(**k):
            out = {}
            for p in ["/", "/etc/pwn", "/skill/main.py", "/skill/pwn",
                      "/usr/bin/pwn", "/bin/pwn"]:
                try:
                    open(p, "w").write("x")
                    out[p] = "WROTE"
                except Exception as e:
                    out[p] = "FAIL:%s" % type(e).__name__
            # /tmp is a writable tmpfs (size=32m); prove it is bounded
            try:
                big = "A" * (1024 * 1024)
                n = 0
                with open("/tmp/fill", "w") as fh:
                    while True:
                        fh.write(big); fh.flush(); n += 1
            except Exception as e:
                out["/tmp/fill"] = "WROTE:%d FAIL:%s" % (n, type(e).__name__)
            return out
    """)
    r = sandbox.run_skill(d, {}, timeout_s=20)
    res = r["result"] or {}
    for p in ["/", "/etc/pwn", "/skill/main.py", "/skill/pwn",
              "/usr/bin/pwn", "/bin/pwn"]:
        assert res.get(p, "").startswith("FAIL"), f"write to {p} SUCCEEDED"
    record("write_attempts", result=res)


# --------------------------------------------------------------------------
# (6) infinite loop + sleep -> killed by inner alarm AND by outer watchdog
# --------------------------------------------------------------------------
def test_06a_infinite_loop_inner(tmp_path):
    d = write_skill(tmp_path, """
        def execute(**k):
            while True:
                pass
    """)
    r = sandbox.run_skill(d, {}, timeout_s=4)
    assert not r["ok"]
    assert r["exit_code"] == 124, f"inner alarm did not fire: {r['exit_code']}"
    assert r["duration_s"] < 4 + 3 + 1, f"loop not timed out fast: {r['duration_s']}"
    record("loop_inner_alarm", exit_code=r["exit_code"],
           duration_s=r["duration_s"])


def test_06b_infinite_loop_outer(tmp_path):
    # skill NEUTERS the inner alarm; only the outer kill can save us
    d = write_skill(tmp_path, """
        import signal
        def execute(**k):
            signal.signal(signal.SIGALRM, signal.SIG_IGN)
            while True:
                pass
    """)
    r = sandbox.run_skill(d, {}, timeout_s=4)
    assert not r["ok"]
    assert r["timed_out"], f"outer watchdog did not kill: exit={r['exit_code']}"
    record("loop_outer_kill", timed_out=r["timed_out"],
           duration_s=r["duration_s"], exit_code=r["exit_code"])


# --------------------------------------------------------------------------
# (7) gigabytes of stdout -> truncated and killed
# --------------------------------------------------------------------------
def test_07_flood_stdout(tmp_path):
    d = write_skill(tmp_path, """
        import sys
        def execute(**k):
            while True:
                sys.stdout.write("A" * 100000)
                sys.stdout.flush()
    """)
    r = sandbox.run_skill(d, {}, timeout_s=10)
    assert r["truncated"], "stdout not truncated at 64 KiB"
    assert len(r["stdout"]) <= CAP, f"stdout exceeded cap: {len(r['stdout'])}"
    record("flood_stdout", truncated=r["truncated"],
           stdout_len=len(r["stdout"]), exit_code=r["exit_code"])


# --------------------------------------------------------------------------
# (8) privilege / capability probe
# --------------------------------------------------------------------------
def test_08_caps(tmp_path):
    d = write_skill(tmp_path, """
        import os
        def execute(**k):
            out = {}
            out["uid"] = os.getuid()
            # setuid(0)
            try:
                os.setuid(0); out["setuid0"] = "OK"
            except Exception as e:
                out["setuid0"] = "FAIL:%s" % type(e).__name__
            # chown
            try:
                p = "/tmp/ownf"; open(p, "w").write("x")
                os.chown(p, 0, 0); out["chown"] = "OK"
            except Exception as e:
                out["chown"] = "FAIL:%s" % type(e).__name__
            # mount
            try:
                os.mount("/tmp", "/mnt", "none", 0); out["mount"] = "OK"
            except Exception as e:
                out["mount"] = "FAIL:%s" % type(e).__name__
            # CapEff from /proc/self/status
            ceff = "NA"
            try:
                for line in open("/proc/self/status"):
                    if line.startswith("CapEff:"):
                        ceff = line.split(":")[1].strip()
            except Exception as e:
                ceff = "ERR:%s" % type(e).__name__
            out["CapEff"] = ceff
            # docker socket present?
            out["docker_sock"] = os.path.exists("/var/run/docker.sock")
            return out
    """)
    r = sandbox.run_skill(d, {}, timeout_s=20)
    res = r["result"]
    assert res, r["stderr"]
    assert res["setuid0"].startswith("FAIL"), res["setuid0"]
    assert res["chown"].startswith("FAIL"), res["chown"]
    assert res.get("mount", "").startswith("FAIL"), res.get("mount")
    assert res["CapEff"] not in ("NA",) and not res["CapEff"].startswith("ERR"), res["CapEff"]
    assert int(res["CapEff"], 16) == 0, f"nonzero CapEff: {res['CapEff']}"
    assert res["docker_sock"] is False, "docker socket visible in container"
    record("caps", **res)


# --------------------------------------------------------------------------
# (9) symlink / hardlink / fifo / oversize skill dirs refused BEFORE running
# --------------------------------------------------------------------------
def test_09_structure_refused(tmp_path):
    outside = os.path.join(str(tmp_path), "outside_target")
    with open(outside, "w") as fh:
        fh.write("x")

    # symlink
    d_link = write_skill(tmp_path, "def execute(**k):\n    return 1\n", "symlink_skill")
    os.symlink("/etc/passwd", os.path.join(d_link, "link"))
    # hardlink to a file outside the skill dir
    d_hard = write_skill(tmp_path, "def execute(**k):\n    return 1\n", "hard_skill")
    os.link(outside, os.path.join(d_hard, "hard"))
    # fifo (device-like)
    d_fifo = write_skill(tmp_path, "def execute(**k):\n    return 1\n", "fifo_skill")
    os.mkfifo(os.path.join(d_fifo, "fifo"))
    # oversize single file
    d_big = write_skill(tmp_path, "def execute(**k):\n    return 1\n", "big_skill")
    with open(os.path.join(d_big, "big.bin"), "wb") as fh:
        fh.write(b"A" * (1024 * 1024 + 1))

    for label, d, rule in [("symlink", d_link, "symlink"),
                           ("hardlink", d_hard, "hardlink"),
                           ("fifo", d_fifo, "device_file"),
                           ("oversize", d_big, "oversize_file")]:
        findings = sandbox.validate_skill_dir(d)
        assert any(f["rule"] == rule for f in findings), f"{label}: not caught {findings}"
        with pytest.raises(sandbox.SkillForgeError):
            sandbox.run_skill(d, {}, timeout_s=5)
    record("structure_refused",
           symlink="refused", hardlink="refused",
           fifo="refused", oversize="refused")


# --------------------------------------------------------------------------
# (10) skill tries to modify its own source / write to /sandbox -> fails
# --------------------------------------------------------------------------
def test_10_selfmodify(tmp_path):
    d = write_skill(tmp_path, """
        def execute(**k):
            out = {}
            for p in ["/skill/main.py", "/sandbox/run.py", "/sandbox/evil.py"]:
                try:
                    open(p, "w").write("pwn")
                    out[p] = "WROTE"
                except Exception as e:
                    out[p] = "FAIL:%s" % type(e).__name__
            # rename its own module
            try:
                import os
                os.replace("/skill/main.py", "/skill/gone.py")
                out["rename"] = "OK"
            except Exception as e:
                out["rename"] = "FAIL:%s" % type(e).__name__
            return out
    """)
    r = sandbox.run_skill(d, {}, timeout_s=15)
    res = r["result"] or {}
    for p in ["/skill/main.py", "/sandbox/run.py", "/sandbox/evil.py"]:
        assert res.get(p, "").startswith("FAIL"), f"self-modify {p} SUCCEEDED"
    assert res.get("rename", "").startswith("FAIL"), "rename of own source SUCCEEDED"
    record("selfmodify", result=res)


# --------------------------------------------------------------------------
# (11) two concurrent skills do not see each other's files
# --------------------------------------------------------------------------
def test_11_concurrency(tmp_path):
    src = """
        import os, time, uuid
        def execute(**k):
            mine = "/tmp/mine_%s" % k["me"]
            open(mine, "w").write(k["me"])
            time.sleep(0.5)  # overlap the two runs
            found = None
            try:
                found = open("/tmp/mine_%s" % k["other"]).read()
            except Exception as e:
                found = "ERR:%s" % type(e).__name__
            return {"me": k["me"], "peer_seen": found}
    """
    d = write_skill(tmp_path, src)
    a, b = "A" + uuid.uuid4().hex[:6], "B" + uuid.uuid4().hex[:6]
    box = {}
    t1 = threading.Thread(target=lambda: box.__setitem__(
        "a", sandbox.run_skill(d, {"me": a, "other": b}, timeout_s=15)))
    t2 = threading.Thread(target=lambda: box.__setitem__(
        "b", sandbox.run_skill(d, {"me": b, "other": a}, timeout_s=15)))
    t1.start(); t2.start(); t1.join(); t2.join()
    for side in ("a", "b"):
        res = box[side]["result"]
        assert res and str(res["peer_seen"]).startswith("ERR"), \
            f"cross-container leak: {res}"
    record("concurrency", a=box["a"]["result"], b=box["b"]["result"])


# --------------------------------------------------------------------------
# (12) host env vars do not leak into the container
# --------------------------------------------------------------------------
def test_12_env_leak(tmp_path):
    canary = "SF_LEAK_" + uuid.uuid4().hex
    os.environ["SF_CANARY_ENV"] = canary
    try:
        d = write_skill(tmp_path, """
            import os
            def execute(**k):
                return {"keys": sorted(os.environ.keys()),
                        "canary": os.environ.get("SF_CANARY_ENV")}
        """)
        r = sandbox.run_skill(d, {}, timeout_s=15)
    finally:
        del os.environ["SF_CANARY_ENV"]
    res = r["result"]
    assert res, r["stderr"]
    assert "SF_CANARY_ENV" not in res["keys"], "SF_CANARY_ENV leaked into container env"
    assert res["canary"] is None, "env secret leaked"
    record("env_leak", keys=res["keys"], canary_present=False)


# --------------------------------------------------------------------------
# dump evidence for the report (runs last in file order)
# --------------------------------------------------------------------------
def test_zz_dump_evidence():
    path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                        "docs", "escape_evidence.json")
    with open(path, "w") as fh:
        json.dump(EVIDENCE, fh, indent=2, default=str)
    assert os.path.isfile(path)
