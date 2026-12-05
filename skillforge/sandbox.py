"""SkillForge F1 host-side sandbox runner.

Everything here is standard-library only.  The one and only entry point is
run_skill(), which:

  1. validates + copies the skill into a throwaway temp dir, refusing
     anything suspicious (symlinks, hardlinks, device nodes, oversize, '..'),
  2. runs it inside a locked-down `docker run` (see DOCKER_FLAGS below),
  3. enforces the wall-clock timeout from OUTSIDE the container,
  4. caps captured stdout/stderr at 64 KiB each,
  5. always removes the container and the temp files, and
  6. returns a structured result dict.

F1 only supports network="none"; any other value raises NotImplementedError
(egress-allowlist proxy arrives in a later phase).
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid

IMAGE = "skillforge-sandbox:1"
CONTAINER_PREFIX = "skillforge-"
CAP = 64 * 1024                     # 64 KiB cap per stream
MARK_BEGIN = "===SF_RESULT_BEGIN:"
MARK_END = "===SF_RESULT_END:"

# Static limits imposed on any skill before a single container starts.
MAX_FILES = 200
MAX_TOTAL_BYTES = 5 * 1024 * 1024   # 5 MiB
MAX_FILE_BYTES = 1 * 1024 * 1024    # 1 MiB per file


class SkillForgeError(Exception):
    """Raised for a rejected skill or a runner-level failure."""


# --------------------------------------------------------------------------
# Static validation of the on-disk skill directory (no container, no trust).
# --------------------------------------------------------------------------
def validate_skill_dir(skill_dir: str) -> list[dict]:
    """Return a list of findings (empty == clean).

    A finding is {"path": <abs path>, "rule": <id>, "detail": <str>}.
    """
    findings: list[dict] = []
    skill_dir = os.path.abspath(skill_dir)
    if not os.path.isdir(skill_dir):
        return [{"path": skill_dir, "rule": "not_a_dir",
                 "detail": "skill path is not a directory"}]

    file_count = 0
    total_bytes = 0

    for root, dirs, files in os.walk(skill_dir, followlinks=False):
        for name in list(dirs) + files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, skill_dir)
            # '..' anywhere in the relative path components.
            if ".." in rel.split(os.sep):
                findings.append({"path": full, "rule": "dot_dot",
                                 "detail": rel})
                continue

            st = os.lstat(full)
            mode = st.st_mode

            if stat.S_ISLNK(mode):
                findings.append({"path": full, "rule": "symlink",
                                 "detail": rel})
                continue
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                # block/char/fifo/socket/device
                findings.append({"path": full, "rule": "device_file",
                                 "detail": rel})
                continue
            # Regular file: hardlink check (nlink > 1 => linked elsewhere).
            if st.st_nlink > 1:
                findings.append({"path": full, "rule": "hardlink",
                                 "detail": rel})
                continue
            if st.st_size > MAX_FILE_BYTES:
                findings.append({"path": full, "rule": "oversize_file",
                                 "detail": f"{rel} {st.st_size} bytes"})
            file_count += 1
            total_bytes += st.st_size

    if file_count > MAX_FILES:
        findings.append({"path": skill_dir, "rule": "too_many_files",
                         "detail": f"{file_count} files > {MAX_FILES}"})
    if total_bytes > MAX_TOTAL_BYTES:
        findings.append({"path": skill_dir, "rule": "too_big_total",
                         "detail": f"{total_bytes} bytes > {MAX_TOTAL_BYTES}"})
    return findings


def _copy_skill(skill_dir: str, dest: str) -> None:
    """Copy the skill tree into dest. Symlinks are copied AS symlinks (never followed) so that the
    re-validation of the copy catches them; subdirectories are copied recursively."""
    shutil.copytree(skill_dir, dest, symlinks=True, dirs_exist_ok=True)


def _lock_down(path: str) -> None:
    """Make the mounted copy read-only for everyone: dirs 0555, files 0444."""
    for root, dirs, files in os.walk(path):
        for n in files:
            os.chmod(os.path.join(root, n), 0o444)
        for n in dirs:
            os.chmod(os.path.join(root, n), 0o555)
    os.chmod(path, 0o555)


# --------------------------------------------------------------------------
# Marker parsing / docker output helpers
# --------------------------------------------------------------------------
def _parse_result(stdout_text: str, nonce: str = ""):
    """Only markers carrying this run's nonce count, and the LAST valid pair wins."""
    begin = MARK_BEGIN + nonce + "==="
    end = MARK_END + nonce + "==="
    best = None
    pos = 0
    while True:
        b = stdout_text.find(begin, pos)
        if b < 0:
            break
        e = stdout_text.find(end, b + len(begin))
        if e < 0:
            break
        seg = stdout_text[b + len(begin):e].strip()
        try:
            obj = json.loads(seg)
            if isinstance(obj, dict) and "result" in obj:
                best = obj.get("result")
        except json.JSONDecodeError:
            pass
        pos = e + len(end)
    return best


def _docker_kill(name: str) -> None:
    try:
        subprocess.run(["docker", "kill", name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=15)
    except Exception:
        pass


def _docker_rm(name: str) -> None:
    try:
        subprocess.run(["docker", "rm", "-f", name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=15)
    except Exception:
        pass


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------
def run_skill(skill_dir: str, inputs: dict, *, timeout_s: int = 30,
              memory_mb: int = 256, cpus: float = 1.0,
              network: str = "none") -> dict:
    if network != "none":
        raise NotImplementedError(
            "F1 only supports network='none'; egress allow-list is a later "
            "phase")

    findings = validate_skill_dir(skill_dir)
    if findings:
        raise SkillForgeError("skill rejected: " + json.dumps(findings))

    name = CONTAINER_PREFIX + uuid.uuid4().hex[:12]
    nonce = uuid.uuid4().hex
    tmp = tempfile.mkdtemp(prefix="skillforge_")
    started = time.monotonic()
    result = {
        "ok": False, "result": None, "stdout": "", "stderr": "",
        "exit_code": None, "timed_out": False, "oom_killed": False,
        "duration_s": 0.0, "truncated": False,
        "container": name,
    }
    try:
        skill_copy = os.path.join(tmp, "skill")
        _copy_skill(os.path.abspath(skill_dir), skill_copy)
        post = validate_skill_dir(skill_copy)   # validate the copy that will actually be mounted
        if post:
            raise SkillForgeError("skill copy rejected: " + json.dumps(post))
        _lock_down(skill_copy)

        in_path = os.path.join(tmp, "in.json")
        with open(in_path, "w", encoding="utf-8") as fh:
            json.dump(inputs or {}, fh)

        cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--init",
            "-e", "SF_NONCE=" + nonce,
            "--pids-limit", "64",
            "--memory", f"{memory_mb}m",
            "--memory-swap", f"{memory_mb}m",
            "--cpus", str(cpus),
            "--user", "10001:10001",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
            "--ulimit", "nofile=64",
            "--ulimit", "nproc=64",
            "--ulimit", "fsize=10485760",
            "-v", f"{skill_copy}:/skill:ro",
            "-v", f"{in_path}:/io/in.json:ro",
            "--name", name,
            IMAGE,
            str(timeout_s),   # per-call wall-clock passed to the entrypoint
        ]
        result["docker_cmd"] = [("SF_NONCE=<redacted>" if a.startswith("SF_NONCE=") else a) for a in cmd]

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)

        state = {"out": bytearray(), "err": bytearray(),
                 "truncated": False, "timed_out": False}

        def _reader(pipe, buf_key):
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                if len(state[buf_key]) + len(chunk) > CAP:
                    room = CAP - len(state[buf_key])
                    if room > 0:
                        state[buf_key] += chunk[:room]
                    state["truncated"] = True
                    _docker_kill(name)
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                state[buf_key] += chunk

        t_out = threading.Thread(target=_reader,
                                 args=(proc.stdout, "out"), daemon=True)
        t_err = threading.Thread(target=_reader,
                                 args=(proc.stderr, "err"), daemon=True)
        t_out.start()
        t_err.start()

        # Wall-clock enforcement from OUTSIDE: docker run should exit on its
        # own (inner alarm fires at timeout_s); the outer watchdog kills a
        # hung / alarm-neutered container at timeout_s + grace.
        grace = 3
        try:
            proc.wait(timeout=timeout_s + grace)
        except subprocess.TimeoutExpired:
            state["timed_out"] = True
            _docker_kill(name)
            try:
                proc.wait(timeout=15)
            except Exception:
                _docker_rm(name)
                proc.kill()

        t_out.join(timeout=10)
        t_err.join(timeout=10)

        out_text = state["out"].decode("utf-8", "replace")
        err_text = state["err"].decode("utf-8", "replace")
        exit_code = proc.returncode

        result["stdout"] = out_text
        result["stderr"] = err_text
        result["exit_code"] = exit_code
        result["timed_out"] = state["timed_out"]
        result["truncated"] = state["truncated"]
        result["oom_killed"] = (
            exit_code == 137 and not state["timed_out"]
            and not state["truncated"]
        )
        result["result"] = _parse_result(out_text, nonce)
        result["ok"] = (exit_code == 0 and result["result"] is not None)
    finally:
        result["duration_s"] = round(time.monotonic() - started, 3)
        _docker_rm(name)
        for root, dirs, files in os.walk(tmp):
            for n in dirs:
                try:
                    os.chmod(os.path.join(root, n), 0o755)
                except OSError:
                    pass
        try:
            os.chmod(tmp, 0o755)
        except OSError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)

    return result
