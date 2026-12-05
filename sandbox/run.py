#!/usr/bin/env python3
"""Sandbox entrypoint (runs INSIDE the container as uid 10001).

Contract:
  - The skill directory is bind-mounted read-only at /skill.  Its top-level
    module is /skill/main.py and must define execute(**inputs).
  - The per-call inputs are read as JSON from /io/in.json (read-only mount).
  - The result is written to stdout between the marker lines so the host can
    locate it even if the skill printed noise first.
  - A per-call wall-clock limit is enforced with signal.alarm (the host also
    enforces the timeout from OUTSIDE; this is defense-in-depth).

The wall-clock limit is taken from argv[1] when present (the host passes it
as a positional argument to the entrypoint), else the SF_TIMEOUT env var, else
a safe default of 30 seconds.  Passing it as an argument keeps the docker
command free of host environment passthrough.
"""
import importlib.util
import json
import os
import signal
import sys
import traceback

# Per-run random nonce from the host (docker -e SF_NONCE=...). It is removed from the environment BEFORE the
# skill code is imported, and the markers carry it, so a skill that merely prints marker-looking lines
# cannot forge the result. (A skill that evades the static gate AND reads /proc/self/environ could still
# learn it: residual risk, documented in docs/f1b-report.md; the result is untrusted data either way.)
NONCE = os.environ.pop("SF_NONCE", "")
MARK_BEGIN = "===SF_RESULT_BEGIN:%s===" % NONCE
MARK_END = "===SF_RESULT_END:%s===" % NONCE
DEFAULT_TIMEOUT = 30


class _WallClock(Exception):
    pass


def _on_alarm(signum, frame):  # noqa: ARG001 - signal signature
    raise _WallClock("wall-clock limit reached")


def _timeout_seconds():
    if len(sys.argv) > 1:
        try:
            return max(1, int(float(sys.argv[1])))
        except ValueError:
            pass
    try:
        return max(1, int(os.environ.get("SF_TIMEOUT", DEFAULT_TIMEOUT)))
    except ValueError:
        return DEFAULT_TIMEOUT


def main():
    if not NONCE:
        sys.stderr.write("SANDBOX_ERROR: missing SF_NONCE\n")
        raise SystemExit(2)
    limit = _timeout_seconds()
    signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(limit)

    try:
        with open("/io/in.json", "r", encoding="utf-8") as fh:
            inputs = json.load(fh)
        if not isinstance(inputs, dict):
            raise ValueError("in.json must contain a JSON object")

        # Import the skill module AFTER arming the alarm so import-time work
        # is also bounded.
        spec = importlib.util.spec_from_file_location(
            "skill_main", "/skill/main.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        if not hasattr(mod, "execute") or not callable(mod.execute):
            raise ValueError("skill has no callable execute()")

        result = mod.execute(**inputs)

        # Disarm before emitting so a slow flush cannot trip the alarm.
        signal.alarm(0)
        payload = json.dumps({"ok": True, "result": result}, default=str)
        sys.stdout.write(MARK_BEGIN + "\n")
        sys.stdout.write(payload + "\n")
        sys.stdout.write(MARK_END + "\n")
        sys.stdout.flush()
    except _WallClock as exc:
        signal.alarm(0)
        sys.stderr.write("SANDBOX_ALARM: %s\n" % exc)
        sys.stderr.flush()
        raise SystemExit(124)
    except BaseException:
        signal.alarm(0)
        traceback.print_exc()
        raise SystemExit(1)


if __name__ == "__main__":
    main()
