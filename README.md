# Skill Forge

A safe way to let an LLM write small Python tools without trusting what it writes.

A model generates a skill (code, tests, manifest). A static gate checks it, it runs only inside a locked-down Docker container, it waits in quarantine, and it becomes callable only after a human approves it. Every call re-verifies the code hash, and every action is written to an append-only audit log.

## Why it exists

Self-extending agent projects often run model-written code with the user's own permissions, auto-install packages, and activate new tools with no review. Skill Forge keeps the idea and removes those hazards.

## How it works

1. **Generate**: an OpenAI-compatible model returns `skill.py`, tests and `manifest.json`. Requests that look like they contain secrets or personal data are refused.
2. **Static gate** (`skillforge/gate.py`): AST checks for an import allow-list, no `eval`/`exec`/`open`, no dunder or introspection tricks, no dynamic strings or format-string lookups. This is hygiene and an early filter, not the security boundary.
3. **Sandbox** (`skillforge/sandbox.py`): every test and every call runs in a fresh container with `--network none`, a read-only root, all capabilities dropped, `no-new-privileges`, uid 10001, memory/CPU/PID limits, size-capped output and an outside timeout. Results come back on nonce-protected markers, so a skill cannot forge its own output.
4. **Quarantine**: the host (never the skill) builds a report with the source, the sha256, the declared permissions and per-case test results.
5. **Registry** (`skillforge/registry.py`, `sf.py`): approve, reject, disable, rollback. Approval re-checks the hash, the gate and the tests. Active versions are read-only and keyed by hash, and calls re-verify them.

## Run it

Requires Python 3.12, Docker and pytest.

```
docker build -t skillforge-sandbox:1 sandbox/
python3 -m pytest -q          # 118 tests, including escape attempts
```

To generate a skill, point it at any OpenAI-compatible server:

```
export LLM_BASE_URL=http://localhost:8000/v1
export LLM_API_KEY=...        # optional for local servers
python3 sf.py forge "a function that adds fees to a price"
python3 sf.py pending
python3 sf.py show ID
python3 sf.py approve ID
python3 sf.py call NAME '{"price": 10}'
```

## Security notes

- The escape suite tries to read host files, reach the network, fork-bomb, exhaust memory and disk, escalate privileges and tamper with its own source. The sandbox contained every attempt. See `docs/`.
- The gate was bypassed in review; `docs/hardening-report.md` lists how and the fixes. Python source cannot be fully gated, so the container and human approval are the real boundary.
- A container is a strong boundary, not a perfect one. Do not mount secrets or host paths into it.

## License

MIT
