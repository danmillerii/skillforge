# F3: approval registry
skillforge/registry.py, sf.py (CLI), tests/test_registry.py (7). Quarantine -> active/<name>/<sha12>/ (read-only), registry/state.json, append-only registry/audit.log.
- approve re-verifies hash, re-runs gate and all tests at approval time; call re-verifies hash + gate before every run and always runs in a fresh sandbox.
- disable/enable/rollback; reject; path-traversal ids refused; tampered quarantine or active files refused and logged.
- Approval is only run by the reviewer after a direct operator command. Skill/email/other content can never approve.
- Not yet: MCP exposure for Hermes (F4).
[x] SkillForge F3 done
