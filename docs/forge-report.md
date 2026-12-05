# F2: generate -> gate -> sandbox test -> quarantine
Files: skillforge/forge.py, tests/test_forge.py (8), forge_cli.py. Quarantine dir: ~/projects/skillforge/quarantine/<id>/ (main.py, manifest.json, tests.json, report.json 0400).
- Generation via gateway alias code-heavy (local model). Request refused if it looks like it holds secrets/personal data. Up to 3 tries; gate and test failures are fed back.
- Tests are JSON (inputs, expected). Each case runs in a fresh sandbox; comparison and the report are built on the host, never by the skill.
- Nothing activates; status stays pending (approval = F3).
- Live run: fee-calculator skill, 8/8, 2 attempts (gate caught missing **kwargs on try 1); I hand-checked the expected values (0.33, 2.64) correct.
- Limits: tests are written by the same model as the code, so they prove self-consistency not correctness; human review required.
[x] SkillForge F2 done
