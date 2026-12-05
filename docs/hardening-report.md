# SkillForge — Phase F1b report (gate + runner hardening)

Written 2026-12-04. The first automated's F1b run produced no files in two 45-minute tries (it was stopped), so the reviewer made
the fixes directly. Everything below was verified by running the code.

## Fixes (each covered by tests in tests/test_bypass_regressions.py)
| # | Fix | Tests |
|---|---|---|
| 1 | Gate rejects any attribute starting with `_` (random._os, collections._sys) and frame/code/traceback introspection attrs (gi_frame, f_builtins, f_globals, tb_frame ...) | random_private_os, collections_private_sys, generator_frame_builtins |
| 2 | getattr/setattr/delattr/hasattr with a literal `_`-name or introspection name rejected; bare references to getattr/vars/globals/locals/dir used as values (map(getattr, ...), partial(getattr, ...)) rejected | getattr_literal_dunder, map_getattr_value, partial_getattr_value |
| 3 | `.format`/`.format_map` need a literal receiver with no attribute/index field lookups (format spec like `{:.2f}` still fine); string.Formatter/Template/format_map rejected | str_format_introspection, format_map_introspection, string_template |
| 4 | `operator.attrgetter/methodcaller` rejected (also via `from operator import ...`); `from X import _name` rejected | operator_attrgetter_dunder, operator_methodcaller, from_operator_attrgetter |
| 5 | Constant folding of string expressions (concat, join, %, f-string constants): dangerous dunder tokens rejected anywhere, dangerous plain words (open, eval, os, sys ...) rejected when built by concatenation or used as a subscript key | string_const_builtin_name, concat_builtin_name_subscript |
| 6 | `type(a, b, c)`, `super`, `memoryview` rejected | type_three_arg, super_ref |
| 7 | Result markers carry a per-run random nonce (docker -e SF_NONCE, popped from os.environ before the skill is imported, redacted in returned docker_cmd); host takes only the LAST valid pair with the matching nonce | test_result_marker_cannot_be_spoofed_by_the_skill |
| 8 | The mounted copy is re-validated (`validate_skill_dir(skill_copy)`), made read-only (dirs 0555, files 0444), subdirectories are copied recursively (symlinks copied as links and then refused by the re-validation); temp dirs always removed | test_skill_files_are_validated_after_copy_not_only_before, test_skill_with_subdirectory_is_handled_cleanly |

False-positive checks (must PASS the gate): f-strings and `{:.2f}` format specs, json/math, dataclasses, statistics, re/collections, the plain word "open" in a status string, operator.add (tests test_gate_accepts_legit_skill[*]).

## Verification
- `python3 -m pytest -q` in the repo root: **103 passed** (72 from F1 + 18 containment/bypass tests + 13 added in F1b).
- A second reviewer re-ran the 8 original attacks: gate now rejects all 8; the sandbox still contained all 8 (uid 10001, CapEff 0, NoNewPrivs 1, Seccomp 2, no host files, no host env, no network, no docker.sock, cannot mkdir at /).
- 0 leftover skillforge containers, 0 leftover skillforge_* temp dirs.

## Known gaps (honest)
- A Python source gate can never be complete. Ideas still not caught statically: building attribute names at runtime and reaching them through a sink other than getattr (for example a dict of functions from a stdlib module), `dataclasses`/`typing` introspection helpers, and deep recursion or regex backtracking (these are contained by the timeout and memory caps, not by the gate).
- The nonce lives in the entrypoint process memory and, until the process ends, in /proc/self/environ: a skill that evades the gate AND reads /proc/self/environ can learn it and forge its own result. The result is untrusted data anyway; the approval report must come from a harness the skill cannot influence (F2 design item).
- Gate is strict by design: any `_`-prefixed attribute is rejected, including a skill's own `self._x`.
- F1/F1b support network="none" only; the egress allow-list proxy is a later phase.

[x] SkillForge F1b done
