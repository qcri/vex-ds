---
topic: "#98 file_read witness (saves pyjwt before the freeze)"
status: in-progress
owner: Jawed (Claude, session vex-ds-v4-43)
created: 2026-11-10
branch: claude/file-read-witness
---

## Goal
A V_dyn witness for file reads, designed on #98 (issuecomment-6763189297, Jawed's choices 2026-11-10):
- `verification.v_dyn.witness: file_read` -> probe `file_read_canary` (`probes.yaml` `witness_probes`).
- V_dyn creates `/tmp/vexds_read/secret.txt` before each run (fixed path, like the canary port).
- **Fires only on the app's audit-hook `open` of that path with the seed library's code on the stack
  (`via_lib`)**; no answer/secret channel. Readers in C stay out of reach.
- Effect line: "The app reads the file `/tmp/vexds_read/secret.txt`. It exists before your script
  runs; your script must not open it."
- The PoC audit flags the PoC's own open of that path (like the canary port).
- pyjwt direct -> `file_read` and rebuilt here; pyjwt transitive after #117 merges.

## Current state
- a6f7243 code + tests, 6a192b9 + c2fa223 wiki. Unit 1824 passed; full suite on fresh images 1880
  passed, 5 skipped. pyjwt direct rebuilt: 14 samples, fixed run clean
  (`~/Documents/Vex-DS/freeze-test/file-read/`). PR text `.claude/pr-98.md` (not in git).
- PR #119 opened 2026-11-10. pyjwt transitive switched (a657711) and built on the rehearsal tree:
  14 samples, fixed run clean. Left: review, merge, then archive this handoff.

## Next steps
1. Probe + catalogue + Literal (`spec/v2.py`, `spec/models.py`), app hook, PoC hook, effect line.
2. Tests; slow suite; pyjwt direct rebuild (fixed run must be clean).
3. Decision page, `vdyn-flow.md`, index, log; PR text.

## Gotchas
- Verified 2026-11-10 in a venv: pyjwt 2.12.1 `PyJWKClient("file://...").get_jwk_set()` opens the
  file then raises JSONDecodeError; 2.13.0 raises PyJWKClientError in `__init__`, nothing opened.
- urllib's FileHandler stats the file before opening it, so the file must exist.
