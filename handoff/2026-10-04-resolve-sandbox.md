---
topic: run the harvester's --resolve probes in the Docker sandbox (#28)
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-04
branch: claude/resolve-sandbox
---

## Goal
`vexds seed harvest --resolve` (and `--judge`, `--safe-alt`) must not install or import the
vulnerable library on the host. Run the three probes (resolve a name, list the public API, read a
signature) in a container built from the per-CVE image V_dyn uses. Issue #28.

## Current state (what is done, what is verified)
- Branch created from `claude/seed-harvester` (PR #27), since it changes code in that PR.

## Next steps
- Replace `venv_for` / the host subprocess in `src/vexds/harvest/resolve.py` with a container run.
- Cache every probe result; fail clearly when Docker is unavailable.
- Tests: offline with a fake runner, plus one `slow` test on PyYAML 5.3.1.
- Update `wiki/decisions/2026-09-29-seed-harvester.md` and the log.

## Gotchas / do not repeat
- Do not edit `src/vexds/sandbox/docker.py`: `claude/synth-targets` (Jawed) changes it. Import
  from it only.
- Keep `resolve()`, `public_api()` and `signature()` unchanged for callers: `facts.py`, and
  `safealt.py` on `claude/safe-alternatives` (PR #29).

## Relevant wiki pages and files
- `wiki/decisions/2026-09-29-seed-harvester.md`, `handoff/2026-09-29-seed-harvester.md`
- `src/vexds/harvest/resolve.py`, `src/vexds/sandbox/docker.py`
- Jawed's P16 in `handoff/2026-10-01-align-with-cathrine.md` (branch `claude/align-with-cathrine`).
