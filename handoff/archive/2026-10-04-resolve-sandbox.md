---
topic: run the harvester's --resolve probes in the Docker sandbox (#28)
status: done
owner: claude (with Cathrine)
created: 2026-10-04
branch: claude/resolve-sandbox
---

## Goal
`vexds seed harvest --resolve` (and `--judge`, `--safe-alt`) must not install or import the
vulnerable library on the host. Run the three probes (resolve a name, list the public API, read a
signature) in a container built from the per-CVE image V_dyn uses. Issue #28.

## Current state (what is done, what is verified)
- Branch created from `claude/seed-harvester` (PR #27), since it changes code in that PR. Not
  pushed; no PR yet (#28 says to build after #27 merges).
- Done (9bf566d, e57342d): `harvest/resolve.py` runs the three probes in a container of
  `ensure_cve_image(purl, version)`: `--network none`, no mount (script on stdin), user 65534,
  `--read-only`, `--cap-drop ALL`, `no-new-privileges`, 2g memory, a time limit; a timed-out
  container is removed. Every probe result is cached in `~/.cache/vexds-resolve/<image version>/`.
  `venv_for` and the host path are removed; no `--resolve-on-host`. Without Docker,
  `vexds seed harvest --resolve` exits 2 with a message before fetching anything.
- Verified: `make test-slow` on fresh images, 180 passed (at 9bf566d). Live:
  `vexds seed harvest CVE-2020-14343 CVE-2026-48522 --resolve --no-cache` resolves `yaml.load`
  and `PyJWS.decode` in the containers. In the container: uid 65534, no network, only `/tmp`
  writable.
- The OSV version bug this run found (PyYAML pinned to 1.10.0) is fixed in PR #27 itself
  (b666093, 9056707); this branch is rebased onto it (2026-10-05).
- Wiki: `decisions/2026-09-29-seed-harvester.md` and the log are updated.

## Next steps
- PR #32 is open (2026-10-05), stacked on #27 (base `claude/seed-harvester`). When #27 merges, check it retargets to `main`.
- PR #29 (`--safe-alt`) uses the resolver: after its rebase, extend the CLI's up-front
  `require_docker()` check to `--safe-alt`.
- P7 (recipe generation with an execution check) and P8 (public import path) can build on
  `_run_in_container`. Jawed's P16 suggests sharing his PoC runner's limits; compare once
  `claude/synth-targets` is merged.
- The old venv cache `~/.cache/vexds-seedmin` (149 GB) is no longer read; Cathrine can delete it.

## Gotchas / do not repeat
- Do not edit `src/vexds/sandbox/docker.py`: `claude/synth-targets` (Jawed) changes it. Import
  from it only.
- Keep `resolve()`, `public_api()` and `signature()` unchanged for callers: `facts.py`, and
  `safealt.py` on `claude/safe-alternatives` (PR #29).

## Relevant wiki pages and files
- `wiki/decisions/2026-09-29-seed-harvester.md`, `handoff/2026-09-29-seed-harvester.md`
- `src/vexds/harvest/resolve.py`, `src/vexds/sandbox/docker.py`
- Jawed's P16 in `handoff/2026-10-01-align-with-cathrine.md` (branch `claude/align-with-cathrine`).

## Update, end of 2026-10-05

- PR #27 was merged, so PR #32 now targets `main` and is mergeable. Nothing else changed here.
  Waiting for Jawed's review.
- The overview of every open branch and PR is in `handoff/2026-10-05-mutation-profiles.md` on `claude/mutation-profiles`.

## Update, 2026-10-11

- Rebased onto `main` after #33 (backup, local only: `backup/resolve-sandbox-before-rebase`).
- Jawed's review of #32 (2026-10-11): sandbox confirmed. Fixed here: a failed probe is reported as
  `probe_failed` / None and becomes a gap, never "does NOT resolve"; the probe script is in the
  cache key; output is capped and its JSON shape checked; package names and versions are
  validated before `docker build`; the docs say the image build uses the network; the stale
  `wiki/index.md` line is gone. Tests for each in `tests/unit/test_resolve_sandbox.py`. Live:
  `vexds seed harvest CVE-2020-14343 CVE-2026-48522 --resolve` still resolves both.
- PR #29's `safealt.py` also calls `resolve()`; once both are merged it should treat
  `probe_failed` the same way.

## Update, 2026-10-13: Jawed approved #32, with two points

Rebased onto `main` after #31 (backup, local only: `backup/resolve-sandbox-before-rebase-2`).
- A probe that exits nonzero (137: out of memory) is a failed probe, even if it printed a partial
  answer first.
- `_check_shape`: every probe result (fresh or cached) must have the fields the harvest reads, of
  the right type (`found` a boolean; `module`, `defining_module`, `qualname` dotted identifiers;
  `public_api` a list of dotted names; `shape` parameters well formed); anything else is a failed
  probe, so a gap, never a seed value. A malformed cache entry is run again.
- Nits: names and versions use `fullmatch`; an `OSError` from the image build is caught; stderr is
  capped; the docker-flag test checks `--cap-drop`, `no-new-privileges`, memory and pids.
- Left for after #40 merges: `--no-cache` should also bypass the resolve cache (one line in
  `_harvest`, next to `fixcommit.BYPASS_CACHE`). Reading stdout fully before the size check is
  bounded by the container's memory limit; not changed.
- Live: `yaml.load` and `PyJWKClient` resolve in the containers with the new checks.

## Closed (2026-10-14)
PR #32 merged. What was still open moved to `handoff/2026-10-14-cathrine-open-work.md`.
