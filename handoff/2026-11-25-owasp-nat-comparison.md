---
topic: OWASP SBOM-VEX as shipped vs patched on Jawed's final dataset, next to NAT; OWASP upstream PR
status: in-progress
owner: Cathrine (Claude session)
created: 2026-11-25
branch: claude/owasp-fallback-score (= claude/owasp-gemma + fallback scoring); report-only local worktree wt-report-int
---

## Goal

1. OWASP SBOM-VEX-Taint-Analysis, as shipped and with our 5 fixes, on the samples NAT was scored on,
   with Jawed's Gemma settings, in one table next to NAT (released, and fixed + SearXNG).
2. The 5 fixes sent upstream to OWASP as a PR (like Jawed's NVIDIA #218), once Jawed agrees.

## Current state (what is done, what is verified)

**Code** (all pushed):
- `claude/owasp-gemma` (on Jawed's vex-ds-v4-c7/other-vex-tools): direct-endpoint and native (dotnet, no
  Docker) modes, the alias fix (823cc76e: GHSA/PYSEC ids matched to the CVE through OSV), the patched
  entry `owasp-sbomvex-gemma4-26b-a4b-patched` + `patches/vexds-p1-p5.patch` (d6aa1cf0).
- `claude/owasp-fallback-score` (2c87b3c7, on top): a rule-based fallback VEX is scored as the tool's answer
  (`raw_output.fallback`), agreed with Jawed 2026-11-25; the fallback is told by its synthesis line only
  ("LLM Endpoint Notice" marks one failed attempt, after which the patched tool retries); `VEXDS_OWASP_REUSE=1`
  re-reads stored runs (no tool, no model). Unit suite 2585 passed.

**Runs on Panther H200s** (setup cached in `~cshalby/vexds-work/panther/`; submit from srv025 with
`ssh 10.2.19.87 'bash -lc "sbatch ..."'`; .27 has one 16 GB GPU and cannot reach Panther):
- Freeze copy, synthetic only, both versions: `owasp-compare-panther-2026-11-25/` (done). Patched: fallbacks
  11 -> 0, LLM answer used 90 -> 101 of 102; FNR down (9/14 -> 4/15 direct, 3/6 -> 0/7 transitive), FPR up
  (16/49 -> 39/53, 10/21 -> 22/26): once its plumbing works it says affected wherever the library is
  imported, close to a version scanner. Scored on different sets (fallbacks dropped): re-read with the
  fallback change before quoting.
- Jawed's final dataset (`rebuild-2026-11-22/all`, draft release rebuild-all-data-2026-11-25, sha256 checked,
  extracted read-only in `~cshalby/vexds-work/rebuild-all-2026-11-25/all`) + featurebyte direct:
  job 478726 patched -> `owasp-final-patched-2026-11-25/` (finishing ~17:10); job 478725 as shipped ->
  `owasp-final-shipped-2026-11-25/` (slow on real apps: 110-package closures, NVD lookups without a key,
  ~6 min each; ETA ~19:00-19:30). Each `status` file says when it is done.

**Report-only worktree** `~cshalby/vexds-work/wt-report-int` (local, never push): claude/owasp-gemma +
vex-ds-v4-e9/rq-merged-datasets (#168: rq2 scores admitted truth only) + vex-ds-v4-e9/nat3-searxng (#167: the
entry `nat3-cisa-gemma4-26b-a4b-searxng-pretriage3`), registry = Jawed's file + our other-tools block.
Released NAT on Jawed's data, old rq2: 100/167 (the 6 under_investigation counted); with #168 the
denominators match OWASP's.

**Upstream PR material** (nothing pushed to OWASP): branch `fix/python-sbom-analysis` in
`~cshalby/vexds-work/ext/owasp-sbomvex-upstream-pr` (5 commits, one per fix, author Cathrine Shalby
<169995710+CathrineShalby@users.noreply.github.com>, same code as the tested patch, builds clean); series +
README + `PR.md` (description, numbers as placeholders) in `~cshalby/vexds-work/ext/owasp-upstream-patches/`.

## Next steps

1. When both `owasp-final-*/status` exist: `bash ~/vexds-work/owasp-final-compare.sh` (re-reads the dropped
   samples with claude/owasp-fallback-score, then `report rq2` for NAT released, NAT fixed + SearXNG, OWASP
   shipped, OWASP patched; output in `owasp-final-compare-2026-11-25/`). Post the table on #155.
2. Fill `PR.md`'s numbers from that report; Jawed's OK (asked on Teams), then fork, push, open the PR.
3. Commit the upstream series into claude/owasp-fallback-score (`patches/upstream/`).
4. PRs for claude/owasp-gemma (+ fallback) after Jawed's other-vex-tools PR; merge order sent to Jawed:
   #151, #157, #168, #161, #165, #162, #164, #159, #153, #166, #167, #158, other-vex-tools, owasp-gemma,
   realworld-glue-clean (no PR yet!), featurebyte-direct; close #59.
5. Still open: Jawed's `--retry-poc` for his rebuild (paper says 3 and 8); paper pastes (harvester wording,
   OWASP sentence + SCARVA + bib); Foundry key renewed by Cathrine (test with a 1-token call).

## Gotchas / do not repeat

- `rm` with a variable path is refused by the safety check: write `"${VAR:?}"/...`.
- `pkill -f "<text>"` inside an ssh command matches itself: use the `[x]yz` form.
- Panther nodes: no Docker; .NET needs XDG_RUNTIME_DIR set (no /run/user/<uid> in batch jobs); a pip vLLM
  needs `vllm download-kernels` (prebuilt FlashInfer) or it tries to compile and dies.
- Jawed's DB: open read-only with `?immutable=1`.
- Don't edit `wt-owasp` while a Panther job runs from it (editable install).
- This machine's git identity is `x <x@x>`: pass the author explicitly.
