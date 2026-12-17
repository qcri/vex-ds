# Brief: rethinking the VEX-DS seed harvester (shared by 4 agents)

## What VEX-DS is (read once)
VEX-DS builds labelled samples (affected / not affected, with VEX justifications) from CVE **seeds**.
A seed describes one CVE in a Python library. SYNTH asks an LLM to write a small app that uses the library
plus a PoC client; V verifies the pair (V_spec static match, V_dyn dynamic probes, V_stat CodeQL/Pysa,
a fixed-version run). MUT builds "not affected" variants (VCNP, VCCA, VCNIEP, CNP, IMAE). The **harvester**
(`vexds seed harvest`, code in `src/vexds/harvest/`) writes seeds automatically from advisories.

## The model we now use: four roles on one path
- **Entry point** — the public function the app calls with attacker input (the "vulnerable API").
  Seed field `sink.fq_call` ([llm], chosen by the harvester's ranker + LLM judge).
- **Root cause** — where the missing check is; where the fix lands. Seed field `sink.vulnerable_functions`
  ([human]; decision wiki/decisions/2026-10-25-vcnp-vulnerable-functions.md). Used by VCNP and VCCA.
- **Sink** — the dangerous call (open, exec, request). Seed field `sink.harmful_calls` ([human], #143).
- **Effect** — what can be observed; seed field `v_dyn.witness` (set by code from the CWE number,
  `harvest/facts.py:125`: CWE-918 -> ssrf_canary, else filesystem; `file_read` exists but is never chosen).

## What we found (harvest-scale test, steps 20/50/100, Dec 2026)
- 103 CVEs accepted, 4 admitted, 51 samples. Of 32 checkable never-admitted CVEs: 20 wrong sink, 7 wrong
  witness, 4 app can't host, 1 env. Seeds were built UNREVIEWED ("option A").
- The ranker (`harvest/capi.py`) scores names found in advisory text (+6 if named in text and public) far
  above functions changed by the fix (+1). `--resolve` checks a name exists, not what it is. The LLM judge
  must pick one: in 11 of 43 seeds its own note says no candidate is the real entry point.
- `vulnerable_functions` and `harmful_calls` are empty in every harvested seed. `vexds seed vulnerable-functions`
  (`harvest/vulnfuncs.py`, #146) proposes vulnerable_functions from an AST diff of the fix but only prints.
  Nothing proposes harmful_calls. Without vulnerable_functions, VCNP is refused (0 VCNP samples from harvested
  seeds) and VCCA's reach check is only recorded.

## Paths
- Repo: `/home/user/Documents/Vex-DS/vex-ds-v4` (origin/main = 9856d8b5, 2026-12-06; read with
  `git show origin/main:<path>`; do not checkout or change branches). The harvest-scale test ran at
  commit f5244de0 (PR #183, ahead of main; see `git show f5244de0:<path>`).
- Run folder: `/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/` (`D`). Raw harvest output: `D/runs/*/`.
  Seeds: `D/build20-seeds/`, `D/build50only-seeds/`, `D/build100only-seeds/`.
- Ground truth for 16 seeds (fix-commit function, right sink/witness per CVE):
  `D/seed-sink-investigation-2026-12-16/out/gA.md`, `gB.md`.
- Your workspace: `D/harvester-rethink-2026-12-16/` — write your report to `out/<yours>.md`, scratch in `scratch/<yours>/`.

## Rules
- Read-only on the repo and the run folder. No edits, no git changes (no checkout/pull/stash/commit),
  no Docker, no `.env` reads. Do not touch other agents' files.
- Cite `file:line` (prefix `origin/main:` or `f5244de0:`), quoted lines, or page numbers. Say "unverified"
  when you infer. Do not invent results.
- Do not create artifacts or web pages; write markdown. The coordinating session builds the final report.
- Final message back: ≤ 300 words, the key findings and your output path.
