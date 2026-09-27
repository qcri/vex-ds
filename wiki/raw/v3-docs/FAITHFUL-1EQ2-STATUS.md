# Faithful 1=2 run — status & the mutate fix in progress

Branch: `jkhelif/faithful-1eq2`. Goal: rebuild the benchmark on **faithful 1=2
seeds** — synthesized consumer apps that drive the *real* CVE'd library API
(`c.loc`), so V can tell a genuine library-driven exploit from a **mirror** (an
app that re-implements the sink in its own code). The old seeds were all mirrors,
which the old verifier (side-effect only) could not distinguish from real.

## Per-seed status (10 sourced 1=2 CVEs)

| # | seed | CWE / cat | status | notes |
|---|------|-----------|--------|-------|
| 1 | terminal-controller CVE-2025-61492 | 78 / taint | ✅ **FULL** (docker) | affected + 3/3 mut + 8/8 obf, **d=0** |
| 2 | monai CVE-2025-58757 | 502 / deser | ✅ **FULL** (docker) | affected + 3/3 mut + 8/8 obf, **d=0** |
| 3 | ply CVE-2025-56005 | 502 / deser | ✅ affected + obf | mutations 2/3 (`yacc(picklefile=)` shape awkward for VCNP/VCCA) |
| 4 | snorkel CVE-2026-31223 | 502 / deser | ✅ affected + obf | **mutations 0/3 SKIPPED** ← the mutate matcher gap (fix in progress) |
| 5 | banks CVE-2026-44209 | 94 / taint | ✅ GREEN (host) | prompt hardened (sync `Prompt(b).text()`); **docker confirm pending** |
| 6 | ai-prompter CVE-2026-10478 | 94 / taint | ✅ GREEN (host) | `Prompter(template_text=b).render()`; **docker confirm pending** |
| 7 | giskard-agents CVE-2026-34172 | 94 / taint | ⚠️ near-green | SSTI fires + v_spec/v_stat pass; **reach-tracer times out** (`library_reach_file:"giskard"` matches ~1700 venv files → `_emit` can't finish in the 2s SIGTERM grace). Fix: narrow to `"giskard/agents"` |
| 8 | dash-uploader CVE-2026-38360 | 22 / taint | ⏸️ not run | Flask-route shape (no `do_POST`, multipart body) — diverges from harness template |
| 9 | semantic-kernel CVE-2026-26030 | 94 / taint | ❌ patched pin | 1.39.3 has the AST allowlist that blocks the eval; needs re-pin to last-vulnerable or drop |
| 10 | py7zr CVE-2026-23879 | 59 / taint | ❌ patched pin | 1.1.2 has the symlink guard; needs re-pin to pre-guard or drop |

**Scoreboard: ~6–7 of 10 work.** Every admitted *affected* sample drove the real
library (`loc_reached=True`) — no mirrors. The affected arm is solid; the
**`not_affected` (mutation) arm is the current weak spot**.

## Fixes already landed this branch
- Instance-method matcher extension in **V_spec** (`_all_location_calls`) + **semgrep V_stat** (`_sink_pattern_block`).
- **`require_library_reach` SIGTERM trace fix** — the coverage runner now writes its trace from a SIGTERM handler, so a `serve_forever` app that's killed still records library-reach (it was false-rejecting faithful samples before).
- **Deserialization synth-conflict fix** — `synth.py` no longer forces `pickle.loads` in `app.py` (which made pickle seeds mirrors); it feeds bytes to the library API.
- semgrep baked into **both** base images (3.11 + 3.14); Docker isolation sandbox.
- LESSON recorded: docker images bake `pipeline/` — rebuild bases + purge `vexds-cve:*` after any pipeline change.

## The problem being fixed NOW: mutate/V_spec matcher divergence

`V_spec` uses `verify._all_location_calls` (extended: matches module-fn,
classmethod-on-name, aliased, **instance-chain `Head(...).method()`**, and
**`v = Head(...); v.method()`**). `mutate.py` has its OWN, simpler matcher
`_matches_location` that only handles module-fn / classmethod-on-name / bare —
**NOT** the instance forms. Result: for an instance-method sink like snorkel's
`LabelModel().load(f)`, **V_spec matches (affected admits) but mutate finds 0
call sites → all 3 mutations SKIP → 0 `not_affected` samples** for that seed. The
two oracles disagree on what the sink even is.

**Fix:** extract ONE shared node-matching predicate (+ the alias / constructor-var
pre-scan) used by BOTH `verify._all_location_calls` and `mutate.py`, so they
cannot drift again; then confirm the VCCA/VCNP transformers emit valid mutants on
the instance-chain form (VCNIEP wraps the statement, so it is form-agnostic).

Note: `_all_location_calls` (the node-matching mechanics) is a
**reference-implementation detail, not specified in the paper** — the paper only
says V_spec is "a traversal of the concrete syntax tree." So this matcher and its
unification are implementation hygiene, not a change to the methodology.
