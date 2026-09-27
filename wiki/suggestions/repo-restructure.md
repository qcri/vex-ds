---
title: Proposed repository restructure
type: suggestion
status: draft
sources: [../../README.md, ../../Makefile, ../../pyproject.toml, ../../docs/PIPELINE.md, ../../docs/HANDOFF-split-config-pipeline.md]
updated: 2026-09-27
updated_by: claude
---

Proposals only. **No code has been moved or changed.** Each item says what is there now,
what to change, and why. Items are ordered from cheapest and safest to most invasive.
Pick them up through a handoff in `../../handoff/` and record the outcome in `../decisions/`.

## 1. Documentation: fold `docs/` into the wiki (no code impact)

**Now.** `docs/` holds 31 flat files distinguished only by prefix: 12 `HANDOFF-*`, 9 `NOTE-*`,
2 `FINDINGS-*`, 1 `LIMITATION-*`, 1 `DECISION-*`, 3 `FAITHFUL*`, plus `PIPELINE.md`,
`RELABELER-TOOLS.md` and `vdyn-transport-matrix.md`. Status and history are mixed with
reference material.

**Proposal.**
- Keep `docs/PIPELINE.md` as the human-facing doc of record, and ingest it as `sources/docs-pipeline`.
- `NOTE-*`, `LIMITATION-*`, `FINDINGS-*` become `concepts/` or `sources/` pages.
- `DECISION-*` becomes `decisions/<date>-<topic>.md`.
- Finished `HANDOFF-*` files are ingested (outcome into decisions/concepts) then moved to
  `handoff/archive/`. Open ones move to `handoff/`.

## 2. Seeds: group by kind

**Now.** `seeds/` mixes direct-import seeds, `*_transitive.yaml` seeds, taxonomy files
(`cwe_categories.yaml`, `xi_cwe.yaml`) and `_retired/`.

**Proposal.** `seeds/transitive/`, `seeds/direct/`, `seeds/taxonomy/`, `seeds/_retired/`.
This fits naturally with the per-stage config split designed in
`docs/HANDOFF-split-config-pipeline.md` (GH #12), so do it in the same change.

**Check first.** `kubectl_mcp_cve_2025_65719.yaml` and `kubectl_mcp_tool_cve_2025_65719.yaml`
cover the same CVE. The second carries a 2026-07-02 sink correction (subprocess, not eval).
Confirm which one is live and retire the other.

## 3. Package layout: `src/` layout and one package

**Now.** The installable package is `pipeline/vexds/`. `generators/` and `experiments/`
sit beside it as loose scripts, and `tools/` holds CodeQL and Pysa rule files.

**Proposal.**
```
src/vexds/            # was pipeline/vexds
src/vexds/generators/ # was generators/ (NAT submodule stays at third_party/)
experiments/          # thin scripts that only import vexds
rules/codeql/         # was tools/vstat-rules
rules/pysa/           # was tools/relabel-rules
third_party/nat-vuln-analysis/   # the git submodule
```
Why: `src/` layout avoids tests importing the working tree by accident, and making
generators a subpackage removes path hacks between top-level folders.

## 4. Split the large modules along the paper's own concepts

| Module | Lines | Suggested split |
|---|---|---|
| `verify.py` | 2076 | `verify/spec.py` (V_spec, libcst), `verify/stat.py` (V_stat + `vstat_boundary.py`), `verify/dyn.py` (V_dyn), `verify/gate.py` |
| `mutate.py` | 1172 | one module per CISA justification under `mutate/` plus shared helpers |
| `db.py` | 863 | schema/migrations versus query helpers |
| `sandbox.py` + `dockersandbox.py` | 277 + 365 | a `sandbox/` package with one backend per file |

Why: each role of the gate `V = V_spec ∧ V_stat ∧ V_dyn` becomes one file an agent can
own and test in isolation, which also suits the multi-agent workflow.

## 5. Fixtures versus examples

**Now.** Real consumer fixtures live in `apps/transitive/` and `apps/llamaindex/`.
Hand-crafted demo programs live in `examples/handcrafted_*/`, next to the example runners.

**Proposal.** `fixtures/transitive/<cve>/`, `fixtures/handcrafted/<name>/`, and keep
`examples/` for runnable scripts only.

## 6. Tests: organise by module, not by review round

**Now.** 13 flat test files, some named after work items (`test_open_review_fixes.py`).

**Proposal.** `tests/unit/<module>/`, `tests/integration/` (Docker, CodeQL, network, the `slow` marker),
plus a shared `conftest.py`. Rename review-round files after what they test.

## 7. Data outside git

**Now (in v3).** About 50 MB of datasets and run outputs were committed, and experiment
scripts write results *into* the dataset directory.

**Proposal.**
- Keep `datasets/` and `results/` git-ignored (already the case in this clean repo).
- Publish the frozen dataset as a versioned release (Zenodo or Hugging Face), with a
  small committed `datasets/MANIFEST.json` holding name, version, URL and SHA-256.
- Write experiment outputs to `results/<dataset>/<run-id>/` instead of into the dataset,
  so the dataset stays immutable.

## 8. Makefile and tooling

**Now.** 28 targets, several defaulting to hard-coded dataset paths
(`datasets/rq1_llm_synth_final`, `datasets/rq1_run5`). There is a `uv.lock`, but the
Makefile builds `.venv-host` with its own venv step.

**Proposal.** One `DATASET ?=` variable shared by every RQ target. Group targets under
`make help` sections (build, rq1..rq4, replay, services). Pick one environment manager
(`uv sync` since the lock exists) and drop the other path.

## Open questions
- Should the paper LaTeX be tracked here in `paper/latex/` or stay an Overleaf-linked nested repo?
- Where does the canonical dataset get published, and who owns the release?

## See also
- [[split-seed-configs]] - the in-flight design this should be merged with
- [[verifier-gate]]
