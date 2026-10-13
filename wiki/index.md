# Wiki index

Catalog of every wiki page. Read this first. Rules: [SCHEMA.md](SCHEMA.md). History: [log.md](log.md).

## In progress
<!-- - <page> - <agent> - <date> -->

## Sources
- [2026-10-04-real-app-pipeline-run](sources/2026-10-04-real-app-pipeline-run.md) - first real app through vexds (app:-mode): MegaTTS3 CVE-2025-32434 admitted end-to-end (9 samples); kapitan/kubectl blocked; 8 findings + 3 framework improvements
- [2026-10-01-s3a-reachability-real-apps](sources/2026-10-01-s3a-reachability-real-apps.md) - issue 5 criterion 4: live-process py-reach on the real-app candidates; kubectl, kapitan, nautobot, MegaTTS3 REACHABLE, supervisor not completed; py-reach defects; case 07 mechanism caveat
- [2026-09-29-mobilecybench-probes](sources/2026-09-29-mobilecybench-probes.md) - arXiv 2609.23980: executable probes (one property each, trusted state vs seeded baseline, CIAA families); inspiration for the V_dyn probe rework
- [2026-09-28-real-app-triage](sources/2026-09-28-real-app-triage.md) - which py-reach real apps fit a no-synthesis build: VEX-Bench set aside (no DoS witness), kubectl's two entry points give two labels
- [2026-09-28-paper10-direct-rerun](sources/2026-09-28-paper10-direct-rerun.md) - v4 build of the 10 paper CVEs from their direct seeds: 112 samples, clean; pyjwt alias_imports disagreements
- [2026-09-27-paper10-synth-rerun](sources/2026-09-27-paper10-synth-rerun.md) - first v4 build of the 10 paper seeds with Opus 4.6 synthesis: 84 of 117 samples, causes of the gaps

## Concepts
- [real-app-method](concepts/real-app-method.md) - real apps from discovery to an admitted sample: bump discovery, screening, live-process py-reach, staging, build; the traps at each step and the lessons for labels (one entry point for #5 and #23)
- [vdyn-flow](concepts/vdyn-flow.md) - how V_dyn and the PoC work today: where the PoC comes from, the Docker hop, v_dyn() step by step, the verdict, the probe registry (§6), every config that shapes it

## Entities
_none yet_

## Decisions
- [2026-09-27-src-layout](decisions/2026-09-27-src-layout.md) - the `src/vexds` layout and single `vexds` CLI, with the v3-to-v4 path map
- [2026-09-28-dataset-layout](decisions/2026-09-28-dataset-layout.md) - built datasets laid out by program lineage (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`, `shared/`, `rejected/`); `vexds export`, `vexds migrate-layout`
- [2026-09-30-synth-targets](decisions/2026-09-30-synth-targets.md) - synth targets: PoC sees the whole app dir; no reference payload; prompt from structured seed fields only; declared interface; §C reworded; watched-dir region probe (fs_marker kept as supporting); effect line in probes.yaml; nested per-target provenance; golden prompt snapshots

## Suggestions
- [repo-restructure](suggestions/repo-restructure.md) - the target layout proposal (superseded: implemented)
- [dataset-layout](suggestions/dataset-layout.md) - built datasets named by lineage (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`), code beside its sample.json, no duplicated build files (superseded: decided 2026-09-28)
- [vdyn-probes](suggestions/vdyn-probes.md) - V_dyn as a per-CWE probe catalogue in `resources/probes.yaml` (**phase 3 implemented and verified 2026-09-30**: parity identical on paper10-direct; full review added, every question answered; phases 4-6 held until a seed needs them)
- [poc-form](suggestions/poc-form.md) - the PoC becomes an executable `poc.py` client that builds its own payload; `PocSpec.transport` splits into `app.launch` + the script (draft, awaiting review)
- [synth-targets](suggestions/synth-targets.md) - one seed-driven synthesizer, `app` and `poc` as separate targets, prompt states the effect and never the check (draft, awaiting review)
- [real-app-order](suggestions/real-app-order.md) - which real-app candidate goes through the PoC step first, ranked by what blocks it: kapitan, kubectl, MegaTTS3, nautobot; supervisor dropped (draft)

## Open issues
- **Paper-10 rerun gaps** (see the rerun source page): banks' `litellm==1.51.1` is gone from PyPI; ply rejected 5/5 (role not diagnosed); utcp-cli wrapper shape unmatched by mutators; terminal-controller *transitive* seed lacks `safe_alternatives` for VCNP (the direct seed has it). pyjwt direct: 4 `alias_imports` variants fail V_dyn.
- **v3's Docker verify runs stale code.** In the vex-ds-v3 checkout, the cached `vexds-harness:base-py3.11` image (about two months old) predates the current seed model. Verifying the pyyaml transitive fixture fails in-container with `Seed synth.prompt_template: Input should be a valid string`. Fix in v3: `docker rmi vexds-harness:base-py3.11` and its `vexds-cve:*_py3_11` images, then rebuild. v4 is unaffected because its tags are versioned.
- Not split yet: `build/mutate.py` and `store/db.py`. No dataset `MANIFEST.json` yet. See the src-layout decision.
- `raw/v3-docs/` cites v3 paths; map them with the src-layout decision table.
- **Check v3's RQ2 for exploit leakage.** v0.2 NAT staging copied `poc.body` (the exploit payload) and a fixture's `poc.py` into the generator's workspace (see the dataset-layout decision). Whether the v3 datasets the paper scored had those files in their program dirs has not been checked.
- ~~**`library_file_reached` is always False on the Docker path**~~ — **fixed 2026-09-30** on `claude/vdyn-probes`: both halves of the container hop now carry it. No past verdict was wrong (it never gated), but any figure computed from a value recorded before that date is a constant. See [vdyn-flow](concepts/vdyn-flow.md) Observations.
- **`vexds replay` tags its per-program image `vexds-replay:<program_id>` with no `IMAGE_VERSION`** and `docker rmi -f`s it in a `finally` block, so two replay sweeps running at once delete each other's images mid-run and both produce bogus non-admissions. Branch-unique `IMAGE_VERSION` suffixes do **not** isolate this tag. Run before/after parity rounds sequentially, or version the replay tag.
- **No integration test covers the transitive fixtures** (`tests/integration/` never mentions `transitive`), which is how the fixture double-launch bug survived. See the archived `handoff/archive/2026-09-29-fixture-poc-double-launch.md`.
- Ingest backlog: the 31 old docs in `raw/v3-docs/` (PIPELINE, HANDOFF-*, NOTE-*, FINDINGS-*, LIMITATION-*, DECISION-*).
- **Committed `rq1_metrics.json` costs are 3x too high** (priced at the old $15/$75 placeholder). The source pages give the corrected figures; the files themselves are left as built.
- The version is written twice (`pyproject.toml` and `src/vexds/__init__.py`, which sets the image tags). Bump both together.
- Unverified: `docker/relabel.Dockerfile` gets `libcst` only through pyre-check's dependencies; pin it explicitly if a pyre update drops it.
- `vexds report realism` has no real-consumer apps in v4 (v3's `apps/rq4`, `apps/llamaindex`); pass `--real-dir` until a dataset ships them.
