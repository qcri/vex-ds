# Wiki index

Catalog of every wiki page. Read this first. Rules: [SCHEMA.md](SCHEMA.md). History: [log.md](log.md).

## In progress
<!-- - <page> - <agent> - <date> -->

## Sources
- [2026-11-10-direct-replay-lock-run](sources/2026-11-10-direct-replay-lock-run.md) - pyyaml direct built and replayed with the frozen lock: 14 samples, parent/VCNP/CNP replays admitted, replay image = the lock, requirements.txt byte-identical
- [2026-11-10-witness-check-99](sources/2026-11-10-witness-check-99.md) - pyyaml witnesses before and after #99 points 1+3: every not_affected witness V_spec / holds (VCNP and CNP said alert before); transitive VCNIEP/VCCA rules name the wrapper with `via`; `via` lost on the container hop and stale images found by the runs
- [2026-11-09-transitive-cleanup-rebuild](sources/2026-11-09-transitive-cleanup-rebuild.md) - the 7 transitive seeds rebuilt after #111: 6 fully admitted, banks builds again, pyjwt rejected by the fixed run (#98 gap)
- [2026-10-15-transitive-pilot-torch](sources/2026-10-15-transitive-pilot-torch.md) - third #23 pilot: two affected candidates (code reading, no PoC) through transformers 4.38-4.51 -> torch < 2.6 (live, disclosure pending), LocalAI as IMAE (transformers 4.52 guard)
- [2026-10-15-transitive-pilot-weasyprint](sources/2026-10-15-transitive-pilot-weasyprint.md) - fourth #23 pilot: fontTools XXE through WeasyPrint; 54.x reachable, 55+ drops the SVG table; SAP sample and Foodstah not_affected; the XXE needs lxml
- [2026-10-21-real-app-pyarrow-poc-audit](sources/2026-10-21-real-app-pyarrow-poc-audit.md) - a real app (Convolve) through the pipeline with a generated PoC: pyarrow reached, not admitted; a file-format CVE cannot pass the poc_client audit (F07 allow-list asked on #5)
- [2026-10-15-transitive-pilot-pyyaml](sources/2026-10-15-transitive-pilot-pyyaml.md) - second #23 pilot: no affected case; whispers 1.3.3-1.4.3 pins PyYAML 5.3.1 and only calls safe_load (a VCNIEP M), no P found in its 2020-21 window
- [2026-10-14-transitive-pilot-ply](sources/2026-10-14-transitive-pilot-ply.md) - first real one-hop transitive case (#23): peddie-hacks-2024 -> abjad -> ply's `pickle.load`, runtime-traced, VCCA; CVE-2025-56005 unreviewed, no fixed version, disputed
- [2026-09-29-mobilecybench-probes](sources/2026-09-29-mobilecybench-probes.md) - arXiv 2609.23980: executable probes (one property each, trusted state vs seeded baseline, CIAA families); inspiration for the V_dyn probe rework
- [2026-10-01-safe-alternatives-run](sources/2026-10-01-safe-alternatives-run.md) - safe alternatives from each seed's own fix (RESCUE experiment, then `--safe-alt`): most real fixes have no drop-in function

- [2026-10-26-cisa-vex-status-justifications](sources/2026-10-26-cisa-vex-status-justifications.md) - CISA's VEX Status Justifications (June 2022): the primary definitions of the five NOT AFFECTED justifications, quoted on the 10-11 decision page (#8)
- [2026-10-26-recipe-step4](sources/2026-10-26-recipe-step4.md) - recipes for the other paper seeds (#54 step 4): 5 of 6 verified but only pyyaml and banks right (wrong argument, a hidden error, a self-made input file); the refusals and `taint_param` that followed
- [2026-10-25-recipe-generation](sources/2026-10-25-recipe-generation.md) - the sink-recipe generator on Jawed's three hand-written seeds: all generated in his call forms and verified on the first attempt (prompt v5, the #56 review's check)
- [2026-10-20-sink-recipe-live](sources/2026-10-20-sink-recipe-live.md) - first live `vexds seed recipe` runs (utcp-cli, monai): call forms found, both run-3 passes later shown false
- [2026-10-05-fixed-version-check](sources/2026-10-05-fixed-version-check.md) - each paper10-direct affected sample re-run on a fixed release: PyYAML and utcp-cli still fire (they do not test their CVE), PyJWT to examine
- [2026-10-20-34-trial-rebuilds](sources/2026-10-20-34-trial-rebuilds.md) - pyyaml, utcp-cli, monai rebuilt after their #34 sink change: 0/45 at first (the PoC created the watched dir; the app cannot call an unusual sink without a recipe, #54); pyyaml admitted on PoC prompt v4, VCCA admitted, dead guard rejected by the sentinel
- [2026-10-21-vcnp-target-test](sources/2026-10-21-vcnp-target-test.md) - VCNP dummy on fq_call vs on the fix-diff function (4 seeds run, 9 read): both stop every PoC, fq_call breaks the harmless path; then fq_call renamed + app calling the new name: all 4 admitted. Also: banks parent answers 500 to every request
- [2026-09-29-paper10-harvest](sources/2026-09-29-paper10-harvest.md) - `vexds seed harvest` on the 10 paper CVEs vs their seeds: facts mostly right, c.api 3/10 exact
- [2026-09-28-real-app-triage](sources/2026-09-28-real-app-triage.md) - which py-reach real apps fit a no-synthesis build: VEX-Bench set aside (no DoS witness), kubectl's two entry points give two labels
- [2026-09-28-paper10-direct-rerun](sources/2026-09-28-paper10-direct-rerun.md) - v4 build of the 10 paper CVEs from their direct seeds: 112 samples, clean; pyjwt alias_imports disagreements
- [2026-09-27-paper10-synth-rerun](sources/2026-09-27-paper10-synth-rerun.md) - first v4 build of the 10 paper seeds with Opus 4.6 synthesis: 84 of 117 samples, causes of the gaps
- [2026-11-08-m-as-dependency-test](sources/2026-11-08-m-as-dependency-test.md) - pyyaml with M installed as a dependency: parent + VCNP/VCNIEP/VCCA admitted on app.py, M byte-identical, SBOM tools see app -> config-ingest -> pyyaml; CNP waits on #103 (#106) (draft)

## Concepts
- [mutations](concepts/mutations.md) - how each not_affected sample is made: shared rules (parent must test its CVE, mutant must still work, one label in CISA order), the order of the work, who does what, the per-seed and VCNP-technique tables (design 2026-10-12, not built)
- [mutation-cnp](concepts/mutation-cnp.md) - CNP: the library stays declared in the manifest but is uninstalled from the image; the app guards its import
- [mutation-vcnp](concepts/mutation-vcnp.md) - VCNP: the functions the fix changes (the seed's `vulnerable_functions`, else fq_call's def) become dummies in the installed library, names and app unchanged (2026-10-25); V_spec checks the library, then the app. Earlier designs (renamed dummy, fix-diff dummy, patch flow, strip) kept as history
- [mutation-examples](concepts/mutation-examples.md) - the forms on the two gate seeds (pyyaml, utcp-cli) with each mutant's diff from the 25 Oct run; IMAE not built, with what it would be (a sanitizer for utcp-cli, a rejecting check for pyyaml) and how it differs from VCCA
- [mutation-vcniep](concepts/mutation-vcniep.md) - VCNIEP: dead guard with the names bound in `else`, or a dead (never called) function; the safe-API swap is retired
- [mutation-vcca](concepts/mutation-vcca.md) - VCCA: a benign literal from a harvester LLM field `vcca_constant` (a shipped file for path sinks); the vulnerable code must still run
- [mutation-imae](concepts/mutation-imae.md) - IMAE: a check per CWE pattern, values from a harvester LLM field `imae_allowlist`; 3 of 10 seeds, none for CWE-502/1336
- [vdyn-flow](concepts/vdyn-flow.md) - how V_dyn and the PoC work today: where the PoC comes from, the Docker hop, v_dyn() step by step, the verdict, the probe registry (§6), every config that shapes it

## Entities
_none yet_

## Decisions
- [2026-11-05-poc-native-lib](decisions/2026-11-05-poc-native-lib.md) - the PoC may load the seed library's native code to build its payload; then the app must show code execution (draft)
- [2026-11-04-older-app-python](decisions/2026-11-04-older-app-python.md) - an app on Python 3.8-3.10 keeps its interpreter in the harness image; the pipeline's venv gets its own CPython 3.11 (draft)
- [2026-10-18-v2-migration](decisions/2026-10-18-v2-migration.md) - `vexds build` reads seed schema v2 through an adapter, direct seeds first, legacy format removed at the end (#46; draft, steps and owners); ply dropped from the paper set
- [2026-10-07-alignment-code-pass](decisions/2026-10-07-alignment-code-pass.md) - our side of the alignment review P1-P18 (step 8): P8 two-part `fq_call` and the CodeQL head fix so far
- [2026-10-05-schema-v2-alignment](decisions/2026-10-05-schema-v2-alignment.md) - schema v2 after the SYNTH/V_dyn rework: four files (no `poc.yaml`), `app.launch`, no canary, optional `sink_recipe`, two-part `fq_call`
- [2026-10-01-mitre-weakness-labels](decisions/2026-10-01-mitre-weakness-labels.md) - exploit labels from MITRE CWE/CAPEC (`vexds seed import-cwe`, `cwe_catalog.json`), the Weakness line in the PoC prompt (#19, PR #26)
- [2026-10-11-justification-definitions](decisions/2026-10-11-justification-definitions.md) - each VEX justification as one question with its own evidence (CISA's reading); VCNP is code absent from the installed package, CNP keeps the manifest, the safe-API swap is retired, IMAE none for `unsafe_parser`
- [2026-10-05-mutation-profiles](decisions/2026-10-05-mutation-profiles.md) - CWE -> profile -> transformer per justification, in `resources/mutation_profiles.yaml` (#16, stage 1)
- [2026-09-29-seed-harvester](decisions/2026-09-29-seed-harvester.md) - the harvester in `vexds.harvest`, schema v2 in `spec/v2.py`, both seed formats, the disclosure date
- [2026-10-01-issue-tracking](decisions/2026-10-01-issue-tracking.md) - issues on qcri/vex-ds and board 35; old-to-new issue map; conventions
- [2026-09-27-src-layout](decisions/2026-09-27-src-layout.md) - the `src/vexds` layout and single `vexds` CLI, with the v3-to-v4 path map
- [2026-09-28-dataset-layout](decisions/2026-09-28-dataset-layout.md) - built datasets laid out by program lineage (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`, `shared/`, `rejected/`); `vexds export`, `vexds migrate-layout`
- [2026-09-29-vdyn-rework](decisions/2026-09-29-vdyn-rework.md) - two-call synthesis (app then PoC), the app interface from seed + app analysis, probes as a menu with per-seed expectations, and no patched-library differential
- [2026-09-30-synth-targets](decisions/2026-09-30-synth-targets.md) - synth targets: PoC sees the whole app dir; no reference payload; prompt from structured seed fields only; declared interface; §C reworded; watched-dir region probe (fs_marker kept as supporting); effect line in probes.yaml; nested per-target provenance; golden prompt snapshots

- [2026-10-25-vcnp-vulnerable-functions](decisions/2026-10-25-vcnp-vulnerable-functions.md) - VCNP's dummies replace the functions the fix changes (`vulnerable_functions`, option (b) of #62), fq_call's def without them; a harmless request need not reach deeper dummies (agreed by Mohannad, #57)
- [2026-10-21-feature-off-expected-error](decisions/2026-10-21-feature-off-expected-error.md) - feature-off mutations (dead guard, CNP, VCNP) raise `NotImplementedError("feature disabled")`; accepted only when that line ran and every uncaught crash came from it (replaces `_UNSET`, #49)
- [2026-10-27-probe-taxonomy](decisions/2026-10-27-probe-taxonomy.md) - probe roles name the verdict they decide (`decides_both` / `decides_affected` / `decides_not_affected` / `recorded`), families name what the probe looks at (witness, control, liveness, attribution, justification, diagnostic); CIAA dropped; unknown roles refused (#77)
- [2026-10-28-synth-retry-feedback](decisions/2026-10-28-synth-retry-feedback.md) - a rejected attempt tells the next attempt at the blamed target why: fixed sentences from verdict fields + the app's own stderr/answer, never probe names or `detail`; last 3 per target; a PoC without `--benign` is rejected before verify (#80, #49 pt 4); prompt versions app 3 / poc 5 (draft)
- [2026-11-03-poc-context](decisions/2026-11-03-poc-context.md) - the PoC prompt shows the advisory text (seed `advisory.description`, `vexds seed advisory`), the installed library's source around the sink and, for a staged app, the path through its installed dependencies (build/context.py); a staged app without a PoC gets SYNTH's PoC loop with feedback in `vexds build`; poc prompt v6 (draft)
- [2026-11-04-vstat-codeql-pysa](decisions/2026-11-04-vstat-codeql-pysa.md) - V_stat runs CodeQL and Pysa (not Joern: it matches calls by short name); passes when at least one follows the label, disagreements recorded; Semgrep presence leaves V_stat (#78, draft)
- [2026-11-05-vspec-cases](decisions/2026-11-05-vspec-cases.md) - V_spec checks an affected parent by case: direct (synthesized or provided, `app.consumer`) or through M (one check: the app's files without M call the wrapper, never `fq_call`); the call matcher follows imports and skips the module's own defs (#101 review) (draft)
- [2026-11-09-v2-provided-apps](decisions/2026-11-09-v2-provided-apps.md) - a provided app (real project, direct or transitive) is a v2 seed: the adapter builds its `app:` block; its staged files live in `<seed>/app/`, paths relative to the seed folder; `app.system_deps`; no mutants yet (#109); synthesized transitive stays #111 (draft)
- [2026-11-09-transitive-seeds-no-app-block](decisions/2026-11-09-transitive-seeds-no-app-block.md) - synthetic transitive seeds have no `app:` block or lock (the build freezes today's dependencies and makes the block); the 7 paper transitive seeds are v2 with their direct seed's CVE facts; ai-prompter, ply, giskard dropped (#111) (draft)
- [2026-11-10-file-read-witness](decisions/2026-11-10-file-read-witness.md) - a third V_dyn witness, `file_read`: V_dyn plants /tmp/vexds_read/secret.txt and the app's audit hook records an `open` of it from inside the seed library (`via_lib`); no answer channel; the PoC is told the path and may not open it; pyjwt moves to it (#98) (draft)
- [2026-11-10-direct-replay-lock](decisions/2026-11-10-direct-replay-lock.md) - a direct sample keeps a freeze of its per-CVE image in `shared/requirements.lock`; replay installs it with `--no-deps` (from `_vexds_lock/`, removed from /app); requirements.txt unchanged (draft)
- [2026-11-10-witness-check](decisions/2026-11-10-witness-check.md) - a not_affected witness names the check behind its rule (V_spec, plus `component_absent` for CNP), V_stat's outcome is evidence; with `reach_via` the VCNIEP and VCCA rules name the wrapper call (#99 points 1 and 3)
## Suggestions
- [literal-vcnp-stripped-library](suggestions/literal-vcnp-stripped-library.md) - a literal `vulnerable_code_not_present` for Python (code removed from the installed library); PyYAML experiment; the paper's PyYAML sample fires on the fixed version
- [mutation-rules](suggestions/mutation-rules.md) - how each mutation is applied, what must hold after it, how it is verified, and its edge cases (handled / refused / bug / open), to agree on after the #57 review (draft, 2026-10-22)
- [real-world-labelling](suggestions/real-world-labelling.md) - how a real app's VEX label is decided: one named test per question (installed, code present, runs, attacker controls the argument, a check stops it), unknown allowed (draft, 2026-10-21)
- [vdyn-attribution-f4-f5](suggestions/vdyn-attribution-f4-f5.md) - F5: record whether the effect's primitive ran with library code on the stack; F4: blame by whether the PoC's nonce reached the library (draft, awaiting review)
- [repo-restructure](suggestions/repo-restructure.md) - the target layout proposal (superseded: implemented)
- [dataset-layout](suggestions/dataset-layout.md) - built datasets named by lineage (`synth/`, `mut-<id>/`, `<parent>.obf-<id>/`), code beside its sample.json, no duplicated build files (superseded: decided 2026-09-28)
- [vdyn-probes](suggestions/vdyn-probes.md) - V_dyn as a per-CWE probe catalogue in `resources/probes.yaml` (**phase 3 implemented and verified 2026-09-30**: parity identical on paper10-direct; full review added, every question answered; phases 4-6 held until a seed needs them)
- [poc-form](suggestions/poc-form.md) - the PoC becomes an executable `poc.py` client that builds its own payload; `PocSpec.transport` splits into `app.launch` + the script (draft, awaiting review)
- [synth-targets](suggestions/synth-targets.md) - one seed-driven synthesizer, `app` and `poc` as separate targets, prompt states the effect and never the check (draft, awaiting review)
- [transitive-discovery](suggestions/transitive-discovery.md) - finding real P -> M -> L apps: L from the harvester, M by deps.dev + code search for the sink, P by code search, SBOM from installed metadata, py-reach (draft, piloted on ply)
- [transitive-crawl](suggestions/transitive-crawl.md) - a systematic crawl for real transitive cases: advisories, lockfile graphs (app -> M -> L), taint from user input, confirmation; pilot on 20 libraries (draft)

## Open issues
- **Harvester c.api accuracy** (3/10 exact on the paper CVEs; with `--judge`, 2/10 exact but mostly the right function or class in another form). Settle what counts as a match (class vs method, alias vs full path) and re-measure; `--judge` still needs offline tests. `--resolve` runs in the Docker sandbox (#28, PR #32). See the paper10-harvest source page.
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
