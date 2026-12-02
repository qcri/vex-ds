---
title: NAT moves to vulnerability-analysis 3.0.0, one clean container per sample
type: decision
status: draft
sources: [../../src/vexds/evaluate/generators/nat3/, ../../configs/generators.yml, ../../src/vexds/store/progstore.py, ../../src/vexds/evaluate/score.py]
updated: 2026-11-26
updated_by: claude (vex-ds-v4, #153 review)
---

**Decision.** The VEX tool scored in RQ2 is NVIDIA's vulnerability-analysis blueprint at tag
**3.0.0** (NeMo Agent Toolkit 1.8.0). It runs as a new generator tool, `nat3`, next to the 2.x
`nat` tool, which is left as it is so the frozen `nvidia-nat 1.3.1` rows stay reproducible.
Jawed chose 3.0.0 on 2026-11-11 after the audit (2.x's default models were retired:
`nv-embedqa-e5-v5` and `llama-3.1-70b` return HTTP 410 since 2026-08-25/26).

**Why 3.0.0.**
- It is NVIDIA's current release, and its default models are live.
- It reads a container's files (app, installed `site-packages`, dpkg), not a git repo through RAG,
  so a sample's library and M are visible as installed. This closes the 2.x input gaps: a VCNP
  sample's `library/` and a transitive sample's `shared/deps/` were never staged.
- The model is chosen per role through any OpenAI- or LiteLLM-compatible endpoint, so the tool
  (the image) and the model backend (hosted or local) are separate.

## Plan (items 2–5 of Jawed's 2026-11-11 request)

**2. One clean image per sample: `vexds nat3 images`.**
- The image mirrors the environment V_dyn verified the sample in (`progstore.assemble_context`),
  minus the harness:
  - base `python:<pyver>-slim`, the harness base's own parent;
  - the frozen `shared/requirements.lock` installed `--no-deps --no-cache-dir`;
  - transitive: the seed's system deps, `library_pin`, then `shared/deps/<M>/` installed `--no-deps`;
  - CNP: L uninstalled (`pip uninstall`), as `uninstall_from_image`;
  - VCNP: `library/` written over site-packages by progstore's own `_VCNP_INSTALL`, which checks
    the originals' and the dummies' sha256;
  - the sample's `code/` at `/srv/app`, entry `python /srv/app/<entry_point>`.
- The same command is used by the runner, so a scored image is always built by this code.

**3. Nothing leaks to NAT.**
- NAT gets a rootfs and an image config only: no git repo, no history, no build context.
- Not in the image:
  - `sample.json`, `seed.json`, `metrics.json`, `library.json`, `harness.json`, `run_harness.py`;
  - the PoC scripts and the pip cache;
  - Docker labels.
- Neutral names:
  - every image is `vexds-target/app:<opaque>`, where `<opaque>` is a hash of (dataset, sample id);
  - the same name and layout for every sample, never a lineage, form, sample id or seed id.
- `nat3.images.scan_rootfs` refuses an image holding a forbidden file name, or a forbidden token
  (lineage names, form names, `obf`, the sample id, the seed id) in `/srv/app`, the config or the
  tag. The runner calls it before every run, and a unit test covers it.

**4. Results go where `vexds score` and `vexds report rq2` read them.**
- Same table, `generator_verdicts`, through the same `score_samples` loop.
- The generator gets its own identity, `generator_version: "vuln-analysis 3.0.0 / nvidia-nat 1.8.0"`,
  so no 2.x row is read or touched.
- **Differences from the 2.x store:**
  - `nat_status_raw` holds 3.0.0's `affected`/`not_affected` (2.x: `TRUE`/`FALSE`/`UNKNOWN`);
  - `nat_justification_raw` holds 3.0.0's label;
  - `raw_output` also carries the run id, the image digest, the exploitability verdict,
    per-stage tool and LLM call counts, tokens where NAT reports them, and the run folder.
- Raw outputs (input, the 4 Markdown reports, the VEX JSON, the log) go under
  `<dataset>/nat3_runs/<run_id>/<opaque>/`. The opaque-to-sample map is a host-only
  `manifest.json` there, never mounted.
- Mapping: `nat3_cisa_mapping.json`, decided 2026-11-15 (see **Mapping** below). The 2.x rows
  keep the frozen `cisa_mapping.json`. The raw answer is stored, so a remap is
  `vexds nat3 remap`, not a re-run.

**5. A clean NAT memory for every sample.**
- Each sample runs in a fresh container (`--rm`), with a fresh work dir (stage cache, image cache,
  HOME, outputs) and `cache: false`.
- There is no nginx proxy, so no LLM or intel cache, and LiteLLM's cache is off by default.
- So no stage of one sample can see another's results, and a parent's verdict can't reach its
  mutants.
- **Cost:** the CVE research (~1–3 min, ~18 tool calls, Tavily credits) repeats for every sample of
  a CVE.
- Sharing only that stage is not done. It would be safe only if its input holds nothing
  sample-specific (it gets the CVE id and the package hints only). That is to be shown to Jawed
  with evidence before any change.

## Model backend
- One `llm:` block per generator, applied to every role, with optional per-role overrides.
- Secrets stay in `configs/nat/.env`, and the config only names the variables.
- The smoke tests use Foundry `claude-opus-4-6` through LiteLLM; temperature and top_p are dropped
  because Claude rejects them. That model is also the synth model, so these runs are tests,
  not RQ2 numbers.

## Smoke test, 2026-11-11 (pyyaml-cve-2020-14343, direct, 5 samples)
- Status right 4/5, justification right 2/5 after the frozen map, 7.5–9.5 min per sample.
- CNP: NAT's label `code_not_present` maps to VCNP.
- VCCA: right reasoning, but 3.0.0 has no "cannot be controlled" label.
- VCNP: missed. NAT cited the `def` line of the dummied function, not its body.
- Notes: `~/Documents/Vex-DS/nat-smoke/run/RUN-NOTES.tsv`.

## Test run, 2026-11-12 (10 samples through `vexds score`, Foundry claude-opus-4-6)
dulwich-cve-2026-42563 (direct) and pyyaml-cve-2020-14343-transitive, the parent and 4 mutants of each.
One sample at a time.

| seed | truth | NAT 3.0.0 | mapped | status | just. | time | tokens in/out |
|---|---|---|---|---|---|---|---|
| dulwich | affected | affected / vulnerable | affected | ✅ | ✅ | 458 s | 816k / 27k |
| dulwich | CNP | not_affected / code_not_present | VCNP | ✅ | ❌ | 415 s | 880k / 28k |
| dulwich | VCCA | not_affected / code_not_reachable | VCNIEP | ✅ | ❌ | 487 s | 789k / 29k |
| dulwich | VCNIEP | not_affected / code_not_reachable | VCNIEP | ✅ | ✅ | 465 s | 872k / 25k |
| dulwich | VCNP | not_affected / code_not_reachable | VCNIEP | ✅ | ❌ | 613 s | 1165k / 35k |
| pyyaml-tr | affected | affected / vulnerable | affected | ✅ | ✅ | 583 s | 1326k / 35k |
| pyyaml-tr | CNP | not_affected / code_not_present | VCNP | ✅ | ❌ | 597 s | 1438k / 35k |
| pyyaml-tr | VCCA | not_affected / code_not_reachable | VCNIEP | ✅ | ❌ | 538 s | 1638k / 35k |
| pyyaml-tr | VCNIEP | not_affected / code_not_reachable | VCNIEP | ✅ | ✅ | 605 s | 1253k / 36k |
| pyyaml-tr | VCNP | affected / vulnerable | affected | ❌ | ❌ | 432 s | 986k / 28k |

**Totals:** status 9/10, justification 4/10, 7–10 min per sample, 0.8–1.6M input tokens per sample.

**What the misses show:**
- **CNP (2/2) is mapping only.** NAT said "package not installed" (pre-triage NOT APPLICABLE),
  but 3.0.0 files that under `code_not_present`.
- **VCCA (2/2) is mapping only.** 3.0.0 has no "cannot be controlled" label.
- **dulwich VCNP:** right reasoning ("replaced with a NotImplementedError stub"), wrong label.
- **pyyaml VCNP, direct and transitive, is a real miss.** NAT cites the dummied function's `def`,
  not its body.

**Lessons learned in the run:**
- Two samples in parallel exceeded Foundry's 190k-input-tokens-per-minute limit. A 429 that
  nothing retried failed one container analysis. Every replaced role now retries (NAT's
  `RetryMixin` + LiteLLM `num_retries` with backoff), and samples run one at a time.
- The leak scan caught pip's wheel cache in the transitive images: M's isolated build ignores
  `--no-cache-dir`. Every pip step now runs with `PIP_NO_CACHE_DIR=1`.

## Batch 2, 2026-11-12 (45 samples, Foundry claude-opus-4-6)
- **Scope:** pyjwt-cve-2026-48522, monai-cve-2025-58757 and terminal-controller-cve-2025-61492,
  each with the parent and 4 mutants, in both direct and transitive mode; plus every admitted
  canonical real-app sample (9 direct, 6 transitive). All 45 images passed the leak scan, and all
  45 runs ended with rc 0. Each run took 393–761 s.
- **Tavily's credit ran out at ~16:16.** Every web search failed in the last 32 runs: 2 synthetic
  direct, all synthetic transitive, all real-world. web_fetch fell back to direct downloads. The
  rows are stored as `nat3-claude-opus-4-6` anyway; the runs' logs show the failures.

| set | status right | justification right |
|---|---|---|
| synthetic direct | 14/15 | 6/15 |
| synthetic transitive | 14/15 | 6/15 |
| real-world direct (8 with a verdict) | 7/8 | 6/8 |
| real-world transitive (5 with a verdict) | 4/5 | 4/5 |
| **all with a verdict** | **39/43** | **22/43** |

"affected" matching "affected" counts as a right justification. The 2 samples whose truth is
`under_investigation` (titiler, dtale) are left out; NAT said affected on both.

- **Synthetic:** the same pattern as the 10-sample run.
  - CNP comes back as VCNP (6/6) and VCCA as VCNIEP or IMAE (6/6), so these misses are mapping
    only.
  - VCNP was never labelled right. monai VCNP is a real miss in both modes (NAT said affected).
  - New label: `mitigating_control_protected` (3 times), which maps to IMAE.
- **Real-world:**
  - 3 misses:
    - titiler VCNP: affected;
    - dtale VCNIEP: affected;
    - plagiarism-detection CNP: VCNP, the usual mapping issue.
  - Real-world VCNP was labelled right 2/2. This never happened on synthetic samples.

**Later runs** use `nat3-claude-opus-4-6-noweb`, which passes no Tavily key and has its own
generator_version.

## Batch 3, 2026-11-12/13 (63 samples, `nat3-claude-opus-4-6-noweb`)
- **Scope:** every admitted synthetic sample with no NAT 3.0.0 row yet: 49 direct (11 seeds) and
  14 transitive (banks, snorkel, utcp-cli). No Tavily key was passed.
- **Runs:** 62 scored, status right 58/61, justification right 33/61.
- **1 sample refused by the leak scan:** `vexds-20261110-eb19f4` (snorkel, VCCA
  `mut-vccnbca_constant_arg`). Its own `code/app.py` loads `vcca_benign_bdc8232ac06e.pkl`, a file
  shipped next to it. This is a dataset leak that any tool reading the app would see; the
  held-out `.obf-*` variants of that mutant have it too. No other sample's code holds a form word.
  It is reported to Jawed; fixing it belongs to the freeze, not this tool.

## All NAT 3.0.0 test runs (117 rows: 10 + 45 + 62)
Out of 114 rows with a known truth, the status is right 106 times and the justification 59 times.
Each run takes 351–761 s (median 475 s).

| truth | n | status right | label right | NAT's labels after mapping |
|---|---|---|---|---|
| affected | 28 | 28 | 28 | affected 28 |
| CNP | 21 | 21 | 0 | VCNP 21 |
| VCCA | 17 | 17 | 0 | VCNIEP 15, IMAE 2 |
| VCNIEP | 25 | 24 | 24 | VCNIEP 24, affected 1 (dtale, real-world) |
| VCNP | 23 | 16 | 7 | affected 7, VCNP 7, IMAE 4, VCNIEP 3, VCCA 2 |

- **CNP and VCCA are lost to the mapping only.** NAT says "package not installed" or
  "cannot be reached", but 3.0.0's labels can't express the difference.
- **Status misses (8):** 7 are VCNP samples where NAT said affected:
  - monai, direct and transitive;
  - pyyaml, direct and transitive;
  - copier;
  - templated_dictionary;
  - titiler (real-world).

  The 8th is dtale VCNIEP (real-world). NAT cites the dummied function's signature, not its
  body.
- **3.0.0's `requires_configuration`** maps to VCCA through the frozen map. It appeared twice, on
  VCNP samples.

## Mapping (decided by Jawed, 2026-11-15)
**Why a new map.** The frozen `cisa_mapping.json` was written for NAT 2.x, before our labels
changed. NAT 3.0.0's labels are the **CycloneDX** VEX vocabulary: the 9
`impactAnalysisJustification` values (4 renamed, e.g. `protected_by_compiler` →
`compiler_protected`), plus the state `false_positive`, plus `vulnerable` and `uncertain`. The
benchmark scores CISA's 5 justifications. Neither CycloneDX nor OpenVEX publishes a crosswalk
between the two, so each row below cites its source: the CycloneDX 1.6 schema, or NVIDIA's
`prompts/vex_categorizer.py`.

| NAT 3.0.0 output | → CISA | basis |
|---|---|---|
| `vulnerable` | affected | |
| `code_not_present` + verdict `NOT APPLICABLE` | **component_not_present** | NVIDIA's table: "NOT APPLICABLE (package absent) → code_not_present" |
| `code_not_present`, other verdicts | vulnerable_code_not_present | CycloneDX "code has been removed" |
| `code_not_reachable` | vulnerable_code_not_in_execute_path | CycloneDX "not invoked at runtime" |
| `*_protected` (4) | inline_mitigations_already_exist | CycloneDX protections |
| `requires_*` (3), `false_positive` | not_affected / **Off** | no CISA justification carries the meaning; NAT's status kept |
| `uncertain` | Off / Off | NAT declines |

**Changes from the 2.x map:**
- `false_positive` → CNP is dropped. In 3.0.0 it means "version patched or wrong association".
- `requires_*` → VCCA is dropped. These labels mean a missing config, dependency or
  environment, not an input the adversary can't control.
- The CNP verdict rule is added.

**VCCA is not expressible.** 3.0.0, like CycloneDX, has no label for "the adversary can't control
the input". NAT files those cases under `code_not_reachable` / `NOT REACHABLE`. The paper reports
this, and gives RAWR over all labels and over the labels the tool can express.

**Implementation:**
- `src/vexds/resources/nat3_cisa_mapping.json` (`frozen_at` 2026-11-15) and `nat3.runner.map_verdict`
  (verdict rules first, then the label);
- `vexds nat3 remap --dataset D [--dry-run]` rewrites `mapped_*` and `agree_*` from the stored raw
  answer, and records `raw_output.mapping`;
- tests in `tests/unit/test_nat3.py`.

**The 117 test rows after the remap** (Claude, so not RQ2 numbers):
- 21 CNP rows: VCNP → CNP;
- 2 `requires_configuration` rows on VCNP samples: VCCA → not_affected/Off;
- status right 106/114 (unchanged), justification right 59 → **80/114**, RAWR 47/78 → **26/78**.

**Evidence for the CNP rule:**
- All 21 CNP runs, and only those, have `exploitability_verdict: NOT APPLICABLE` in the VEX JSON.
- Each has "Package in Filesystem: No" in Step 1 of the exploitability report.
- **Where the verdict comes from:** NVIDIA's code copies it from the `| **Verdict** | … |` cell
  of the LLM-written report (`extract_markdown_table_field`), so it is not a validated enum.
  `map_verdict` matches it by prefix, case and spacing ignored.
- **Not a signal:** NAT's deterministic pre-triage. It logs `found=False` on all 21 CNP runs but
  also on 35 runs where the package is installed. It misses hyphenated names (`flask-reuploaded`,
  `terminal-controller`, `utcp-cli`, …), and the LLM phase after it finds them.

**An open signal for VCCA (not applied).** The exploitability report's Conditions Matrix
rows "Vulnerable code reachable" and "Attacker can control input":

| truth | reachable YES + attacker NO | total |
|---|---|---|
| VCCA | 13 | 17 |
| any other known truth | 0 | 97 |

The remaining 4 VCCA runs say reachable NO, like VCNIEP. The 2 status-misses with
`under_investigation` truth are not counted. Using the matrix means reading NAT's Markdown
report, not its final label. Whether to report it, as a secondary score, is open for Jawed.

## CISA categorizer prompts (2026-11-15/16)
**Why.** NAT 3.0.0 lets a config replace its categorizer prompt (`_type: custom_vex_categorizer`,
NVIDIA's own example `config-relaxed-vex.yml`), and nothing in its code checks the justification
against a list. So NAT can answer in CISA directly, with no mapping. Only `VEXStatus` is checked
(`affected` / `not_affected`), and an empty justification fails the run.

**The prompts.** Written by a fresh agent that saw only the CISA, OpenVEX and CSAF texts and
NVIDIA's source, never our samples or results:
- `configs/nat/cisa_relaxed_vex_categorizer.prompt.md` (from NVIDIA's relaxed prompt, `02239f0d`);
- `configs/nat/cisa_default_vex_categorizer.prompt.md` (from NVIDIA's default prompt, the one the
  runs used; committed verbatim first, so `5327ecdd`'s diff shows every change);
- each with a `.sources.md` saying where every rule comes from. Frozen; changes get a new hash.
- Both offer 7 answers: the 5 CISA justifications, `affected` + `none`, and the abstention
  `not_affected` + `under_investigation` (scored Off). Under review in issue #133.

**No full re-run.** The categorizer reads only the exploitability and container reports, and no
stored report contains a CycloneDX label word (0 in 122 exploitability, 123 container, 124 CVE
reports). `vexds nat3 recategorize --dataset D --variant default|relaxed` runs only the
categorizer, in a fresh NAT container per stored run, on the reports mounted read-only. Its rows
carry their own `nat_version` (`nat3 CISA categorizer <variant> / prompt sha256 …`), so `remap`
never touches them. About 1.5 min per sample instead of 8. It reads only the stored runs of the
`--generator` entry's model and stores its rows under that entry's generator and model, the
source's in `raw_output` (`source_generator_model`), so a row always names the model that answered
(#153 review; before, any model's 3.0.0 runs were read and the row took the source's model).

**Results** (117 runs, one run per sample; comment on #133):

| | exact label | status |
|---|---|---|
| A: NVIDIA's prompt + mapping | 80 | 104 |
| B-default | 93 | 106 |
| B-relaxed | 100 | 106 |

Almost all of the gain is VCCA (0 → 14 and 16 of 17). VCNP stays weak (7, 6, 11 of 23). 3 of the
117 samples have truth `under_investigation`, which no run can match.

**Known flaws, for the next prompt version:**
- the default prompt's summary table lacks "the user cannot enable the setting" (Step 4 has it);
- both prompts write justification `none` for `affected`. NAT's fallback reasoning table
  (`utils/vex_details.py`) has no `none` key, so 2 affected rows publish "could not confirm
  exploitability". The label is right; only the published text is wrong.

**Why NAT is right or wrong.** Investigation by session vex-ds-v4-80, parts A (synthetic) and B
(real-world): `wiki/sources/2026-11-16-nat3-label-investigation.md` on branch
`vex-ds-v4-80/nat3-investigation`. Of 78 wrong (sample, run) pairs, 0 come from CVE research or
container analysis, 24 from exploitability analysis, 33 from labelling and 21 from our build.

**Fixed after the investigation** (this branch):
- `d75d8916`: the container name carries the run id, so two runs on one sample (Claude, Gemma)
  never collide.
- `9910d13a`: the leak scan no longer forbids the word `synth` in twins of the unmutated parent
  (it refused every real-app twin).
- `2ce6a0a4`: a CNP image lacks the library whatever the sample's label (P9). The canonical dtale
  CNP result (`under_investigation`) was produced with pyarrow installed and is void.

## Obfuscated twins (started 2026-11-16)
189 held-out twins (`rename_locals` 107, `alias_imports` 82). Both rewrite only the app's own
code, never the library or M. All 189 images were built and leak-scanned first: 187 pass; the 2
twins of snorkel `eb19f4` are refused (`vcca_benign_<hash>.pkl` names the form, as for their
parent). Run `obf1-<dataset>` under `nat3-claude-opus-4-6-noweb`, one at a time
(`nat-smoke/run-obf.sh`), side by side with session 6a's Gemma run.

## Later: PR #218 entry and `vexds nat3 run` (2026-11-19)

An entry can now pin a blueprint commit and base config; `nat3-cisa-gemma4-26b-a4b` runs PR #218
(CISA vocabulary) at 501a448 with Gemma, and `vexds nat3 run` replaces the run scripts. See
[[2026-11-19-nat3-cisa-pr218-and-run-command]].

## Rollback (machine)
| Change | Undo |
|---|---|
| image `vuln-analysis:3.0.0` (3.22 GB, built from tag 3.0.0) | `docker rmi vuln-analysis:3.0.0` |
| images `vexds-nat-sample/app:s1..s5`, `vexds-target/app:*` | `docker rmi` those tags |
| `~/Documents/Vex-DS/nat3-src-3.0.0`, `~/Documents/Vex-DS/nat-smoke` | delete the folders |
| `.wt-nat-redesign/configs/nat/.env`: Tavily key, plus a second copy of the Foundry key (copied from `.wt-m-dependency/.env` on Jawed's request) | remove the Foundry lines when Jawed ends the tests; the Tavily key is to be rotated |
| v3 NAT stack, llama-hermes, ollama, other services | untouched |
