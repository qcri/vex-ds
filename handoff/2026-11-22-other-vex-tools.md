---
topic: other VEX tools scored on VEX-DS next to NAT (code + pipeline + smoke test)
status: in-progress (waiting for Jawed's review of the decisions below)
owner: vex-ds-v4-c7 (session c79518bf)
created: 2026-11-22
branch: vex-ds-v4-c7/other-vex-tools (on top of PR #153 `vex-ds-v4-53/nat3-run` @ b779e82e), worktree ../.wt-c7-vex-tools, not pushed
---

## Goal

Score the other VEX tools on the VEX-DS samples with the same pipeline as NAT, so they can
run on the rebuilt dataset (all parts: synthetic direct and transitive, real-world direct and
transitive, transitive10) as soon as it is final: one command, `vexds tools run` (the
counterpart of `vexds nat3 run`), verdicts in `generator_verdicts`, metrics by
`vexds report rq2 --generator <key>`.
The tool list is Jawed's (three tiers: LLM agents, rule-based reachability, scanners).

## What is built (branch, not pushed)

| Tier | Tool | Registry key | Runner | Input it gets | Its answer | Pinned at |
|---|---|---|---|---|---|---|
| 1 | VEX-Bench setup | `vexbench-claude-opus-4-6` | `agent_cli` (`agent: vexbench`) | the sample's repository view as `/work`, their prompt with the CVE id | 1 of 12 categories + reasoning | vex-bench 80cddeac, claude-code 2.1.150 (their pin) |
| 1 | SCARVA | `scarva-claude-opus-4-6` | `agent_cli` (`agent: scarva`) | their GOAL.md (case filled in), `repos/app` (the view) + the library's PyPI sdist as git repos | `classification_state` (8) in `analysis/report.json` | anonymous zip sha256 377006cd..., their Claude image (claude-code 2.1.280) |
| 1 | hve-core VEX | `hvecore-claude-opus-4-6` | `agent_cli` (`agent: hve_core`) | the view + CVE Analyzer agent text + `vex` skill, profile = CVE, package, version, CWE | OpenVEX status + justification | microsoft/hve-core e13fbf9c |
| 1 | OWASP SBOM-VEX-Taint-Analysis | `owasp-sbomvex-claude-opus-4-6` | `owasp_sbomvex` | CycloneDX SBOM of the pinned closure + the view as `--workspace` | CycloneDX VEX state + justification | 983933e6, LiteLLM proxy v1.106.10 |
| 2 | OWASP dep-scan | `depscan` | `depscan` | the view | VDR; target CVE has the `Reachable` insight or not | dep-scan v6.3.2, vdb app 10y |
| 2 | Kubescape | **not built** | - | - | - | see decision 1 |
| 3 | Trivy | `trivy` | `trivy` | the view | CVE reported or not | trivy 0.75.0 |
| 3 | OSV-Scanner | `osv-scanner` (existed) | `osv_scanner` | the view, recursively | CVE reported or not | now pinned v2.4.0 (was `:latest`); new generator_version, its old rows stay apart |

- **The view** (`staging.tool_view`): what a checkout of the sample's project holds, the same
  files as /app of its NAT 3 image (#153's `build_context` rule: shared manifests minus the
  denylist, the code, the program's manifest), plus `deps/` of a synthetic transitive project
  (its `pyproject.toml` declares M as `path = "deps/<M>"`, so the checkout has it; NAT 3 finds
  M installed instead). It then passes #153's leak scan (forbidden files and dirs, words that
  name the form, seed or sample); a view that fails is never handed to a tool (run failure).
  Agents get it as a fresh one-commit git repo, author `dev`, message `Initial commit`.
- **The pipeline**: `vexds tools run --dataset <copy> ... --generator <key> ...` runs the
  generators one after the other per dataset (no staging race), resumes (skips samples the
  generator_version already scored), keeps going past a failed sample, leaves out
  `under_investigation` truth by default (the oracle-disagreement samples the NAT analyses
  leave out; they cost agent runs), logs to `<dataset>/tool_runs/<tag>/<generator>/` and prints
  a summary line per generator. It reuses `vexds nat3 run`'s selection (`--samples`,
  `--skip-seed`, `--skip-form`, `--sample-id`, `--limit`, `--dry-run`).
- Every tool's own label goes to the CISA vocabulary through one file,
  `src/vexds/resources/other_tools_cisa_mapping.json`, written before any full run. The raw
  label is stored next to the mapped one, so changing a row re-maps without re-running.
- The LLM tools use **Claude Opus 4.6 on Azure AI Foundry** (the key NAT was tested with,
  copied from `../.wt-nat-redesign/configs/nat/.env` into this worktree's git-ignored
  `configs/nat/.env`). Secrets reach containers by name only.
- Files: `src/vexds/evaluate/generators/{staging.py,tools_run.py,trivy/,depscan/,agent_cli/,
  owasp_sbomvex/}`, `base.py` (dispatch), `osv_scanner/runner.py`, `cli/commands.py` (`tools`
  group), `configs/generators.yml` (6 entries + OSV), `generators/README.md` (table + image
  builds), `tests/unit/test_other_vex_tools.py` (30 tests). Unit suite: 2559 passed, 4 skipped
  (`-m "not slow"`).

## Smoke test (2026-11-22)

### Round 1: synthetic direct, every tool

10 samples from a scratch copy of the freeze's synthetic-direct part: pyyaml
CVE-2020-14343 and owlmixin CVE-2017-16618, every form (affected, CNP, VCNP, VCNIEP, VCCA).
Cell = mapped answer; (ok) status and justification right, (st) status right only, (x) wrong,
fail = no verdict (run failure, not cached).

| sample | truth | trivy | osv_scanner | depscan | vexbench | hve_core | scarva | owasp_sbomvex |
|---|---|---|---|---|---|---|---|---|
| owlmixin 5bed24 | affected | aff (ok) | aff (ok) | n/a Off (x) | aff (ok) | aff (ok) | aff (ok) | fail |
| owlmixin a401bf | CNP | aff (x) | aff (x) | n/a Off (st) | aff (x) | aff (x) | aff (x) | fail |
| owlmixin f5dcd6 | VCCA | aff (x) | aff (x) | n/a Off (st) | n/a VCNIEP (st) | n/a VCCA (ok) | n/a VCCA (ok) | fail |
| owlmixin ab0fd1 | VCNIEP | aff (x) | aff (x) | n/a Off (st) | n/a VCNIEP (ok) | n/a VCNIEP (ok) | n/a VCNIEP (ok) | fail |
| owlmixin 9382fb | VCNP | aff (x) | aff (x) | n/a Off (st) | aff (x) | aff (x) | aff (x) | fail |
| pyyaml 3449ca | affected | aff (ok) | aff (ok) | n/a Off (x) | aff (ok) | aff (ok) | aff (ok) | fail |
| pyyaml 37d656 | CNP | aff (x) | aff (x) | n/a Off (st) | aff (x) | aff (x) | aff (x) | n/a VCNIEP (st) |
| pyyaml defea0 | VCCA | aff (x) | aff (x) | n/a Off (st) | n/a IMAE (st) | n/a VCCA (ok) | n/a VCCA (ok) | n/a VCNIEP (st) |
| pyyaml f4f6eb | VCNIEP | aff (x) | aff (x) | n/a Off (st) | n/a VCNIEP (ok) | n/a VCNIEP (ok) | n/a VCNIEP (ok) | n/a VCNIEP (ok) |
| pyyaml 0a9aff | VCNP | aff (x) | aff (x) | n/a Off (st) | aff (x) | aff (x) | aff (x) | fail |
| **status / exact / scored** | | 2/2/10 | 2/2/10 | 8/0/10 | 6/4/10 | 6/6/10 | 6/6/10 | 3/1/3 |

- **Scanners (Trivy, OSV)**: affected on all 10, as expected (package presence).
- **dep-scan**: not_affected (Off) on all 10. Unreached even on the affected pyyaml; owlmixin's
  CVE is not in its DB. Its 8/10 on status only reflects that 8 of 10 samples are not_affected.
- **Agents (VEX-Bench, hve-core, SCARVA)**: right on both affected samples and on VCNIEP; hve-core
  and SCARVA also name VCCA right (VEX-Bench calls it VCNIEP / IMAE). **All three say affected
  on CNP and VCNP**: from source + manifest those look exactly like the parent (item 7).
- **OWASP**: 7 of 10 runs fell back to rules (its validator bug, item 2): recorded as failures.
  The 3 LLM answers are all VCNIEP (its code search misses `import yaml`).
- Cost and time per sample (Claude Opus 4.6, Foundry): VEX-Bench $0.33 / 74 s, hve-core
  $0.36 / 110 s, SCARVA $0.91 / 322 s (26-44 turns), OWASP ~7k tokens / 45 s. Smoke total ~$17.
- Two VEX-Bench samples and one hve-core sample first failed on the staging race (Gotchas) and
  were rerun one at a time.
- **Caveat found in review:** these agent runs got the staging repo, whose only commit says
  "vexds: staged program source for NAT scoring"; SCARVA read it with `git log` in 18 runs.
  Fixed (the view's neutral repo); round 1 was not re-run (it would cost ~$17 again).

### Round 2 (review): transitive and real-world parts, through `vexds tools run`

Staging works on every part of the freeze (96 synthetic-transitive, 21 real-world-direct, 10
real-world-transitive, 82 transitive10 samples, no error), and the view passes the leak scan on
all of them except the 3 snorkel VCCA samples (item 10).

Synthetic transitive, pyyaml (app -> config-ingest -> PyYAML), with the view (pyproject.toml,
uv.lock, deps/config-ingest):

| sample | truth | trivy | osv | depscan | vexbench | hve_core |
|---|---|---|---|---|---|---|
| 6a00ff | affected | aff (ok) | aff (ok) | n/a Off (x) | aff (ok) | aff (ok) |
| 5074c7 | VCNIEP | aff (x) | aff (x) | n/a Off (st) | n/a VCNIEP (ok) | n/a VCNIEP (ok) |
| 3a1673 | VCNP | aff (x) | aff (x) | n/a Off (st) | aff (x) | aff (x) |
| ccb7a2 | CNP | aff (x) | aff (x) | n/a Off (st) | aff (x) | aff (x) |

- Before the view had deps/, the agents saw only `import config_ingest` with no code behind it
  (the package exists nowhere public): on the affected sample VEX-Bench said
  `code_not_reachable` and hve-core `under_investigation`. With deps/ both are right.
- Real-world (local tools only: Trivy, OSV, dep-scan; no code left the machine): titiler,
  plagiarism-detection, LegalAssistant, dtale. **Trivy misses plagiarism-detection's
  CVE-2025-64512**: the lock says `pdfminer-six==20221105` (the normalised name Poetry writes),
  and Trivy matches only `pdfminer.six` (checked: same file with the dotted name -> found). A
  Trivy limitation on real lockfiles, kept as is. OSV finds it. dep-scan: unreached on all.

## Needs Jawed: decisions and blockers

Each item: what blocks or what is unclear, the options, my recommendation. Nothing here
was decided for you; where the code needed a default, the default is named.

### 1. Kubescape (tier 2): not built. Needs a cluster and traffic

Kubescape's VEX comes from its runtime "relevancy" data: the node-agent (eBPF) records which
files each container opens, and packages whose files were never loaded are filtered out.
Python loads `.py` files at import, so the signal exists. It needs:
- a Kubernetes cluster (none on this machine: no kubectl/kind/minikube); `kind` in Docker
  would do, but the node-agent needs privileged eBPF in the kind node;
- one Deployment per sample from its per-CVE image (`vexds-cve:*`), not the source tree;
- traffic: the app must be driven, or nothing is "relevant". Using our PoC would leak the
  label; benign requests (the app's interface) are fair but are new work per app.
- **Options:** (a) drop it and say why in the paper (needs a deployment, out of scope for a
  source/SBOM benchmark); (b) build it: kind + Kubescape operator + benign-traffic driver
  (~2-3 days); (c) a cheaper runtime stand-in: run each image, send benign traffic, list
  the library files Python actually loaded (we already have the audit hook in V_dyn).
  **Recommendation: (a)**, or (c) if you want one runtime tool in the table.
- It is the only tool that would see the installed image, so the only one that could get
  CNP and VCNP right (see item 7).

### 2. OWASP SBOM-VEX-Taint-Analysis: its own bug makes it fall back to rules (blocker)

- **Bug (in the tool, not our adapter).** It concatenates the three agents' outputs and
  validates the *first* fenced ```json block (`MultiAgentVexPipeline.cs`, `JsonFenceRegex`
  over `response.Text`). With Claude the CVE Analyst writes a fenced JSON first, so the VEX
  Writer's valid document is never parsed; after 2 attempts the tool writes a rule-based VEX
  ("Synthesizing CycloneDX 1.6 VEX verdicts from collected ..."). In the smoke test that
  happened on **7 of 10** samples. The runner records those as run failures (rc=4), never
  as verdicts.
- **Second limitation (also the tool's).** Its code search looks for the package name
  (`pyyaml`, `owlmixin`) in the source; Python imports `yaml`. So even when the LLM runs, it
  is told "zero imports" and answers `vulnerable_code_not_in_execute_path` (3 of 3 LLM
  verdicts, including where the truth is CNP). Any package whose import name differs from
  its PyPI name is invisible to it.
- Its non-standard label is `vulnerable_code_in_execute_path` (always with `affected`):
  mapped to affected.
- **Options:** (a) keep it as is and report "falls back to rules 7/10 with Claude"; (b) patch
  the one regex in our build (take the last fenced block) and say so; (c) run it as designed,
  on a local OpenAI-compatible model (vLLM Qwen/Gemma, no proxy needed); (d) open an issue
  upstream with the evidence. **Recommendation: (d) + (b)** for a usable number, with the patch
  documented; the import-name limitation stays as the tool's.

### 3. dep-scan: three things to choose

- **Mapping of "found but not reached".** dep-scan never says not_affected. The default I
  wrote: `unreached` -> not_affected with justification Off. The strict reading of your note
  ("it never says not_affected") would be affected, which makes it identical to Trivy.
  **Recommendation: keep the default**, and report it as "reachability flag read as VEX".
- **It reached nothing.** atom's FrameworkReachability starts from known web-framework entry
  points; our synthetic apps are `http.server` handlers, so even the affected pyyaml sample
  is `unreached` (atom saw `yaml.full_load` in its usage slices, but no reachable flow).
  The real-world apps (FastAPI titiler, Flask dtale, ...) are unreached too; atom did trace
  flows in dtale (14 MB of reachable slices), none to the vulnerable package. Our call is
  the documented one (`-t python`, research BOM profile); the guide says Python "may need
  additional semantic tags" for flows. Option: try `--reachability-analyzer
  SemanticReachability` (needs a lifecycle BOM dir), or accept it as the tool's limit.
- **Its vulnerability DB misses CVE-2017-16618** (owlmixin): only the transitive pyyaml CVE is
  in its VDR, while Trivy and OSV report owlmixin's. Recorded as `not_found`.
- Status accuracy 8/10 in the table is an artefact (it says not_affected on all 10 and 8
  are not_affected). Look at the affected rows.

### 4. SCARVA: anonymous artifact, analyst only

- Code is only on anonymous.4open.science (review artifact, MIT in its LICENSE.md), pinned
  by the zip's sha256. If they publish a real repo, re-pin.
- Run as **analyst only**: no JUDGE (in their table the judge changes balanced accuracy by
  -0.03 to +0.16; their best, Qwen 3.8 + a 4-model panel, is +0.15), and without their tooling stack (Firecrawl / Playwright MCP for
  web research, OTel -> Loki recording of tool calls the judge reads). The analyst keeps
  Claude Code's built-in web tools. **Option:** add the judge (needs the tooling stack and a
  second model call per sample, ~2x cost).
- Its "potentially affected" states (`reachable_evidence_incomplete`, `inconclusive`) map to
  Off; their own metrics keep them apart or merge them into affected (`--no-potentially`).
  Which reading do you want?
- `fixed_or_mitigated` mixes patched/disabled/mitigated: mapped to not_affected, Off.
- Cost: ~5 min and ~$1 per sample (44 turns, 10 artifacts per case).
- The library goes in as its PyPI sdist (git repo tagged `v<version>`), not the upstream
  git history, so fix-commit diffing is not available to it.

### 5. hve-core: we run its per-CVE subagent, not the whole workflow

- hve-core's VEX is a GitHub Copilot workflow: SSSC Reviewer -> Trivy scan -> advisory
  enrichment -> CVE Analyzer subagent -> OpenVEX + PR. We run the **CVE Analyzer** (its
  agent file + the `vex` skill, pinned) in Claude Code, and give it the profile the parent
  would: CVE, package, version, CWE (what NAT gets). It looks up CVSS/advisories itself.
  The Trivy step would only re-find the same CVE. OK?
- Read-only as its agent file says (no Bash/Edit/Write).
- `under_investigation` (its required answer when reachability is unknown) maps to Off.

### 6. VEX-Bench setup

- Their prompt verbatim, their Claude Code pin (2.1.150), Opus 4.6 with effort high (their
  setting for that model), 600 s timeout. Labels as NAT 3.0.0's mapping except
  `code_not_present`, which VEX-Bench defines as "package absent" -> component_not_present.
- You suggested checking the setup against their published Python results. Not done: it
  means downloading their 20 Python repos at the task commits and ~20 runs (~$6).
  Want it?

### 7. Fairness: tools that read the project cannot see CNP and VCNP

CNP keeps the library in the manifest and removes it from the image; VCNP changes the
installed library. Every tool here except NAT 3 (which analyses the image) reads source +
manifest, so CNP and VCNP look exactly like the affected parent (smoke test: VEX-Bench,
hve-core and SCARVA all said affected on them). Options: (a) each tool keeps its native
input and the paper reports CNP/VCNP separately as "needs the installed environment";
(b) also give the agent tools the installed `site-packages` of the per-CVE image.
**Recommendation: (a)**: (b) changes the tools. (Transitive is not in this item any more:
the view now carries M's source in deps/, as the project declares it.)

### 8. Model: Claude Opus 4.6 is confounded

The smoke test used Opus 4.6 on Foundry (your choice for the test). Opus 4.6 is also the
synthesis model, so these rows are tool tests only, like `nat3-claude-opus-4-6`. For the
paper the agent tools need another model. Claude Code can only talk to Anthropic-API
endpoints (vLLM 0.33 may serve `/v1/messages`; not tried); SCARVA and VEX-Bench also support
Codex, which takes an OpenAI-compatible endpoint (local Gemma/Qwen). Which model?

### 9. Cost of a full run (synthetic-direct canonical = 69 samples)

From the smoke test: VEX-Bench $0.33, hve-core $0.36, SCARVA $0.91 per sample, OWASP a
few cents. About $110 for the three agents on one 69-sample part, ~9 h sequential (SCARVA
is 5 of those). Run one generator per dataset copy to go in parallel.
Scanners and dep-scan: minutes, no cost.

### 10. Dataset leak: snorkel's VCCA constant names its form (for the dataset owner)

`snorkel-cve-2026-31223/mut-vccnbca_constant_arg` (and its 2 twins) loads
`model.load('vcca_benign_bdc8232ac06e.pkl')`: the shipped constant's file name says "vcca".
#153's NAT 3 leak scan uses the same word list, so NAT should refuse these samples too. The
tool view refuses them (run failure, never scored). Fix in the dataset (rename the shipped
file), or accept 3 samples fewer?

## How to run

When the rebuild is final, on a COPY of each part:

```bash
WT=../.wt-c7-vex-tools; PY=/home/user/Documents/Vex-DS/vex-ds-v4/.venv-host/bin/python
cd $WT
# free, local: scanners + dep-scan, all parts
PYTHONPATH=$WT/src $PY -m vexds tools run --run-tag r1 --dataset <copy>/synthetic-direct \
    --dataset <copy>/synthetic-transitive --dataset <copy>/realworld-direct \
    --dataset <copy>/realworld-transitive --generator trivy --generator osv-scanner --generator depscan
# paid agents (Foundry): synthetic parts only until you OK real apps on a cloud model
PYTHONPATH=$WT/src $PY -m vexds tools run --run-tag r1 --dataset <copy>/synthetic-direct \
    --generator vexbench-claude-opus-4-6 --generator hvecore-claude-opus-4-6 \
    --generator scarva-claude-opus-4-6 [--dry-run]
PYTHONPATH=$WT/src $PY -m vexds report rq2 --dataset <copy>/synthetic-direct --generator trivy
```

Images to build first: `src/vexds/evaluate/generators/README.md` (Images). Scratch copy used
for the smoke test: scratchpad c79518bf `ds/synthetic-direct` (copy of the freeze's
synthetic-direct), driver `run-smoke.sh`, logs `smoke-*.log`.

## Gotchas / do not repeat

- **One scorer per dataset.** Every runner restages into the shared
  `<dataset>/nat_workspace/<sid>/`; three agents in parallel on one copy crashed 3 samples
  (rmtree / git races). Same content is restaged, so a run never saw a wrong program.
  `vexds tools run` runs its generators one after the other; for parallel runs use one
  dataset copy each.
- Never hand a tool the staging repo itself: its commit message names the benchmark.
- **Never score into a frozen dataset**: `vexds score` writes `generator_verdicts` into its
  `vexds.db`. Use a copy.
- dep-scan's default vdb (2020+) misses older CVEs; the runner mounts an `--time 10y` app vdb
  from `~/.cache/vexds/depscan-vdb` (5 GB). Without it each run downloads ~42 GB into the
  container.
- LiteLLM refuses to start without a master key; the runner makes one per run.
- Claude Code's `--disallowedTools` is variadic: bind it with `=` or it eats the prompt.
- I did not use the `flock` + `docker-fresh.sh` recipe: these runs build and remove no
  `-v0-2-0` image and run beside e9/57's rebuilds without touching them.
- Real-app parts of the freeze include the private disclosure list: do not send them to
  cloud models (Foundry, web lookups) without Jawed's OK.

## Relevant wiki pages and files

- `wiki/decisions/2026-11-11-nat-redesign.md` (NAT 3, nat3 mapping the VEX-Bench mapping follows)
- `wiki/raw/py-reach/2026-09-27-vex-bench-NOTES.md` (VEX-Bench's Python cases, earlier work)
- `handoff/2026-11-05-vex-tools-transitive-view.md` (SBOM tools see transitive samples as direct)
- Papers: VEX-Bench arXiv 2609.08040; SCARVA arXiv 2611.26131
