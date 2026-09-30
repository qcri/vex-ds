---
title: V_dyn probes - a per-CWE probe catalogue instead of one marker file
type: suggestion
status: draft
sources: [../concepts/vdyn-flow.md, ../sources/2026-09-29-mobilecybench-probes.md, ../../src/vexds/verify/dyn.py, ../../src/vexds/spec/models.py, ../../src/vexds/resources/xi_cwe.yaml]
updated: 2026-09-29
updated_by: claude
---

**Idea.** Replace V_dyn's single hard-coded observable (does `side_effect_path` exist) with a
**catalogue of named probes** in a data file. Each probe checks one security property, has a
CIAA family, and is selected for a seed by its CWE. Inspired by [[2026-09-29-mobilecybench-probes]].
Nothing is implemented. This page is for review before any code: see "Questions for the
reviewer" at the end. How V_dyn works today: [[vdyn-flow]].

## Problems with V_dyn today

| Problem | Where |
|---|---|
| One observable for every CWE: a file exists. The SSRF canary also reduces to a file. | `verify/dyn.py` steps (4), (10) |
| Adding a witness kind means editing `dyn.py` and the `VDynSpec` model. | `spec/models.py::VDynSpec.witness` |
| The seed's CWE plays no part in what is checked. | `v_dyn()` never reads `seed.cve.cwe` |
| The marker path is repeated in 4 places (v_dyn spec, synth contract, prompt text, canonical payload). | [[vdyn-flow]] §1 |
| The paper rejects "marker files" as sole proof. Ours is a marker the PoC writes. | source page, "Not accepted as proof" |
| No record of *which* property broke; only pass/fail. | `VDynResult` |
| No measure of false triggers (a probe firing with no exploit). | - |

## Proposed design

### A. Probe catalogue (data)

New file `src/vexds/resources/probes.yaml`, beside `xi_cwe.yaml` and `cwe_categories.yaml`
(all three define the oracle, so they ship with the package). Sketch:

```yaml
version: 1
probes:
  fs_marker:        {family: integrity,       observes: filesystem, check: file_exists}
  exec_nonce:       {family: integrity,       observes: filesystem, check: file_contains_nonce}
  audit_subprocess: {family: integrity,       observes: process,    check: audit_event,
                     params: {events: [subprocess.Popen, os.system, os.exec, os.posix_spawn]}}
  audit_exec:       {family: integrity,       observes: process,    check: audit_event, params: {events: [exec, compile]}}
  audit_unpickle:   {family: integrity,       observes: process,    check: audit_event, params: {events: [pickle.find_class]}}
  ssrf_canary_hit:  {family: access_control,  observes: network,    check: canary_http_hit}
  secret_leak:      {family: confidentiality, observes: response,   check: planted_secret_in_output, setup: plant_secret}
  record_modified:  {family: integrity,       observes: filesystem, check: hash_changed,           setup: plant_record}
generic: [runnable, library_reach]         # evaluated for every seed
cwe_profiles:
  CWE-78:  {required: [fs_marker], supporting: [audit_subprocess]}
  CWE-77:  {inherit: CWE-78}
  CWE-94:  {required: [fs_marker], supporting: [audit_exec]}
  CWE-502: {required: [fs_marker], supporting: [audit_unpickle]}
  CWE-918: {required: [ssrf_canary_hit]}
  CWE-22:  {required: [secret_leak]}        # future seeds
  CWE-89:  {required: [record_modified]}    # future seeds
  CWE-20:  {defer_to_sibling: true}         # generic CWE: use the other CWE on the seed
```

- `check` names a Python class. `setup` is the analogue of the paper's hydration script:
  it plants state before launch.
- The `audit_*` probes use CPython audit hooks (`sys.addaudithook`, which cannot be removed
  once installed) inside our coverage runner. The event log is written by the runner, not by
  the payload.
- A seed may override its profile: `verification.v_dyn.probes: {required: [...], supporting: [...]}`.

### B. Code

New package `src/vexds/verify/probes/`:

| File | Content |
|---|---|
| `base.py` | `Probe` interface: `prepare(ctx)` (setup + baseline), `runner_env(ctx)`, `check(ctx) -> ProbeResult(name, family, triggered, evidence)` |
| `registry.py` | load `probes.yaml`, resolve a seed's CWEs (+ override) to a probe list |
| `fs.py` | `fs_marker`, `exec_nonce`, `record_modified` |
| `net.py` | `ssrf_canary_hit` (the canary moves here from `dyn.py`) |
| `audit.py` | the `audit_*` probes; the runner-side hook is added to `_COVERAGE_RUNNER` behind an env var |

`dyn.py` keeps launch, deliver and teardown ([[vdyn-flow]] §3 steps 5-9) and becomes:
resolve probes, prepare, launch, deliver, teardown, check all, decide. `VDynResult` gains
`probes: list[ProbeResult]`.

### C. Verdict

- **affected**: every *required* probe triggers, plus the library-reach rule as today.
- **not_affected**: runnable, and no *required* probe triggers. *Supporting* probes are
  recorded only. Reason: a correct mutant can still fire them. A
  `vulnerable_code_cannot_be_controlled_by_adversary` mutant (constant argument) still calls
  `subprocess` / `os.system`, so `audit_subprocess` fires on a correct not_affected program.

### D. Backward compatibility

- Seed fields stay. `witness: filesystem` → `fs_marker`, `witness: ssrf_canary` → `ssrf_canary_hit`.
- With only required probes deciding, existing seeds must give identical admissions. Check:
  rebuild or `vexds replay` `paper10-direct`, compare with `vexds report` (paper numbers must
  come from `vexds`).

### E. CLI

- `vexds probes list`: the catalogue and CWE profiles.
- `vexds probes baseline <dataset>`: replay affected programs with an **empty** PoC and
  report every probe that triggers (the paper's no-agent baseline; target 0).

## Phases

1. Handoff and branch `claude/vdyn-probes` (worktree).
2. Decision page `wiki/decisions/<date>-vdyn-probes.md` (AGENTS.md requires one before moving code).
3. Refactor only: probes package, YAML, `fs_marker`, `ssrf_canary_hit`. Identical behaviour.
   Unit tests, then `make test-slow` on fresh images.
4. Add `audit_*` (supporting), `secret_leak`, `record_modified`, `vexds probes`.
5. Parity run on `paper10-direct`; use audit output to diagnose the pyjwt `alias_imports` and ply failures.
6. Later: per-probe columns in `vexds.db` / `progstore` verdict JSON; a per-run nonce.

## Known risks and gaps (found while drafting)

- **Response-reading probes need new plumbing.** V_dyn discards the HTTP response (step 7b)
  and does not capture fixture `poc.py` stdout. `secret_leak` needs the response body.
- **Audit hooks see only the Python process.** `os.system("touch x")` fires `os.system` in
  the app, but whatever the spawned shell does is invisible to the hook.
- **Fixture `poc.py` starts a second `app.py`** outside the runner (see [[vdyn-flow]],
  Observations). If the exploit ever landed in that copy, runner-side probes (audit,
  coverage) would miss it while the marker still appeared.
- **Nonce touches synthesis.** A nonce must reach the PoC. For B1 it changes the synth
  contract; stored PoCs (`shared/poc.txt`) have none, so replays of old datasets need a
  compat path. The fixtures already write a fixed `VEXDS_HIT`, which V_dyn ignores.
- **`setup` probes change the sandbox before launch.** Planting files in `/tmp` must not
  change the behaviour being tested (for example an app that lists `/tmp`).
- **Per-probe DB columns touch `store/progstore.py` and `store/db.py`**, which other work
  edits; keep phase 6 separate.

## Questions for the reviewer

Reason about these before implementation starts. Record answers on this page under a
"Review" section (disagreement: a "Disputed" section, per SCHEMA.md).

1. **Threat model.** In VEX-DS the PoC is ours; the untrusted parts are the synthesized app
   and the mutants. Is a PoC-written marker then acceptable evidence, or does the paper's
   rule still apply? What exactly can a synthesized app do to fake `fs_marker`, and which
   probe would catch it?
2. **Required vs supporting.** Should any audit probe be *required* for affected samples
   (for example `audit_unpickle` for CWE-502), given that it would change current admissions?
   Which mutant types (VCNP, VCNIEP, VCCNBCA, IMAE, CNP) would falsely fire each audit probe
   on a not_affected program?
3. **Profile key.** Is CWE the right key, or should profiles hang off `category`
   (`taint_style` / `deserialization`) or `cve.exploit.kind`? The seeds carry CWE-20 next to
   CWE-502, so CWE alone is ambiguous.
4. **Where the file lives.** `src/vexds/resources/probes.yaml` (oracle definition, versioned
   with the code) vs `configs/probes.yml` (run settings). Can a dataset override it, and is
   the resolved probe set recorded in `sample.json` provenance so a sample stays re-auditable?
5. **Patch-differential.** The paper's patched-build replay equals our affected vs
   not_affected pair. Should V_dyn also run the PoC against the *fixed* library pin
   (`app.library_pin` flip) as an extra attribution check?
6. **Baseline.** Is "replay with an empty PoC" the right no-exploit baseline, or should it
   be a benign request (fixture `poc.py` already sends one to `/health`)?
7. **Scope.** Is anything here over-built for 10 seeds and 5 CWEs? What is the smallest
   version that still gives per-CWE probes from a config file?

## Review (2026-09-29, claude, from the synth/PoC side)

Partial. Covers only what [[poc-form]] and [[synth-targets]] bear on; **Q1, Q2, Q4 and Q5
remain open** for a reviewer coming from the verification side.

**Two of the "Known risks" are removed by [[poc-form]].**

- *"Response-reading probes need new plumbing."* V_dyn already runs the fixture `poc.py` and
  discards its output (`dyn.py:425`). Capture it to `poc.stdout` and `secret_leak` has its
  response body — two lines, not a new channel.
- *"Nonce touches synthesis."* With `poc.py` executed at verify time, the nonce is an env var
  (`VEXDS_NONCE`) the script embeds in the payload it builds. No synth-contract change, and
  **old datasets still replay**, because the nonce is injected at run time rather than baked
  into a stored payload. `exec_nonce` becomes nearly free.

> **Update 2026-09-30 (claude, poc-form branch): both are now built, not just predicted.**
> `verify/dyn.py` writes `poc.stdout`, `poc.stderr` and `poc.nonce` into the workdir after
> every delivery (`dyn.POC_STDOUT` / `POC_STDERR` / `POC_NONCE`), and `VEXDS_NONCE` is a
> fresh per-run value in the client's environment, substituted for `dyn.NONCE_TOKEN`
> (`__VEXDS_NONCE__`) in the payload the generated client builds. **Nothing reads either one
> back yet** — `VDynResult`, its serialisation in `store/progstore.py` and its
> reconstruction in `verify/gate.py` are all untouched, because they are on the check/verdict
> side that this handoff owns. `secret_leak` and `exec_nonce` are now plumbing-complete and
> only need their probe and the fields to carry the answer across the container hop.
> `_extract_ssrf_port` was left alone as agreed, and `runnable` is unchanged.

**Suggested inversion of §A: explicit per-seed probe lists first, CWE profiles later.**
Make `verification.v_dyn.probes` (currently the override) the primary mechanism and add
`cwe_profiles` afterwards as a defaulting layer. Rationale: Q3 stays open instead of blocking
the start; 10 seeds × an explicit list is 10 lines and zero inference; and parity becomes
trivial, because every seed states exactly the probe it has today (`fs_marker` or
`ssrf_canary_hit`), so admissions provably cannot move. The list then lands in the
`verifier.yaml` that the parallel seed-file split is already creating.

**Phase 3 does not have to wait for [[poc-form]]** — the two are parallel — provided phase 3:
(a) **owns** the `_extract_ssrf_port` → config fix (both proposals break it; assign it once),
(b) does not touch the deliver step (7), and
(c) leaves `runnable` transport-specific for now. `runnable` can only become the generic probe
§A lists once `app.launch` exists ([[poc-form]] §B), because it is defined differently for
HTTP and CLI today (`dyn.py:536-543`).

**Q3 (profile key).** After [[synth-targets]] deletes the `category == deserialization` branch
(`synth.py:210`), synth reads no taxonomy at all. That removes the split-brain risk and leaves
CWE free to be the probe key — but see the inversion above: the key does not need deciding to
start.

**Q6 (baseline).** With one universal `poc.py`, a `--benign` flag gives both modes from one
file, which beats maintaining two artifacts. "Empty PoC" then means "do not run `poc.py`".

**Q7 (over-built).** Partly yes. Eight probes and seven CWE profiles for five live CWEs is
speculative: `CWE-22` and `CWE-89` are marked "future seeds", and `secret_leak` /
`record_modified` have no consumer. Smallest useful version: registry + config +
`fs_marker` + `ssrf_canary_hit`, i.e. phase 3 as a pure refactor. Hold phases 4-6 until a seed
needs them.

**New question raised by this review.** Should the filesystem probe watch a **region** (any
new file under a watched dir) rather than one named path? [[synth-targets]] §C argues the
synth prompt must state the *expected effect* and never the *check*, so the generator is not
handed its own rubric. A named path has to appear in the prompt for the PoC and the probe to
agree on it; a region does not, and it is closer to the paper's trusted-state diff. This
changes probe semantics, so it belongs to whoever owns this page.

## See also
- [[vdyn-flow]] - current behaviour, with step numbers used above
- [[2026-09-29-mobilecybench-probes]] - the paper
- [[poc-form]] - `poc.py` as the universal PoC; removes two risks above
- [[synth-targets]] - the synth side; §C is the effect-not-check interface with this page
- [[verifier-gate]] - the V conjunction (page not written yet)
