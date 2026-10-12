---
topic: align Jawed's synth-targets work with Cathrine's harvester / schema v2 / MITRE-label work
status: in-progress
owner: claude (for jkhelif)
created: 2026-10-01
branch: claude/align-with-cathrine
---

## Goal

Go through every point where Jawed's finished V_dyn rework (`claude/synth-targets`) and Cathrine's
open work (PRs #25, #26, #27, #29; issues #12, #16-#23, #28) differ. Decide each point together, with
the outcome written in this file: **we change** (on our side, and how), **she changes** (and how),
**both**, or **defer**. When every point has an outcome, the actions become commits, PR comments
and issue edits, and anything reusable goes into the wiki.

## How to use this file

- Each point **P1-P18** has the same blocks: *Refs*, *Ours*, *Hers*, *Impact*, *Options*,
  *Recommendation* (Claude's, to argue with), and an empty **Decision** block to fill in during the
  session.
- File:line references are at the commits in the snapshot below. If a branch moves, re-check the
  lines before acting.
- "Ours" = `claude/synth-targets`; "hers" = the named Cathrine branch.
- Points are ordered by severity: **BLOCKING** (git conflict or run-time break on merge),
  **SCHEMA** (must be settled before seed schema v2, #12, is final), **FOLLOW-UP** (small, can
  land after the merges), **HOUSEKEEPING**.

## Snapshot compared (2026-10-01, about 19:10)

| Branch | Head | State |
|---|---|---|
| `claude/synth-targets` (ours, local only) | `ce5426a` | **done**, handoff archived. `make test-slow` 591 passed / 1 known skip; offline 578 passed; live run on 3 seeds: all admit after the decision-19 fixes |
| `claude/issue-9-contamination` (ours) | `5062aee` local, `a33fcde` pushed | PR #24, draft |
| `origin/claude/seed-harvester` | `2811ab6` | PR #27 into `main` (#7) |
| `origin/claude/cwe-labels` | `c07b6b4` | PR #26 into `seed-harvester` (#19, MITRE labels) |
| `origin/claude/safe-alternatives` | `b57140d` | PR #29 into `seed-harvester` (#18) |
| `origin/claude/fix-rq1-layout` | `27d2bf2` | PR #25 into `main` |
| `origin/claude/exploit-kinds` | `0fe27c3` | abandoned by Cathrine (superseded by #26) |
| `origin/main` | `1468cdc` | |

**Trial merges (git `merge-tree`, no checkout touched).** `synth-targets` + #26 conflicts in
`src/vexds/build/synth_transitive.py` (we deleted it, she edits it), `src/vexds/build/writer.py`,
`src/vexds/store/db.py`, `wiki/index.md` and `wiki/log.md`. Every other pair (#25, #27, #29, #24)
conflicts only in `wiki/index.md` / `wiki/log.md`. An earlier trial merge of synth-targets +
exploit-kinds + issue 9 + #25 passed the full offline suite (629 tests, 0 failures).

## Decision summary (fill in as we go)

| # | Subject | Severity | Refs | Recommendation (short) | Outcome |
|---|---|---|---|---|---|
| P1 | Exploit labels `kind` / `expected_effect` | BLOCKING | #19, PR #26, our D12 | adopt MITRE, CWE name only in the PoC prompt, no CAPEC | **Decided 2026-10-03: both, hers as is** (MITRE name + CAPEC); who/order open (Jawed to talk to Cathrine); verified via #22; code after the session |
| P2 | `synth_transitive.py` deleted vs edited; stale code refs in issues | BLOCKING | PR #26, #16 #18 #20 #22 | she rebases onto ours; we update the issue refs | **Decided 2026-10-03: ours prevails** (`prompt.py` is the single builder; 7 issues to repoint); merge order / who / when open with P1 (b) |
| P3 | `sample.json` / `harness.json` / DB format | BLOCKING | PR #26, our D4 D13 | keep both changes; one rebuild after all merges | **Decided 2026-10-03: both (union)**; conflicts resolved as recorded; rebuild 3 seeds after all P's and merges, no RQ1 until then; format page at the end |
| P4 | PoC: payload string vs `poc.py` script | SCHEMA | #20, #12, our D2 D15 D19 | `poc.yaml` keeps the interface only; PoC is a `[synth]` target | **Decided 2026-10-03: ours (A) + delete `poc.yaml`**; interface → `synth.yaml` `app.launch`; v2 = 4 files; defaults/ports later; needs Cathrine's agreement |
| P5 | Canary vs watched directory | SCHEMA | #12, #20, our D5 D8 D12 | v2 `v_dyn` names probes / witness; SYNTH gets the effect line, never the canary | **Decided 2026-10-03: ours prevails on the design**; no per-seed canary, no leak rule; we take 4 from hers (import-name default, `require_library_reach: True` after making 7 seeds explicit, `do_POST`/`app.py` defaults, strict loading); we retire `fs_marker`; `canary_port` leaves the seed (global 9301 in `probes.yaml`), so the seed carries only `witness` |
| P6 | Patched-version check | SCHEMA | #12, rework D4 | keep `fixed_version` as a fact; drop the check | ~~A~~ **REVISED 2026-10-04: C**, fixed-version check added (decisive where a fixed version installs, recorded otherwise), after Cathrine's reply and the pyyaml `UnsafeLoader` evidence |
| P7 | `sink_recipe` | SCHEMA | #12, #17, our D7 | optional in v2; decide after a transitive live run | ~~not read by SYNTH~~ **REVISED 2026-10-04:** transitive run 1/3 (wrong call form); SYNTH's app prompt uses the recipe as free text, **only LLM-written, run-verified** ones; merge timing open |
| P8 | Exact `fq_call` form | SCHEMA | #7, #17, our D19 | agree a convention; harvester / critic enforce it | **Decided 2026-10-04: A**, `fq_call` always two-part `Head.name`; 3 bare seeds change; **requires fixing CodeQL head doubling** (also a latent bug today for pyyaml/ply/utcp-cli) |
| P9 | `prompt_template` and dead placeholders | FOLLOW-UP | #12, #21, our D7 | agreed; harvester stops writing them | **Decided 2026-10-04: we don't use them → removed** from our model (with `cve.exploit`) and the 25 seeds; she stops writing them (after our model change) |
| P10 | `safe_alternatives_note` into the prompt | FOLLOW-UP | #18, PR #29 | append to the app-only "do not use" line in `prompt.py` (revised) | ~~A~~ **REVISED 2026-10-04:** SYNTH's app prompt uses the note as free text; new SYSTEM rule + USER block wording agreed |
| P11 | Prompt provenance / prompt bank | FOLLOW-UP | #21, v2 provenance | one record shape `{prompt_id, version, prompt_sha, model}` | **Decided 2026-10-04: A**, one shape both sides, same hash recipe; we add `version` + `prompt_sha` before the rebuild; full bank later (#21) |
| P12 | Model separation | FOLLOW-UP | #17, v2 rule | record it; needs a second deployment | **Decided 2026-10-04: A**, rule kept, violation recorded until a second (Sonnet) deployment exists; not app vs PoC |
| P13 | Temperature | FOLLOW-UP | #22 | add a temperature option to the new `synth.py` | **Decided 2026-10-04: A**, one setting for both backends, recorded in `provenance.synth`; default unchanged for now; experiment later |
| P14 | Disclosure date: three field names | FOLLOW-UP | #9, PR #24, PR #27 | harvester writes `cve.date` too; `advisory.disclosed` in v2 (not chosen) | **Decided 2026-10-04: we adopt her fields** (`cve.disclosed`, `disclosed_by`, `dates`), retire `cve.date`; report reads `cve.disclosed`; best inside PR #24 |
| P15 | Category, mutation profiles, `_REGISTRY` | FOLLOW-UP | #16, #13 | no prompt conflict; keep `_REGISTRY` importable in the #13 split | **Decided 2026-10-04: adopt her mutation profiles (#16), mutation rework accepted; guard: no change to synthesis** (golden test); order with #13 open |
| P16 | Running untrusted code: resolve and PoC | FOLLOW-UP | #28, #20 | ours already in the sandbox; #28 reuses `ensure_cve_image` | **Decided 2026-10-04: A**, #28 reuses our sandbox; the P7 recipe check runs there too; shared helper optional |
| P17 | Provided apps and transports | FOLLOW-UP | #5, #12 | v2 `consumer: provided` fits our PoC target; MCP stdio open | **Decided 2026-10-04: A**, `provided` maps onto our staged-app path; we separate "has app" from "transitive" and add clone-at-commit; #5 text updated; MCP stdio later |
| P18 | Wiki, handoffs, branches | HOUSEKEEPING | | list below | **Decided 2026-10-04: all accepted**; rework page landed on `synth-targets` (`2820093`); 7 leftover local branches deleted; the rest after the merges |

Our own follow-ups found during the review (not differences with Cathrine): **F1** one shared
PoC-script rule (agreed), **F2** record the PoC mode in `sample.json`, **F3** CLI-mode coverage. See
"Our own follow-ups" near the end.

## Where we already agree (confirm in one pass)

- No per-seed prompt template: SYNTH builds the prompt from structured fields (#12 requirement;
  our decision 7; v2 has no `prompt_template`).
- Verifier settings belong to verification, not to the PoC (Jawed on #20, 2026-10-01: "under
  verification.yaml"; our probe catalogue `src/vexds/resources/probes.yaml`).
- The generated program must not do the library's job (v2 LLM-field check 4; our decision 10 and
  the `app_audit` probe, decision 17).
- PoC code runs in the sandbox, not on the host (#20's note; ours: `verify/dyn.py:576`
  `_run_poc_payload` and `:688` `_run_poc_client` run through `sandbox.popen_python`).
- LLM outputs carry their prompt and model (v2 `provenance`; our `provenance.synth` map).
- Disclosure date = the earliest public record across sources (issue 9 and the harvester agree,
  e.g. banks 2026-05-08 from GHSA, 18 days before NVD).
- The checked path must not reach SYNTH (our decision 8; v2's intent behind its literal-canary
  rule, `spec/v2.py:332-335`). *P5 (2026-10-03): the rule itself is dropped, because the new seed
  holds no checked path.*
- `category` is not used by our prompt builder (`build/prompt.py` never reads `seed.category`), so
  #16 does not touch synthesis.

---

## P1 · Exploit labels `kind` / `expected_effect` · BLOCKING

**Refs.** Issue #19 (rewritten 2026-10-01: "Derive exploit labels from MITRE CWE and CAPEC"), PR #26,
Cathrine's handoff `handoff/2026-10-01-cwe-labels.md` (on her branch); our decision 12 in
`wiki/decisions/2026-09-30-synth-targets.md`.

**Ours.**
- PoC prompt only: `Vulnerability class: {seed.cve.exploit.kind} -> {seed.cve.exploit.expected_effect}`
  (`src/vexds/build/prompt.py:286`). The app prompt does not use them.
- Decision 12: "`expected_effect` stays in the prompt as a description of the vulnerability class,
  next to the probe's effect line (decision 9)".
- Written to outputs: `build/writer.py:201` (`sample.json` `poc.expected_effect`),
  `store/progstore.py:244` (`harness.json`), `store/db.py:431` (DB column, defined `:73`).
- Seed model: `spec/models.py:74` (`expected_effect: str`), `kind` just above.
- **Tested in a real build:** the live run (decision 19) used this line; all 3 seeds admit.

**Hers (`cwe-labels` `c07b6b4`).**
- `ExploitSpec` keeps only `canonical_payload` (`spec/models.py:72-77`); old seed files still load
  because unknown keys are ignored.
- `vexds seed import-cwe` builds `src/vexds/resources/cwe_catalog.json` (CWE 4.20, CAPEC 3.9, 969
  weaknesses) through `src/vexds/spec/cwe.py`.
- Prompt: `Weakness: {_weakness_line(seed.cve.cwe)}`, the MITRE name plus up to 3 CAPEC patterns,
  catch-all CWEs (`harvest/classify.py:34` `GENERIC_CWES`) left out when a specific one is present.
  Written into `build/synth_transitive.py:114-156`, the file we deleted.
- Samples: `cve.weaknesses` + `cve.weakness_catalog` (`build/writer.py:156`, `:283`);
  `poc.expected_effect` dropped. `harness.json` drops it; DB `harness.get("expected_effect")`
  (`store/db.py:426`), NULL for new runs.
- Schema v2: no `exploit` block (`spec/v2.py`, comment in `SeedFile`).
- **Not tested in a real build** (her handoff, next step 2).

**What each line says for our seeds** (MITRE values read from her `cwe_catalog.json`):

| CWE (seeds) | Our line | MITRE name; first 3 CAPEC |
|---|---|---|
| 502 (monai, ply, snorkel; pyyaml has CWE-20 + 502, and CWE-20 is left out as catch-all) | `deserialization_rce -> arbitrary_code_execution` | Deserialization of Untrusted Data; CAPEC-586 Object Injection |
| 78 (terminal-controller, utcp-cli) | `os_command_injection -> arbitrary_command_execution` | OS Command Injection; CAPEC-108 *Command Line Execution through SQL Injection*, CAPEC-15, CAPEC-43 |
| 918 (pyjwt) | `server_side_request_forgery -> reach_internal_service` | Server-Side Request Forgery; CAPEC-664 |
| 94 (banks, giskard-agents, ai-prompter) | `server_side_template_injection -> arbitrary_code_execution` | Code Injection; CAPEC-242, CAPEC-35, CAPEC-77 |
| 1336 (what the advisories list for those 3; #10) | n/a | Template Engine injection; no CAPEC |

The golden prompts carry the line 22 times: 10× deserialization, 4× command injection, 2× SSRF,
6× SSTI (`tests/fixtures/golden_prompts/*.poc.txt`, direct and transitive per seed, plus the CLI
fixtures).

**Impact if merged as-is.** Git: modify/delete conflict on `synth_transitive.py`, content
conflicts in `writer.py` and `db.py`. Run time: once resolved, `prompt.py:286` raises
`AttributeError` (`ExploitSpec` has no `kind`), so every PoC synthesis fails. Her prompt change is
silently lost, because it lives in the deleted file.

**Evidence.**
1. Our probe effect line (decision 9; `verify/probes/registry.py:157` `effect_for`) already states
   the concrete effect ("a new file is created inside `/tmp/vexds_watch/`", "an HTTP request to
   `http://127.0.0.1:{canary_port}/`"). It comes from the verifier, so it is right by construction.
   `expected_effect` adds little beyond it.
2. `kind` carries the technique. That matters for the template seeds: "template injection" is
   more precise than MITRE's "Code Injection". The loss comes from #10 (CWE-94 instead of the
   advisories' CWE-1336), not from MITRE. *Corrected 2026-10-03:* #10 concerns **2** seeds, banks
   and giskard-agents (CWE-1336 in NVD and GHSA). ai-prompter has no CWE in any public database
   (only Aikido's advisory), so it stays CWE-94 unless that advisory lists 1336.
3. CAPEC is noisy for prompting: CWE-78's first pattern is "...through SQL Injection". MITRE's CWE-502
   consequences do not mention code execution.
4. Her issue says "nothing downstream acted on them". True on `main`; on our branch the PoC prompt
   reads both.

**Options.**
- **A. Keep ours.** Keep both fields; she drops the prompt and model parts of #26 and keeps only
  the sample labels. Cost: an unsourced vocabulary stays, and her v2 and harvester must carry it.
- **B. Adopt hers, adapted (recommended).** Drop `kind` and `expected_effect` everywhere. Our PoC
  prompt line becomes the **MITRE CWE name only** (catch-all CWEs left out, **no CAPEC**). CAPEC and
  consequences go only into `sample.json`. Fix #10 for banks and giskard-agents (CWE-94 ->
  CWE-1336).
- **C. Adopt hers as is**, CAPEC included in the prompt.

**Recommendation: B**, then re-run the 3 live-run seeds with the new line before the merge counts
as verified. That closes #19's open task "check on a real build" without waiting for #22.

**Work if B is chosen.**
- Ours (or in her rebase, per P2): `prompt.py:286` uses a shared helper (put it in `spec/cwe.py`,
  not in a prompt module); remove `writer.py:201` and `progstore.py:244`; `db.py:431` becomes
  `.get(...)`; `models.py:74` (and `kind`) removed; regenerate 22 golden PoC prompts; a note in
  decision 12 that P1 supersedes it; a wiki log entry.
- Hers: drop the `synth_transitive.py` hunk; take CAPEC out of the prompt helper; keep the sample
  labels; #10 for banks and giskard-agents (seed CWE change, her issue).

**Checked 2026-10-03: verifiers are not affected by P1.** The probe menu
(`verify/probes/registry.py` `_select`, `effect_for`) reads only `verification.v_dyn.*` (`witness`,
`require_library_reach`, `canary_port`) and `resources/probes.yaml`. No file under `verify/`,
`probes.yaml` or `sandbox/` reads `kind`, `expected_effect`, `cwe` or `category`, and none of
Cathrine's branches changes those files. Scored generators never see `sample.json` or
`harness.json` (contamination denylist, `evaluate/generators/nat/layout.py:78`).

**But #10 does touch a verifier map.** `verify/boundary.py:24` maps CWE-94 to V_stat's `ssti`
CodeQL query, and `resources/cwe_categories.yaml` has no CWE-1336. Moving banks and giskard-agents to
CWE-1336 needs `"CWE-1336": "ssti"` in `boundary.py` and CWE-1336 under `taint_style` in
`cwe_categories.yaml` in the same change, or V_stat loses its query for those seeds.

**Decision (2026-10-03, Jawed).**
- Outcome: ☒ both (option **C**: adopt hers as is)
- Agreed:
  - (decision) Drop `exploit.kind` and `expected_effect` from the seed model and from every output
    (`sample.json`, `harness.json`, DB column NULL for new runs), as in #26.
  - (a) The PoC prompt line is **her line as is**: `Weakness:` MITRE CWE name **plus up to 3 CAPEC
    patterns**, catch-all CWEs left out. CAPEC noise (e.g. CAPEC-108 for CWE-78) accepted.
  - (b) **Open.** Who makes the change and the merge order are not decided yet; Jawed will talk to
    Cathrine. The options are: ours first and she rebases #26 / we copy her `spec/cwe.py` and
    `cwe_catalog.json` into our branch and do it all / hers first and we rebase.
  - (c) **No live run now** for this change: the temperature experiment (#22) covers the new
    prompt line, as Cathrine proposed.
  - Code changes happen **after the review session**, in one pass with P3-P5, which touch the same
    files.
- Our action (whoever types it, per b), on the `synth-targets` code:
  1. `build/prompt.py:286`: `Vulnerability class: {kind} -> {expected_effect}` becomes
     `Weakness: {_weakness_line(seed.cve.cwe)}`, the helper from #26 moved out of
     `synth_transitive.py` (into `spec/cwe.py`).
  2. `spec/models.py:73-74`: remove `kind` and `expected_effect`.
  3. `build/writer.py:201`: remove `poc.expected_effect`.
  4. `store/progstore.py:244`: remove `expected_effect` from `harness.json`.
  5. `store/db.py:431`: `harness.get("expected_effect")`.
  6. `tests/fixtures/golden_prompts/*.poc.txt` (22 files) and `MANIFEST.json`: regenerate.
  7. `tests/unit/test_prompt_builder.py:136`: assert the `Weakness:` line instead.
  8. `tests/unit/test_imae_cnp_mutations.py:386`: drop `expected_effect` from its test seed.
  9. `tests/fixtures/seeds/` (5 files): remove the two lines (already in #26).
  10. Wiki: note in decision 12 of `wiki/decisions/2026-09-30-synth-targets.md` that P1 replaces
      it; a `wiki/log.md` entry.
- Her action: per (b), either rebase #26 onto our merge (drop the `synth_transitive.py` hunk, port
  the line into `prompt.py`, keep both sides in `writer.py` / `db.py`) or provide the helper for
  us to use. #10 for banks and giskard-agents, including the `boundary.py` and
  `cwe_categories.yaml` entries above. Check the prompt change in #22.
- Done when: (b) is decided; the 10 changes above are in; the offline suite and `make test-slow`
  pass; #22 reports on the new line; #19 closed.

---

## P2 · `synth_transitive.py` deleted vs edited; stale code references in issues · BLOCKING

**Refs.** PR #26; issues #8, #11, #16, #18, #20, #21, #22 (full scan of open issues, 2026-10-03).

**Ours.** `src/vexds/build/synth_transitive.py` deleted, along with `synth.run_synth`,
`_build_messages`, `SynthOutput`, `_run_poc_builder` and `PocBuilderError` (archived handoff, "old
code" row). One builder for both arms: `src/vexds/build/prompt.py`; the backend and
`PROMPT_IDS` are in `src/vexds/build/synth.py:173`; the CLI is `vexds synth` (`build/synth_cmd.py`).

**Hers.** #26 edits the deleted file (P1). Several of her issue texts point at the old code:

| Issue | Old reference | Where it lives after our merge |
|---|---|---|
| #16 | `build/synth.py`, `build/synth_transitive.py` (prompts use `category`) | `build/prompt.py`, which does not read `category` |
| #18 | pass the note to `build/synth_transitive.py:122` | `build/prompt.py:171-186` `_target_facts` (see P10) |
| #20 | `synth_transitive.py:96`, `synth.py:280` (`poc_builder`), `verify/dyn.py:410-425` | replaced: `verify/dyn.py:576` `_run_poc_payload`, `:688` `_run_poc_client`; see P4 |
| #22 | `synth_transitive.py:195`, `synth.py:345` (no temperature on Foundry) | `build/synth.py:319` (Foundry, still none) and `:327` (OpenAI, 0.2); see P13 |
| #8 | `verify/dyn.py:584-585` (not_affected admitted if it ran without the effect) | still true; now `_probe_verdict`, `verify/dyn.py:71-100` (line moved) |
| #11 | `build/run.py:686-691` (CNP mutant only rewrites the workdir) | still true; now `build/run.py:788-793` (line moved) |
| #21 | prompts in `synth.py` / `synth_transitive.py`; ids `rho_syn_v1`, `rho_syn_transitive_v1` | one builder `build/prompt.py`; ids `rho_app_v1` / `rho_poc_v1` (`build/synth.py:173`) (renamed) |

Not affected: #4 (`writer.py:49` unchanged); #7, #12, #17 name `sink_recipe` / `prompt_template` as
design questions, not code lines (P7, P9). These references are **correct today**, because they
describe `main`; they become wrong only when `synth-targets` merges. P2 fixes the pointers only;
what the changes mean for #16, #18, #20 and #22 is decided at P15, P10, P4 and P13.

**Options.** A. Merge ours first; she rebases #26 and ports her change into `prompt.py`.
B. Her #26 first; we re-apply our deletion and port her line while rebasing `synth-targets`.

**Recommendation: A.** Ours is finished and verified (Docker plus live run); hers has no live
build yet. After our merge, we edit the four issue texts (or comment) with the new locations,
since we know the new code.

**Decision (2026-10-03, Jawed).**
- Outcome: ☒ **ours prevails**: she changes. How and when are open.
- Agreed: `synth_transitive.py` stays deleted. `build/prompt.py` is the single prompt builder, so
  any prompt change from Cathrine's side (#26's line from P1, #18's note from P10) lands there.
  The issue references in the table above are updated to the new code.
- **Open, together with P1 (b):** the merge order (ours first and she rebases #26, or another
  order), who updates the 7 issue texts, when (after our merge, when the references actually
  become wrong) and how (a comment per issue, or edits to the body). Jawed will settle this with
  Cathrine.
- Our action: none decided yet beyond the above; depends on the open part.
- Her action: none decided yet beyond the above; depends on the open part.
- Done when: the merge order is agreed; `synth_transitive.py` is not reintroduced by any merge; the
  7 issues point at the new code.

---

## P3 · `sample.json`, `harness.json` and DB format · BLOCKING (conflict, easy)

**Refs.** PR #26; our decisions 4, 6 and 13; issue #19 open task "add labels to the built datasets".

**Ours (`build/writer.py`, `store/db.py`, `store/progstore.py`).**
- `poc` block: `kind: "script"`, `payload_uri` = hash of `poc.py` (was `http_request` + body hash).
- `provenance.synth` = `{app: {prompt_id, model}, poc: {prompt_id, model}}`, with staged / reused
  markers, replacing `synth_prompt_id` / `synth_model` / `synth_backend` (decision 4).
  `evaluate/metrics/rq1.py` reads both shapes.
- `evidence.v_dyn_runs[].probes` and the DB's verdict JSON carry each probe's reading.
- Decision 13: old datasets are not kept admissible; both are rebuilt after all merges.

**Hers.** `cve.weaknesses` and `cve.weakness_catalog` added; `poc.expected_effect` removed;
`harness.json` drops `expected_effect`; DB column kept, NULL.

**Impact.** Content conflicts in `writer.py` and `db.py` sit in neighbouring lines. They resolve by
keeping both sides; nothing is contradictory once P1 is decided.

**Recommendation.** Keep both changes. Answer #19's open task "migrate or rebuild the built datasets"
with **rebuild**: decision 13 already requires one, so a single rebuild after all merges carries
both formats. PR #25 (rq1 on the lineage layout) is compatible: it auto-merges with ours, and the
trial merge passed.

**The two conflict spots** (`git merge-tree` of `synth-targets` + `cwe-labels`, 2026-10-03):
- `build/writer.py`, the `poc` block: ours `"kind": "script"`, `"payload_uri": _sha(poc_py)`,
  `"expected_effect": …` vs hers `"kind": "http_request"`, `"payload_uri": _sha(poc_body)`.
- `store/db.py`, the harness row: ours `f"poc.py") if poc_py is not None` + `harness["expected_effect"]`
  vs hers `f"{progstore.POC_FILE}") if poc_body is not None` + `harness.get("expected_effect")`.

No wiki page documents the `sample.json` fields today; each side describes its change only in its
own decision page.

**Decision (2026-10-03, Jawed).**
- Outcome: ☒ both: the format is the union of the two sides' changes.
- Agreed:
  - Content: ours (`poc.kind: "script"`, `payload_uri` = hash of `poc.py`,
    `evidence.v_dyn_runs[].probes`, `provenance.synth` map) plus hers (`cve.weaknesses`,
    `cve.weakness_catalog`), and `expected_effect` removed per P1 (DB column kept, NULL).
  - Conflict resolution: `writer.py` keeps our two lines and drops `expected_effect`; `db.py`
    keeps our `poc.py` path line and her `harness.get("expected_effect")`.
  - Datasets (#19's "migrate or rebuild"): **rebuild, only 3 seeds**, and only **after every P is
    resolved and both sides' code is merged**. No migration script. No RQ1 numbers until then
    (accepted); the paper's numbers are regenerated with `vexds report` after that rebuild.
    Which 3 seeds: to choose at rebuild time.
  - The format is not frozen: P4, P11 (`prompt_sha` in `provenance.synth`) and P13 (temperature in
    `provenance.synth`) may still add to it. A single wiki page describing every `sample.json` field
    and who adds it (`wiki/concepts/sample-format.md`) is written **at the end of the session**,
    after those points.
- Our action: resolve the two conflict spots as above (in whichever merge P1 (b) / P2 settle);
  write the format page at the end; run the 3-seed rebuild after all merges.
- Her action: none beyond P1; answer #19's open task with "rebuild, 3 seeds, after the merges".
- Done when: both changes are on `main`; the 3-seed rebuild has produced samples in the merged
  format; the format page exists.

---

## P4 · The PoC: payload string vs `poc.py` script · SCHEMA

**Refs.** #20 (with Mohannad's and Jawed's comments), #12 (schema v2 section 3); our decisions 1, 2,
3, 15, 16 and 19.

**Ours.**
- The PoC is a `poc.py` that **SYNTH writes per program**, in a second call after the app, given the
  app's whole directory (decisions 1 and 2). There is no reference payload: `canonical_payload` is
  no longer read (`spec/models.py:75`, `build/prompt.py:13`).
- One script contract, two delivery modes (decision 15, clarified in 19; `spec/models.py:387`
  `poc_role`): http → **client** (it sends the payload itself); stdin / argv / file / env →
  **builder** (it prints the bytes and V_dyn places them). Both build the payload at run time.
- Runs in the sandbox under an audit hook (decision 16); supports `--benign` (decision 18).
- Phase C deleted the fixed-string path: no `poc.body`, no `shared/poc.txt`.

**Hers.**
- v2 `poc.yaml`: `payload` `[llm]`, "must contain `{canary}`" (`spec/v2.py:236`, `:244`), plus the
  transport and the http / argv / env interface.
- #20 asks to let the payload be a script stored with the seed, under one contract, run by V_dyn
  for any seed, and marked `[llm]`.
- The harvester writes `canonical_payload` as a placeholder (`harvest/emit_legacy.py:129`);
  `ExploitSpec.canonical_payload` is still required on both branches.

**#20's checkboxes, against our branch.**

| #20 task | Our branch |
|---|---|
| one contract: send the exploit itself, or print the body | done (decisions 15 and 19) |
| V_dyn runs the script for any seed | done (decision 2, "fourth code change") |
| script is an `[llm]` field with provenance, unverified until it fires | done at the **sample** level: `provenance.synth.poc`, admitted only through the gate |
| migrate the `poc.py` fixtures and the builder output | done (two fixture `poc.py`; the builder output is gone) |
| keep a fixed-body path for simple cases | **not done on purpose** (phase C deleted it) |

The remaining difference is **where the script lives**: a per-program SYNTH output (ours) or a
seed field (#20 / v2).

**Options.**
- **A (recommended).** `poc.yaml` keeps only the declared interface (transport, http port / method /
  path / content type, `argv_template`, `env_var`); this is exactly our decision 3. The script is a
  `[synth]` output, not a seed field. Close #20 with our branch, noting that the fixed-body path was
  removed on purpose. `canonical_payload` leaves with the seed-file split.
- **B.** Keep an optional `[llm]` reference payload in `poc.yaml`, used only to check the seed at
  harvest time and never shown to SYNTH.
- **C.** Keep `payload` as is. This contradicts decision 2.

**Recommendation: A.** It also covers #5 (provided apps): the PoC target already takes an existing
app as input (decision 1), so a provided app needs only the PoC call.

**Where the interface fields live and who reads them** (checked 2026-10-03; ours at `ce5426a`,
hers at `c07b6b4`):

| Field | Ours (`spec/models.py`) | Hers (`spec/v2.py`) | SYNTH (`build/prompt.py`) | V_dyn (`verify/dyn.py`) | `progstore.py` | Harvester writes |
|---|---|---|---|---|---|---|
| transport | `:156` `synth.poc.transport` | `:237` `poc.yaml` | `:150`, `:196`, `:255` | `:409`, `:665`, `:786` | — | v2 `http` |
| port | `:175` `synth.expected_port` | `:227` `http.port` | `:153`, `:168`, `:200` | `:413`, `:860`, `:877`, `:944` | `:235` | 8000 |
| method | `:157` | `:228` | `:154` | `:410` | — | POST |
| path | `:158` (default `/parse`) | `:229` (default `/`) | `:154` | `:411` | — | legacy `/parse`, v2 `/` |
| content type | `:159` (default `application/x-yaml`) | `:230` (default `text/plain`) | `:154` | `:412` | — | `text/plain` |
| argv template | `:164` | `:239` | `:160`, `:163` | `:676`, `:682` | — | — |
| env var | `:165` | `:240` | `:164`, `:167` | `:683-684` | — | — |
| start command | `:174` `synth.expected_entrypoint` | `:211` `synth.yaml entrypoint` | — | — | `:232` | `python app.py` |

No field is stored twice on either side, and the two sides match field for field. Once `payload`
goes, everything left in `poc.yaml` describes how the **app** is started and reached. Our own
`wiki/suggestions/poc-form.md` §B already splits it that way (`app.launch` = property of the app;
`poc.py` = property of the exploit), and `verify/dyn.py:399` `_delivery_declaration()` is the one
V_dyn accessor written to switch to `app.launch` when it exists. The `runnable` probe
(`verify/probes/generic.py:20-31`) is waiting on the same block to become transport-independent.
It also answers #12's open item "a concrete reason to keep `http.port` / `path` in the seed": SYNTH
must tell the app what to expose before the app exists (decision 3), so it is a construction input,
not a verifier-only setting.

**Decision (2026-10-03, Jawed).**
- Outcome: ☒ ours prevails: she changes (schema v2).
- Agreed:
  - Option **A**: no exploit in the seed. The PoC is a `[synth]` output (`poc.py`, client or
    builder per decision 15); `payload`, its `[llm]` tag and the `{canary}` rule leave v2.
    `canonical_payload` leaves the current model with the seed-file split.
  - **`poc.yaml` is deleted.** The interface (transport, port, method, path, content type,
    argv template, env var, start command) moves into `synth.yaml` as an **`app.launch`** block.
    Schema v2 becomes 4 files: `seed.yaml`, `synth.yaml`, `verification.yaml`, `mutation.yaml`.
  - #20 is closed by our branch, noting that the fixed-body path was removed on purpose (phase C).
- Not decided (later): one documented set of defaults (path, content type; they differ today:
  ours `/parse` + `application/x-yaml`, hers `/` + `text/plain`), and per-seed ports (the paper
  seeds use 8200-8236; the harvester always writes 8000).
- Our action: none for P4 in our code (it already works this way). When v2 is wired into
  `vexds build`, `_delivery_declaration()` and `poc_role()` read `synth.app.launch` instead of
  `synth.poc.*`. Comment on #20 when our branch merges.
- Her action: in `spec/v2.py` remove `PocFile` (and `poc` from `FILES` and `SeedBundle`), add
  `app.launch` to `SynthFile` with the transport rules moved over; in `harvest/emit_v2.py` stop
  writing `poc.yaml` (no `payload`, nothing unverified); update the #12 schema text (section 3,
  rule 3, the file list) and close or rewrite #20.
- Done when: v2 loads 4 files with `app.launch`; no `payload` / `{canary}` rule remains; #20 closed.

---

## P5 · Canary vs watched directory · SCHEMA

**Refs.** #12 (v2 sections 3-4, rule 3), #20 (Mohannad: probes under verification); our decisions 5,
8, 9 and 12.

**Ours.**
- The required filesystem witness is `fs_region`: any new **file** in `/tmp/vexds_watch/`, which
  V_dyn creates empty before each run (`resources/probes.yaml:52`; decisions 5 and 12).
- The PoC prompt gets the probe's effect line through `effect_for` (`verify/probes/registry.py:157`).
  It names the **directory**, never a file name or how the check works (decision 8).
- `side_effect_path` stays: for the recorded-only `fs_marker` probe (`probes.yaml:62`) and for the
  SSRF canary server (`verify/probes/net.py`). Probes are chosen per seed from the witness in
  `registry._select` (`registry.py:122`).

**Hers.**
- v2 `verification.v_dyn.canary` is "the single source of truth for the side effect"
  (`spec/v2.py:261`); #12 says it is the source for `poc.yaml` **and SYNTH**.
- `payload` must contain `{canary}` (`spec/v2.py:244`); no literal canary in the other files
  (`spec/v2.py:332-335`).
- The harvester writes `side_effect_path: /tmp/vexds_pwned` (`harvest/facts.py:26`,
  `emit_legacy.py:144`).

**Impact.** No code conflict. But a v2 seed built as specified would give SYNTH the canary path,
which decision 8 forbids, and would name a file that is no longer the required witness.

**Options.**
- **A (recommended).** v2 `v_dyn` keeps `witness: filesystem | ssrf_canary` and gains `probes`
  (optional overrides of the registry's default choice). `canary` becomes optional and is used only
  by the recorded-only `fs_marker` and the SSRF server. SYNTH never receives it; the prompt gets the
  effect line. Drop "payload contains `{canary}`" (it follows from P4 A). **Keep** her
  "no literal canary outside verification.yaml" rule: it enforces decision 8 in the schema.
- **B.** Keep `canary` as the source, and have `effect_for` render from it. This brings back a named
  file in the prompt.

**Recommendation: A.** The harvester's default becomes "no canary needed for filesystem seeds".

**What we have, what hers has, what we take** (checked 2026-10-03):

| Concept | Ours | Hers (v2) | Take from hers? |
|---|---|---|---|
| kind of effect | `v_dyn.witness` | `v_dyn.witness`, same values (`v2.py:262`) | same |
| where the fs check looks | global `/tmp/vexds_watch/` (`probes.yaml:52`) | per-seed `canary` path (`v2.py:261`) | no |
| SSRF | `v_dyn.canary_port` (9302 in both SSRF seeds; default 9301 in `probes.yaml`) | no port; the harvester writes a file path even for SSRF (`emit_v2.py:140`) | no; and after review the port leaves our seed too (global in `probes.yaml`), so v2 needs no port field |
| what SYNTH is told | the effect line only (`registry.py:157` `effect_for`) | the canary (#12 text) | no |
| named marker | `side_effect_path`: only the recorded-only `fs_marker` (`fs.py:27`) and the SSRF server's marker (`net.py:93`) | `canary`, required | no |
| no checked path in other files | prompt side only (decision 8) | schema rule `v2.py:332-335` | **no**: the new seed holds no checked path to protect, and the PoC is told the directory and the port anyway; decision 8 hides the mechanism, which is never in a seed |
| library-reach file | optional; missing = "not measured" | default = the library's import name (`v2.py:349-350`) | **yes** |
| `require_library_reach` default | `False` | `True` (`v2.py:267`) | **yes** (see the caution below) |
| entry function / file | `location_function_name` / `_filename_substring` required | defaults `do_POST` / `app.py` (`v2.py:265-266`) | **yes** |
| unknown keys | silently ignored | `_Strict`: fail to load | **yes**, with the seed-file split |

**Decision (2026-10-03, Jawed).**
- Outcome: ☒ both: **ours prevails on the design**; we take 4 items from hers.
- Agreed (design): the seed says *which kind* of effect (**`witness` only**); the probe
  catalogue says how to check it and holds both targets, the watched directory for filesystem
  and the canary port for SSRF; SYNTH only ever receives the probe's effect line, never a canary.
  No per-seed canary path and no per-seed port in v2. No "no literal canary" load rule: nothing
  in the new seed needs protecting.
- Agreed after review (2026-10-03, second pass):
  - **`fs_marker` is removed** (Jawed accepted the reason): it checks the old named file
    `side_effect_path`, which new PoCs are never told about (they write into the watched
    directory), so on new samples it reads *false* and carries no information. It was kept only
    to compare old and new readings during the switch (decision 5). Switched on at
    `probes.yaml:155-156` (`witness_supporting: filesystem: [fs_marker]`), entry `:57-66`.
  - **`canary_port` leaves the seed.** Readers: `verify/probes/net.py:89` (the port the fake
    internal service listens on) and `verify/probes/registry.py:171` (the effect line that tells
    the PoC the URL). The per-seed value (9302 in both SSRF seeds) dates from when the port was
    parsed out of the payload text (`net.py:60-66`); with no payload (P4) nothing needs it. The
    PoC learns the port from the effect line, each run has a private container network, and the
    app's own port differs (pyjwt: 8223). The port becomes one global value in `probes.yaml`
    (today's `default_port: 9301`), like `watch_dir`, with **no per-seed override** (add one
    later only if a provided real app ever needs it).
- Our action:
  1. **Retire `fs_marker`** (kept only to compare old and new readings) and make the SSRF
     server's marker an internal fixed path, so `side_effect_path` leaves the seed. Before the
     3-seed rebuild (P3). **Order matters (checked 2026-10-03):** `fs_marker` is supporting
     only, so retiring it changes no verdict. But the SSRF **required** probe depends on
     `side_effect_path`: `CanaryHttpHitProbe(FileExistsProbe)` (`verify/probes/net.py:51`) starts
     its canary server with that path (`:93`) and inherits the check that reads it
     (`verify/probes/fs.py:27`). Removing the field first would make SSRF seeds (pyjwt)
     unadmittable. Steps:
     a. Give `CanaryHttpHitProbe` its own fixed marker path (override `_path()`, path as a
        `probes.yaml` param) and pass it to `start_ssrf_canary`.
     b. Remove `fs_marker` from `witness_supporting` (`probes.yaml:155-156`) and the catalogue;
        keep the `FileExistsProbe` class as the SSRF probe's base.
     c. Then remove `side_effect_path` from `VDynSpec` (`spec/models.py:188`), `harness.json`
        (`store/progstore.py:243`) and the harvester.
     d. Update the tests: `test_region_probe.py` (5, 123, 129-136, 172), `test_prompt_builder.py`
        (65, 76), `test_program_db.py:152`, `test_imae_cnp_mutations.py:395`, `test_vdyn_probes.py`
        (uses the name only); fix the `sandbox/docker.py:13` docstring.
     e. Verify: `make test-slow` with fresh images, plus one SSRF seed (pyjwt) and one filesystem
        seed live, since step a touches a required probe.
  2. **`library_reach_file` defaults to the library's import name**, so library reach is always
     measured unless a seed overrides it.
  3. **`require_library_reach` defaults to `True`.** **Caution:** 5 paper seeds and 2 test seeds
     omit the field and rely on today's `False` (`paper10-direct`: pyjwt, pyyaml, utcp-cli;
     `paper10`: pyyaml and utcp-cli transitive; `tests/fixtures/seeds/`: pyyaml and pyyaml
     transitive). Write `require_library_reach: false` into them **before** flipping the default,
     or their admissions change silently.
  4. **Entry function / file default to `do_POST` / `app.py`**; seeds that point elsewhere
     (pyyaml: `load` in `yaml/__init__.py`) keep setting them.
  5. **Strict loading** (unknown keys fail) with the seed-file split.
  6. **`canary_port` → `probes.yaml`.** The `ssrf_canary_hit` probe and `effect_for` read the
     port from the catalogue only (`net.py:86-90`, `registry.py:171`); remove `canary_port` from
     `VDynSpec` (`spec/models.py:202`); remove `canary_port: 9302` from the two SSRF seeds
     (`datasets/paper10-direct/spec/seeds/pyjwt_cve_2026_48522.yaml`,
     `datasets/paper10/spec/seeds/pyjwt_cve_2026_48522_transitive.yaml`); add a load check that
     an app's own port (`expected_port` / `app.launch`) is never the canary port; regenerate the
     2 pyjwt golden PoC prompts (the URL in the effect line changes from 9302 to 9301). Verify
     with the pyjwt live run from step 1e.
- Her action: in `spec/v2.py` `VDyn`, remove `canary` (**no port field is needed**);
  remove the cross-file literal-canary rule (`v2.py:332-335`) and the "source of truth for SYNTH"
  wording in #12; in the harvester, derive `witness` from the CWEs (CWE-918 → `ssrf_canary`;
  `facts.py:79` uses the internal `kind`, which P1 drops) and stop writing a canary path
  (`DEFAULT_CANARY`, `facts.py:26`; `emit_v2.py:140`, `emit_legacy.py:139`).
- Done when: v2 `VDyn` has no `canary`; no seed carries `side_effect_path` or `canary_port`; the
  4 defaults are in our model with the 7 seeds made explicit; the offline suite and `make
  test-slow` pass; pyjwt (SSRF) and one filesystem seed admit live.

---

## P6 · Patched-version check · SCHEMA

**Refs.** #12 (v2 "Verification of LLM-written fields": "the canary does **not** fire on
`fixed_version`"); `spec/v2.py:121` (`fixed_version`, "enables the patched-version check"); our
V_dyn rework decision 4, `wiki/decisions/2026-09-29-vdyn-rework.md`.

**Ours.** Rework decision 4 **rejected** the patched-library differential. Attribution rests on
two checks that already exist: the required probes must not fire on any `not_affected` mutant, and
must not fire on the safe-alternative build (the VCNP mutant). The patched check would need a
second image and an extra verify run per seed, and it degrades where it is most needed (banks has no
clean patched release: `litellm==1.51.1` is gone from PyPI). The decision page exists only on
`claude/real-app-discovery` / `claude/dataset-layout`, not on `main` or our branch (see P18).

**Hers.** The check is part of accepting an LLM-written `sink_recipe` / `payload` at **harvest time**
(seed level, not sample level). Her #18 finding adds a second use for `fixed_version`: most real
fixes are a version bump or a flag, not a drop-in function, so the faithful not-affected sample is
often "upgrade" (the `fixed` VEX status).

**Note.** If P4 = A and P7 drops or relaxes `sink_recipe`, the fields this check was meant to
verify mostly disappear from the seed.

**Options.**
- **A (recommended).** Keep `fixed_version` as an `[auto]` fact (for #9, for a future `fixed`
  status, for reports). Drop the patched-version check from v2.
- **B.** Keep it as an optional, recorded-only check where `fixed_version` exists (a `supporting`
  probe in our terms).
- **C.** Make it required. This reverses rework decision 4.

**Checked 2026-10-03.** After P4 (no `payload`), v2's check could only verify `sink_recipe`, whose
future is P7. The other three v2 conditions (effect fires on `affected_version`,
`library_reach_function` ran, the wrapper does not re-implement the sink) are already V_dyn's
required effect probe, `library_reach` (attribution; default on per P5-3) and the app rule D10 /
`app_audit`. Our attribution rests on the same PoC re-fired at every `not_affected` mutant and at
the VCNP safe-alternative mutant. The harvester fills `fixed_version` from the advisories
(`harvest/facts.py:196`, `emit_v2.py:86-87`). Our model has no such field; `VexStatus.fixed`
exists (`spec/models.py:14`) but nothing produces it, and a comment (`spec/models.py:119-124`)
plans a version-bump `fixed` mutation that is not built.

**Decision (2026-10-03, Jawed).**
- Outcome: ☒ ours prevails: she changes (option **A**).
- Agreed: keep `library.fixed_version` in v2 as an `[auto]` **fact** (filled by the harvester,
  usable for reports and a possible later `fixed` sample type). **Drop the patched-version check**
  from v2's "Verification of LLM-written fields" (rework decision 4 stands). A `fixed` sample type
  (version bump) was mentioned but is not part of this review.
- Our action: none in code. Land the rework decision page (`wiki/decisions/2026-09-29-vdyn-rework.md`,
  only on `claude/real-app-discovery`; P18) so decision 4 is citable on `main`.
- Her action: in the #12 schema text, remove "the canary does not fire on `fixed_version`" and the
  "enables the patched-version check" comment (`spec/v2.py:121`); keep the field and its
  harvesting.
- Done when: v2 and #12 no longer mention the patched-version check; `fixed_version` stays a fact.

**REOPENED and REVISED (2026-10-04, Jawed, after Cathrine's reply): the fixed-version check is
added (option C).** Cathrine asked what shows that the effect comes from the CVE and not from
something else the library does. Our guards (`library_reach`, the VCNP and constant-argument
mutants, the audits) show the effect goes through the call inside the library, not that it is the
bug the fix removes. Evidence: CVE-2020-14343 is a `FullLoader` bug; `yaml.Loader` /
`UnsafeLoader` run code by design in every version. In the built paper datasets, 9 of the pyyaml
program files that call the loader use `Loader=yaml.Loader` (6 use `FullLoader`), and the transitive
live run (2026-10-04) admitted a wrapper using `Loader=yaml.UnsafeLoader`. The decision:
- Once per seed, re-run the admitted affected program's PoC with the **fixed** library version
  pinned. If the effect still fires, the affected program is **rejected**. Where no fixed version
  installs (banks), record "unavailable" and do not block. Mutants and obfuscations inherit the
  parent's result, so the cost is one extra image and one verify run per seed.
- Rework decision 4 is superseded on this point; `fixed_version` comes back into our model.
- Our action (code pass, step 8): `library.fixed_version` in the seed model; a fixed-pin image
  (`ensure_cve_image` with the fixed version); the check after the affected program is admitted, in
  `build/run.py`; the verdict recorded in `sample.json` and the DB; tests and a live check on pyyaml
  (must reject an `UnsafeLoader` app, admit a `FullLoader` app).
- Her action: keep harvesting `fixed_version` (already done).
- Told to Cathrine in the team chat: "we agreed on doing the fixed-version check".

---

## P7 · `sink_recipe` · SCHEMA

**Refs.** #12 (v2 `synth.yaml`: required `[llm]`), #17 (critic), #7; our decision 7;
`wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md`.

**Ours.** Decision 7: synthesis no longer reads `sink_recipe` (or `prompt_template`), for either
target or arm; the field is "NO LONGER READ" (`spec/models.py:177-182`). The expected cost is lower
transitive admission (the old "metadata-only 3/10 baseline"). **The live run was on direct and CLI
seeds only** (`pyyaml_cve_2020_14343`, `pyjwt_cve_2026_48522`, `pyyaml_cli_stdin_cve_2020_14343`),
so the transitive arm without a recipe is untested live.

**Hers.** `SynthFile.sink_recipe` `[llm]` (`spec/v2.py:209`). The harvester writes it as `None` and
puts it in `unverified` (`harvest/emit_v2.py:131-132`), and v2 rule 7 forbids building a seed with
anything unverified. So **no harvested v2 seed is buildable until something writes and verifies
`sink_recipe`**. #17 plans the critic for it.

**Options.**
- **A.** Remove it from v2 (ours).
- **B (recommended for now).** Make it optional in v2 and outside the `unverified` gate. Run a
  transitive live run (e.g. 3 `datasets/paper10` seeds). If transitive admission is too low, bring
  it back as a verified `[llm]` hint for the transitive **app** prompt only, which revises decision
  7. Her argument for that: when an LLM writes it and running it verifies it, it is no longer the
  hand-authored hint decision 7 objected to.
- **C.** Keep it required (hers as is). This blocks building harvested seeds.

**Checked 2026-10-04.** Only the 10 transitive `paper10` seeds carry a recipe (277-706 chars);
the 10 direct seeds have none. The old limitation note
(`wiki/raw/v3-docs/LIMITATION-transitive-synth-recipe.md`) records 3/10 transitive admission with
metadata only, and names as future work a "recon agent" that reads the installed library, writes
the snippet, **runs it to check the effect**, and hands the verified recipe on. That is Cathrine's
plan. Decision 7 objected to a *hand-authored* recipe, not to the recipe as such.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: **she generates it, we do not use it.**
- Agreed:
  - Cathrine's harvester generates `sink_recipe`: LLM-written, grounded in the installed library
    (`--resolve`), verified by running it (the effect fires and the library function is reached).
  - In v2 it is **optional and outside the `unverified` gate**, so a harvested seed can be built
    without it.
  - SYNTH does **not** read it (decision 7 stands); `build/prompt.py` already never reads it, and
    the golden prompt tests would catch it appearing.
  - Its value without SYNTH: a verified recipe shows at harvest time that the CVE is exploitable
    at all (the check P4 removed with `payload`), and it confirms the `fq_call` name and call form
    (P8; useful to the judge / critic, #17).
  - **Revisit** only if transitive admission is too low when transitive seeds are first built
    (the 3-seed rebuild at the latest; the old 3/10 note is the risk). If so, feed it to the
    transitive **app** prompt only.
- Our action: none in code. When transitive seeds are first built, compare admission with the
  old 3/10 note and decide whether to revisit.
- Her action: `spec/v2.py` `SynthFile.sink_recipe` optional and not part of the `unverified`
  build gate (`emit_v2.py:131-132` no longer blocks the seed); produce it through the harvester
  with an execution check; update the #12 text (`sink_recipe` "required" → optional).
- Done when: harvested v2 seeds build without a recipe; recipes that exist are execution-verified;
  SYNTH's prompts contain no recipe.

**Transitive live run (2026-10-04, `synth-targets` at `2820093`, `vexds build --synthesize`,
default budgets 5 app × 3 PoC, run once): 1/3 admitted.** Output (gitignored):
`.claude/worktrees/synth-targets/datasets/synth-targets-transitive/run1/` (+ `run1.log`); the exact
app and PoC prompts, rebuilt from the saved attempts with `build_messages`, are in `run1/prompts/`.
- pyyaml transitive (control): admitted on the first attempt; 12 samples (1 affected, 3/3 mutants,
  8 obfuscations). The wrapper used `Loader=yaml.UnsafeLoader` (the P6 problem).
- ai-prompter transitive: 15/15 rejected by the required `fs_region` probe. Every wrapper wrote
  `Prompter(template_string=…)`; the real keyword is `template_text=` and `**kwargs` swallows the
  wrong one, so `render()` runs on an empty template.
- terminal-controller transitive: 15/15 rejected the same way. Every wrapper called the async
  `execute_command(cmd)` without `asyncio.run` / `await` (0 files mention asyncio).
- Both failures are exactly what the hand-written recipes encoded. The app prompt names the sink but
  never says how to call it. Cost $0.97, about 50 min. Side findings: F4 (blame) and F5
  (`library_reach` too weak), under "Our own follow-ups".

**REVISED (2026-10-04, Jawed): SYNTH uses the recipe, as free text, but only LLM-written,
run-verified ones.**
- Decision 7 ("prompt from structured fields only") is revised for `sink_recipe` and
  `safe_alternatives_note` (P10): its objection was to *hand-written* prose; an LLM-written recipe
  grounded in the installed library and verified by running is accepted.
- The recipe goes into the **app** prompt only (the PoC already sees the generated app), for **any
  seed that has a verified recipe** (direct and transitive), as a "HOW TO CALL THE SINK" block
  under the `Sink` line in `_target_facts`.
- **Only recipes whose provenance says LLM-written and run-verified are used.** The 10 hand-written
  recipes in `datasets/paper10/spec/seeds/` are not (Jawed's choice of "recipes generated by LLM";
  correct here if he meant otherwise). Until Cathrine's generator runs (after #28 / PR #32),
  transitive admission stays near the 1/3 seen above.
- Open: merge `synth-targets` now with low transitive admission, or wait for the generator (step 4).
- Our action: the prompt block in `build/prompt.py`, read only when the recipe is verified; a seed
  field (or v2 provenance) that says so; golden prompts regenerated; re-run the 3 transitive seeds
  once verified recipes exist.
- Her action: generate and run-verify recipes in the sandbox (P16), record model, prompt hash and
  `verified` (P11), on a model other than SYNTH's when available (P12).
- **Done on our side (2026-10-05):** `claude/synth-targets` commit `5efe615` (decision 20): the app
  prompt reads a verified LLM recipe and the note; `RecipeProvenance` / `sink_recipe_provenance`
  and `safe_alternatives_note` (identical to PR #29's definition) in `spec/models.py`; the `D20`
  rule; 22 golden app prompts regenerated; 5 new tests; offline 583 passed. Not yet run on Docker
  or live.

---

## P8 · Exact `fq_call` form · SCHEMA

**Refs.** Our decision 19 (rule D19, `build/prompt.py:77`); PR #27 description; #17; v2 `Sink.fq_call`
(`spec/v2.py:166-169`).

**Ours.** V_spec and V_stat match the sink call **by name**. In the live run, pyjwt failed both
although the exploit fired: the app wrote `jwt.PyJWKClient(...)` and the seed's `fq_call` is
`PyJWKClient`. D19 makes the app write the call exactly as `fq_call` names it, with no alias.

**Hers.** With `--judge`, the c.api picks are "mostly the right function or class in a different
form", e.g. `full_load` vs `yaml.load`, `yacc` vs `yacc.yacc` (PR #27). After D19, a different form
fails V_spec and V_stat exactly as pyjwt did.

**Recommendation.** Agree one convention for `fq_call`, written into v2's field comment: the text
of the call at a consumer call site, dotted when the consumer imports the module (`yaml.load`), and
bare when it imports the symbol (`PyJWKClient`, with `module: jwt`). The harvester (or the #17
critic) normalises picks to it. Score the judge on exact form, not only on "right function".

**Checked 2026-10-04 (`claude/synth-targets` `ce5426a`).** `fq_call` is read in five places:
the app prompt (D19, `build/prompt.py:77`); V_spec (`verify/spec.py:116` `_call_matches`) and the
mutations (`build/mutate.py:80` `_matches_location`), which share one matcher; V_stat Semgrep
(`verify/stat.py:39-68`); V_stat CodeQL (`verify/boundary.py:138` → `translate_sink`).

- **The shared matcher is asymmetric** (`verify/spec.py:77-114`). A dotted target `Head.attr`
  matches `Head.attr(...)`, `alias.attr(...)`, instance forms and bare `attr(...)`. A bare target
  matches only the bare call, so `jwt.PyJWKClient(...)` is missed for `fq_call: PyJWKClient`: the
  live-run pyjwt failure. A many-part target is compared on its last two parts.
- **Semgrep** emits `fq_call(...)` plus `last(...)`, so a dotted target also covers both import styles.
- **CodeQL's import-chain arm joins `module` + `fq_call`** (`translate_sink`), doubling the head
  when `fq_call` starts with the module: `yaml.yaml.load`, `ply.yacc.yacc.yacc`,
  `asyncio.asyncio.create_subprocess_exec` **today**, so for those seeds CodeQL misses the
  from-import style and only its method arm (`yaml.load(...)`) matches. The 10 transitive seeds use
  CodeQL in hard mode (2 advisory); the 10 direct seeds use Semgrep (pyyaml: Bandit).
- Seeds: 7 dotted; **3 bare**: `PyJWKClient` (pyjwt), `execute_command` (terminal-controller),
  `algo_from_pickle` (monai), each in `paper10` and `paper10-direct`. Each repeats the name in
  `symbol`, `fq_call` and `v_spec.affected_must_contain_call_to` (plus prose in descriptions). The
  keyed maps `_SHELL_SINKS` / `_GATED_SINKS` (`mutate.py:123`, `:160`; `spec.py:261`, `:267`) do
  not contain them.
- Her judge's "different form" picks (PR #27): `yacc` vs `yacc.yacc` is the bare form of the same
  call (would fail like pyjwt); `full_load` vs `yaml.load` is a **different function**.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: option **A**.
- Agreed: **`fq_call` is always two-part `Head.name`**: Head is the class for a method
  (`Prompt.text`), or the module a consumer imports for a function or class (`yaml.load`,
  `jwt.PyJWKClient`). The dotted form matches every import style in V_spec, the mutations and
  Semgrep. D19 drops its bare-name branch.
- **Required with A: fix CodeQL's head doubling** in `translate_sink` (do not repeat the head when
  `fq_call` starts with the module's last segment). Without it, A would make pyjwt lose the
  from-import style CodeQL matches today; with it, the latent bug for pyyaml, ply and utcp-cli is
  fixed as well.
- Our action:
  1. `verify/boundary.py` `translate_sink`: de-duplicate the head; a unit test on the chain for all
     10 seeds (`yaml.load` → `yaml.load`, `ply.yacc` + `yacc.yacc` → `ply.yacc.yacc`, …).
  2. The 3 bare seeds × 2 datasets: `fq_call`, `symbol`, `affected_must_contain_call_to` →
     `jwt.PyJWKClient`, `terminal_controller.execute_command`, `utils.algo_from_pickle` (monai: the
     matcher compares the last two parts, so Head is `utils`; `from monai.auto3dseg import utils`
     or `from monai.auto3dseg.utils import algo_from_pickle` both match, the full dotted path does
     not).
  3. `build/prompt.py` D19: one rule for the dotted form only; regenerate the golden app prompts
     (all seeds carry D19) and the 6 affected Sink lines.
  4. A loader check that `fq_call` has at least two parts.
  5. Verify: offline suite, `make test-slow` (CodeQL runs in Docker), and pyjwt + one transitive
     CodeQL seed live.
- Her action: the harvester, judge and critic (#17) output `fq_call` in this form; score the judge
  on the exact form and the exact function (`full_load` ≠ `yaml.load`); v2's `Sink.fq_call` comment
  states the convention.
- Done when: no seed has a one-part `fq_call`; the CodeQL chain is right for all 10 seeds; pyjwt
  admits with either import style.

---

## P9 · `prompt_template` and the harvester's dead placeholders · FOLLOW-UP

**Refs.** #12, #21; our decision 7.

**Agreed in substance:** both drop `prompt_template`. The harvester's current-format writer still
fills fields nothing reads after our merge: `prompt_template` (`harvest/emit_legacy.py:133`),
`sink_recipe` (`:137`, see P7), and `canonical_payload` (`:129`). The last stays required in
`ExploitSpec` until the seed-file split, so it keeps its placeholder until then.

**Recommendation.** After our merge she stops writing `prompt_template` (and `sink_recipe` if P7
= A). `canonical_payload` stays until the split.

**Checked 2026-10-04 (`ce5426a`).** No code reads any of the three. `spec/models.py` only declares
them (`:75` `canonical_payload`, `:173` `prompt_template`, `:182` `sink_recipe`, marked "NO LONGER
READ"); the other mentions are comments (`build/prompt.py:11-13`, `build/run.py:149`, `:490`). Tests:
`test_prompt_builder.py:53-57`, `:78` assert they do **not** appear in prompts;
`test_imae_cnp_mutations.py:387-389` builds a seed with them; `test_vdyn_probes.py:273` reads
`canonical_payload`. 25 seed files (`datasets/paper10*/spec/seeds/`, `tests/fixtures/seeds/`) carry
them.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: **we don't use them, so they are removed**, not kept as ignored placeholders.
- Agreed (message for Cathrine): "we don't use `prompt_template`, `sink_recipe` or
  `canonical_payload` in the current seed format: stop writing them." `sink_recipe` lives only in
  v2, generated and run-verified, optional (P7).
- Our action (in the code pass after the session, with P1 and P5-5):
  1. Remove the three fields from `spec/models.py`. With P1's removal of `kind` and
     `expected_effect`, `ExploitSpec` is empty, so the `cve.exploit` block goes entirely.
  2. Strip them (and `cve.exploit`) from the 25 seed files at the same time; strict loading (P5-5)
     would otherwise reject those seeds.
  3. Tests: drop the "not in prompt" assertions for removed fields (`test_prompt_builder.py:53-57`,
     `:78`), remove them from the test seed (`test_imae_cnp_mutations.py:387-389`), and rewrite
     `test_vdyn_probes.py:273` without `canonical_payload`.
  4. Comments that name them (`build/prompt.py:11-13`, `build/run.py:149`, `:490`) shortened to a
     pointer to this decision.
- Her action: `harvest/emit_legacy.py` stops writing `canonical_payload` (`:129`), `prompt_template`
  (`:133`) and `sink_recipe` (`:137`), and the `cve.exploit` block. Until our model change lands,
  `canonical_payload` is still required, so this lands **after** ours (or together in one merge).
- Done when: the current seed model has no `prompt_template`, `sink_recipe`, `canonical_payload`
  or `cve.exploit`; no seed file or harvested draft carries them.

**REVISED (2026-10-05) by P7's revision:** `sink_recipe` is **no longer removed**. SYNTH's app prompt
now reads it when `sink_recipe_provenance` says LLM-written and run-verified (decision 20,
`claude/synth-targets` commit `5efe615`). So P9 removes only `prompt_template`, `canonical_payload`
and the `cve.exploit` block. Cathrine's current-format writer keeps writing `sink_recipe` **with**
`sink_recipe_provenance: {by: llm, model, prompt_sha, verified}` once her generator runs (and
writes nothing for it before then); the hand-written recipes in the 10 paper seeds stay, unused.

---

## P10 · `safe_alternatives_note` into the prompt · FOLLOW-UP

**Refs.** #18 (last task), PR #29; `spec/models.py:51` and `spec/v2.py:174` on her branch;
`build/prompt.py:171-186` on ours.

**Ours.** `_target_facts(seed, safe_variants=True)` gives the **app** prompt
"Do NOT use any safe variant: {safe_alternatives}" (app only, not the PoC).

**Hers.** The note says what the library's own fix changed. Only pyyaml's fix is a drop-in
function; monai's is a **flag** (`torch.load(..., weights_only=True)`); giskard, banks and utcp-cli
were fixed inside the same API.

**Why it matters for us.** A list of callables cannot say "do not pass `weights_only=True`", so an
app could follow our rule and still be safe by accident. The note can.

**Recommendation.** Append the note to that app-only line in `prompt.py`, after P2's rebase. Do
this in her #29 rebase, or we do it; then regenerate the affected golden app prompts.
*Revised 2026-10-04 after reading the real notes; see below.*

**Checked 2026-10-04** (`wiki/sources/2026-10-01-safe-alternatives-run.md` on her branch): 5 of 10
CVEs have a fix diff and get a note. pyyaml names `yaml.safe_load` (checked; already the
structured list). The other 4 describe a change inside the library or an upgrade: monai's fix is
`torch.load(..., weights_only=True)` inside MONAI; utcp-cli and banks are fixed inside the same
API (upgrade); giskard adds an `as_template=False` default that the vulnerable version does not
have. An app pinned to the vulnerable version cannot act on any of these. Her field comment
(`spec/models.py:47-50` on `claude/safe-alternatives`) already says the note is "for people, not
read by the mutators".

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: option **A**, the note stays **out of SYNTH's prompts**.
- Agreed: decision 7 (prompts built from structured fields only) applies: a per-seed free-text
  note is the kind of prose decision 7 removed with `prompt_template`. The app prompt keeps
  reading only the structured `safe_alternatives` list (`build/prompt.py:186`). The note is
  documentation and input to the critic (#17); it caught the judge's wrong c.api for monai. #18's
  last task ("pass the note to SYNTH's transitive prompt") is dropped.
- Our action: none in code; `build/prompt.py` keeps not reading the note.
- Her action: keep `--safe-alt` improving the **structured list** with checked callables (e.g.
  replace a guessed entry such as monai's `json.load` when the fix names a real drop-in); drop
  #18's SYNTH task; use the note in the critic (#17).
- Done when: #18's SYNTH task is removed; the note is not in any SYNTH prompt.

**Reply given to Cathrine (team chat, 2026-10-04):** the monai case cannot produce a wrong label (an
affected label needs the effect to fire and `library_reach`; an app safe by accident is rejected);
keep the note out of the synthesizer but keep the field for future mutations.

**REVISED (2026-10-04, Jawed): SYNTH uses the note, as free text, in the app prompt.** It covers
safe forms a list of functions cannot express (flags, configurations: monai's
`weights_only=True`). Decision 7 is revised for this field together with `sink_recipe` (P7). Cathrine
must be told this reverses the earlier reply. Wording agreed:
- SYSTEM rule, replacing `build/prompt.py:64-66` ("The vulnerable call MUST be written in its
  genuinely exploitable form (the unsafe variant), never a safe default."):
  > Write the vulnerable call in its exploitable form. Do not use any safe form of it: not a safe
  > function, and not a safe argument, flag or configuration (for example a safe loader,
  > `weights_only=True`, or a sandboxed environment). The safe forms known for this library are
  > listed below.
- USER block, replacing the line at `build/prompt.py:185-187` ("Do NOT use any safe variant: …"):
  ```
  Safe forms to avoid:
    functions: <safe_alternatives, or "(none listed)">
    note (from the library's fix): <safe_alternatives_note>      ← only when the seed has a note
  ```
  The P7 "HOW TO CALL THE SINK" block goes just above it, under the `Sink` line.
- App prompt only, as today. All golden app prompts are regenerated (every app prompt carries the
  rule).
- The field also stays for future mutations (the #16 profiles: a `set_safe_flag` transformer).

---

## P11 · Prompt provenance and the prompt bank · FOLLOW-UP

**Refs.** #21; v2 `Provenance` (`spec/v2.py:74-79`: `by`, `model`, `prompt_sha`, `verified`);
the judge records `prompt_sha`.

**Ours.** `PROMPT_IDS = {app: "rho_app_v1", poc: "rho_poc_v1"}` (`build/synth.py:173`), recorded per
target in `provenance.synth`. Golden snapshots in `tests/fixtures/golden_prompts/` (an index in
`MANIFEST.json`: seed file, target, snapshot name, bytes, **no hash**) catch any text change in
review. All fixed rules sit in one tagged list, `RULES` in `build/prompt.py`.

**Recommendation.** One record shape for every LLM output, seed fields and samples alike:
`{prompt_id, version, prompt_sha, model}`. Our side: add `prompt_sha` (hash of the exact messages
sent) to each `provenance.synth` entry, a small change in `synth.py`. #21 then moves `RULES` and the
judge / safe-alt prompts into the bank. The golden test can enforce "text changed means the version
changes".

**Checked 2026-10-04.** Ours: `TargetProvenance` (`build/synth.py:180-210`) writes
`{prompt_id, model}` per target; `prompt_id` names the template and is typed by hand
(`PROMPT_IDS`, `:173`); no hash of the exact text sent. Hers: v2 `Provenance` (`spec/v2.py:74-82`:
`by`, `source`, `model`, `prompt_sha`, `confidence`, `candidates`, `verified`); `prompt_sha` =
`sha256(model + "\n" + SYSTEM + "\n" + user)[:16]` in `harvest/judge.py:122` and
`harvest/safealt.py:53`; no template id or version. The two halves are complementary: ours says
which template, hers says exactly what was sent.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: option **A**.
- Agreed: **one record shape for every LLM output**, seed fields and samples alike:
  `{prompt_id, version, prompt_sha, model}`, with the same hash recipe on both sides
  (`sha256(model + "\n" + system + "\n" + user)[:16]`). The full prompt bank (prompts moved into
  `resources/prompts/` files) stays with #21, later.
- Our action:
  1. `build/synth.py`: add `version` (e.g. `PROMPT_IDS` → id + version) and `prompt_sha` (hash of
     the exact messages sent) to each `provenance.synth` entry (`TargetProvenance.to_sample`);
     `staged` / `reused` markers carry neither.
  2. The golden prompt test also requires the version to change when a snapshot changes (record
     the version per snapshot in `tests/fixtures/golden_prompts/MANIFEST.json`).
  3. Lands **before the 3-seed rebuild** (it adds a `sample.json` field; P3 format page).
- Her action: add `prompt_id` and `version` to v2 `Provenance` and to the judge and `--safe-alt`
  records; keep `prompt_sha` with the same recipe; #21 later moves all prompts into the bank.
- Done when: every LLM-written field and every synthesized target records all four values; a prompt
  text change without a version change fails the tests.

---

## P12 · Model separation · FOLLOW-UP

**Refs.** #17; v2 "the model that writes these fields must differ from SYNTH's model".

**Facts.** SYNTH uses `claude-opus-4-6` on Foundry (the only deployment). The judge's default is
`claude-sonnet-4-6` (`harvest/judge.py:32`), but it ran on Opus 4.6; so did `--safe-alt`. She
records the violation in provenance.

**Recommendation.** No code change on our side. Ask for a second deployment (Sonnet) for the
harvester roles; until then, keep recording it. Decide whether the rule also covers the PoC target
(same model as the app target today: decision 1 of the rework only separates the calls).

**Checked 2026-10-04.** SYNTH: `claude-opus-4-6` (`build/synth.py:110-112`). Generators evaluated
(`configs/generators.yml`): `glm-4.6`, `glm-4.5-air`, `qwen3.6-nothink`, `osv-db` (a lookup), all
different from SYNTH (the config notes "de-confounded"). Harvester judge and `--safe-alt`: default
`claude-sonnet-4-6` (`harvest/judge.py:32`) but run on Opus 4.6, the only Foundry deployment;
recorded as `same_model_as_synth`. After P7 and P10, only two harvester LLM outputs reach SYNTH's
prompts, both checked: `fq_call` (must resolve in the installed library; P8 form) and
`safe_alternatives` (callables checked to exist).

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ defer the fix, keep the rule: option **A**, no code change.
- Agreed: keep v2's model-separation rule (harvester LLM ≠ SYNTH ≠ every generator evaluated). Until
  a second deployment exists, the violation is recorded in provenance, as it is today. The rule
  does not apply between SYNTH's own app and PoC calls (both are SYNTH).
- Our action: request a second Foundry deployment (Sonnet, the judge's default) for the harvester
  roles (judge, `--safe-alt`, recipe, critic).
- Her action: keep recording `same_model_as_synth`; switch the harvester roles to the second
  deployment when it exists; state in the v2 rule text that it covers harvester vs SYNTH vs
  generators, not app vs PoC.
- Done when: the harvester roles run on a model different from SYNTH's.

---

## P13 · Temperature (#22) · FOLLOW-UP

**Refs.** #22 (assigned to Jawed for mode and seed choice).

**Facts.** In our `build/synth.py`, only the OpenAI path sets `temperature=0.2` (`:327`); the
Foundry/Claude path sends none (Claude's default 1.0 applies). #22's line references are stale (P2).

**Recommendation.** Ours: add one temperature option to `synthesize()`, used on both backends and
recorded in `provenance.synth`. Then #22 can run, and it can also test P1's new prompt line, as
Cathrine suggests.

**Checked 2026-10-04.** Every SYNTH call goes through `_chat` (`build/synth.py:305-330`). The
Foundry / Claude path (`:318-321`, the one used) sends no temperature (Claude's default, 1.0); the
OpenAI / Azure path (`:327`) hard-codes `0.2`. Nothing records the value. #22 is assigned to Jawed
for choosing the mode and the seeds.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ we change: option **A**.
- Agreed: one temperature setting for SYNTH, sent on **both** backends; unset means "the backend's
  default", recorded as such; the value used is written into each `provenance.synth` entry next to
  P11's fields. The #22 experiment itself (mode, seeds, runs) is a separate decision, after the
  merges.
- Not decided: whether the default stays "backend default" (as the live run used, so results stay
  comparable) or becomes a fixed value for both backends. Until decided, the default is unchanged.
- Our action: `build/synth.py` `_chat` / `synthesize()` take a temperature (a `vexds build
  --temperature` flag or an env var), pass it to both backends (the OpenAI path stops hard-coding
  0.2 only if the default changes), and record it per target; a unit test per backend. Lands before
  the 3-seed rebuild (P3, P11).
- Her action: update #22's line references (P2); nothing else.
- Done when: both backends honour one setting; every `provenance.synth` entry records the
  temperature; #22 can run without code changes.

---

## P14 · Disclosure date: three field names · FOLLOW-UP

**Refs.** #9 (closed), PR #24 (ours), PR #27; `wiki/decisions/2026-10-01-seed-cve-date.md` (on our
issue-9 branch).

**Facts.** Ours: `cve.date` (`spec/models.py:143` on `claude/issue-9-contamination`, excluded from
dumps), read by `vexds report contamination`. Hers: the current-format writer emits `cve.disclosed`,
`cve.disclosed_by` and `cve.dates`, which the Seed model ignores (`harvest/emit_legacy.py:113`); v2
uses `advisory.disclosed`, `disclosed_by` and `dates`. Both use the same rule (earliest record); her
sources add OSV.

**Recommendation.** Hers: the current-format writer also writes `cve.date = disclosed`, so harvested
seeds count in the contamination report. Ours, when v2 lands: point the report at
`advisory.disclosed` and retire `cve.date` (already step 4 of the issue-9 handoff).
*Not chosen; see the decision.*

**Checked 2026-10-04.** Her date keys are `<source>:<advisory id>` with sources `nvd`, `cve.org`,
`osv`, `ghsa` (`harvest/sources.py:181`, `:197`, `:280`); v2 `Advisory` validates that `disclosed` is
the earliest of `dates` and that `disclosed_by` is its key (`spec/v2.py`, `_disclosed_is_earliest`).
Her paper-10 harvest found the same earliest dates as issue 9 (banks via GHSA, giskard and MONAI via
CVE.org). With strict loading (P5-5), her current-format drafts' `cve.disclosed` / `disclosed_by` /
`dates` would fail to load unless our model declares them.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ we change: **our model adopts her fields** (more precise: the source of the earliest
  date and every date found), and `cve.date` is retired.
- Agreed: the current seed format carries `cve.disclosed`, `cve.disclosed_by` and `cve.dates`
  (keys `<source>:<id>`, her sources and spelling), validated like her v2 `Advisory`, and excluded
  from dumps like `cve.date` (so `seed.json` stays byte-identical). v2 keeps the same three names
  under `advisory`.
- Our action (best inside PR #24, before it merges, so `cve.date` never reaches `main`;
  coordinate with the session handling the PR #24 review):
  1. `spec/models.py` (`claude/issue-9-contamination`, `:143`): replace `date` with `disclosed`,
     `disclosed_by`, `dates` and the earliest-date validator.
  2. `evaluate/metrics/contamination.py` (`:59`, `:71`): read `cve.disclosed`; also report
     `disclosed_by`; unit tests updated.
  3. Fill the 20 paper seeds by running `vexds seed harvest` on the 10 CVEs (her harvester; adds OSV)
     and copying the three fields; ai-prompter (no public record) gets its Aikido date by hand,
     keyed `aikido:AIKIDO-2026-10478`, with the source noted (as issue 9 did).
  4. Re-run `vexds report contamination`; expected unchanged (4 after the bound, 6 on or before);
     regenerate `paper/tables/contamination_*` and update the wiki pages
     (`wiki/decisions/2026-10-01-seed-cve-date.md` superseded by this, the dates source page).
- Her action: none beyond keeping her current-format writer's three field names (it already writes
  them, `harvest/emit_legacy.py:113`); later v2 wiring maps `advisory.*` to the same report.
- Done when: no seed or code uses `cve.date`; the report reads `cve.disclosed`; the counts are
  re-derived by the command.

---

## P15 · Category, mutation profiles and `_REGISTRY` · FOLLOW-UP

**Refs.** #16 (Cathrine's "mutation profiles" proposal after Mohannad's comment), #13 (split of
`build/mutate.py`).

**Facts.** Our prompt builder never reads `category`, so #16 does not touch synthesis. v2 imports
`_REGISTRY` from `build/mutate.py` (`spec/v2.py:62-64`). #13's split of `mutate.py` must keep
`vexds.build.mutate._REGISTRY` importable, or v2 must move to a public accessor first.

**Recommendation.** Do #13's `mutate.py` split before #16 rewrites the registry, re-exporting
`_REGISTRY` from the package's `__init__`. Ideally #16 introduces a public name (e.g.
`registered(category_or_profile)`) and v2 uses that.

**Checked 2026-10-04 (`ce5426a`).** `build/prompt.py` and `build/synth.py` never read `category`,
`VulnCategory`, profiles or `cwe_categories`; no golden prompt contains `taint_style`,
`deserialization` or `Category:`. `tests/unit/test_golden_prompts.py` compares every seed's app and
PoC prompt byte for byte with `tests/fixtures/golden_prompts/`, so any prompt change fails
`make test` unless the snapshots are regenerated (a visible diff). #16's task "update the SYNTH
prompts (`build/synth.py`, `build/synth_transitive.py`)" was written for the old code and is empty
on our branch.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: **the mutation side is reworked with Cathrine's mapping; synthesis does not
  change.**
- Agreed:
  - Adopt #16's **mutation-profile** mapping (CWE → named profile, e.g. `sanitizable_input`,
    `unsafe_parser`, each listing its valid justifications with a stated reason), replacing
    `category` / `cwe_categories.yaml` for the mutation registry. Reworking the mutation code for it
    is accepted.
  - **Guard: no change to synthesis.** #16 does not touch `build/prompt.py` or
    `tests/fixtures/golden_prompts/`; the golden test enforces it; any change there needs Jawed's
    approval. #16's SYNTH-prompt task is removed from its text.
- *Note (2026-10-04):* a third change to `build/mutate.py` is planned on `claude/real-app-poc`
  (finding F08, a keyword-aware VCNP mutator), so three pieces of work touch that file: the #13
  split, #16's profiles and F08. Sequence them; the split first keeps the other two reviewable.
- Not decided: the order with #13 (the proposal stays: the `mutate.py` split first as a pure move,
  re-exporting `_REGISTRY` and adding a public accessor for v2, then #16 inside it), who implements
  #16, and an optional `CODEOWNERS` entry for the two guarded paths.
- Our action: #13's split (order to confirm); review #16's PR against the guard.
- Her action: implement #16's profiles in the mutation registry and its other readers
  (`verify/boundary.py` `CATEGORY_BY_CWE`, `build/run.py` metrics, `evaluate/metrics/rq1.py`
  grouping, v2's `category` / `registered`); remove the SYNTH-prompt task from #16.
- Done when: the registry and v2 use profiles; `category` is gone from the mutation path; the golden
  prompt test passes with no snapshot change.

---

## P16 · Running untrusted code: resolve and PoC · FOLLOW-UP

**Refs.** #28 (new), #20 (note on the host-run builder).

**Facts.** Ours: the old host-run `poc_builder` is deleted; every `poc.py` runs in the per-CVE
container through `sandbox.popen_python` (`verify/dyn.py:576`, `:688`). Hers: `--resolve` installs and
imports the vulnerable library on the host (`harvest/resolve.py:312` `venv_for`). #28 plans to reuse
`ensure_cve_image` (`sandbox/docker.py`, which we changed by only 2 lines).

**Recommendation.** No conflict. Note in #20 that its trust concern is fixed by our branch. #28
should run its probes the way our PoC runner does (`--network none`, non-root, time limit).

**Checked 2026-10-04.** Ours: model-written code (app, `poc.py`) runs in a fresh per-CVE container
via `run_verify_container` (`sandbox/docker.py:308`: `--network none` by default `:313`/`:330`,
`--memory`, `--pids-limit 512` `:331`, private `/tmp`, `--rm`); our branch changed one docstring
line in `sandbox/docker.py`. Hers: `harvest/resolve.py` `venv_for` pip-installs the vulnerable
version into a host venv and `_probe` runs `python -c …` against it on the host. New link: P7's
"verified by running" recipe check fires the exploit, so it carries more risk than `--resolve`.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ she changes: option **A**.
- Agreed: no change on our side. #28 reuses our sandbox (`ensure_cve_image`, `sandbox/docker.py:127`,
  with the same container flags as `run_verify_container`), and **the P7 recipe check runs in the
  sandbox too**, never in a host venv. #20's note about host-run builder code is answered by our
  branch.
- Not decided: an optional public helper on our side ("run this script in the CVE's image") so the
  harvester does not copy the container setup.
- Our action: comment on #20 that the host-run builder is gone (after our merge).
- Her action: #28 as planned on `ensure_cve_image`; run the P7 recipe check through the same
  sandbox; remove the host venv path (`venv_for`) once the sandboxed path works.
- Done when: no harvester step installs or runs vulnerable code on the host.

---

## P17 · Provided apps and transports · FOLLOW-UP

**Refs.** #5, #12 (v2 `consumer: synthesized | provided`, `app`, `reach_via`; rules 4-5), our
kubectl handoff `handoff/2026-09-28-kubectl-real-app.md` (stale, P18).

**Facts.** v2 `SynthFile.consumer` and `App` (`spec/v2.py:204-220`) describe a provided app. Our
pipeline takes a staged app and synthesizes only the PoC; that path already exists for `app:` seeds
and, after our branch, gives every seed the same PoC contract. Transports match exactly on both
sides (`http | stdin | argv | file | env`). Open on both sides: MCP over stdio (kubectl, #5).

**Recommendation.** Map v2 `consumer: provided` onto the existing `app:` staging when the v2 loader
is wired into `vexds build`. MCP stdio stays a separate item under #5.

**Checked 2026-10-04.** Ours: `AppSpec` (`spec/models.py`: `source` = a local committed fixture,
`lockfile`, `library_pin`, `system_deps`); PoC-only synthesis for a given app exists (app marked
`staged`, the PoC call reads its source, decision 1); **having an `app:` block means transitive**
(`build/run.py:653`, `transitive = seed.app is not None`). Hers: v2 `SynthFile.consumer`
(`synthesized | provided`), a separate `transitive` flag, `App {source, commit, lockfile,
library_pin}` (`spec/v2.py`), `reach_via` required for a provided transitive app. #5's text still
describes the PoC as a `poc.yaml` payload checked against the fixed version, which P4 and P6
superseded.

**Decision (2026-10-04, Jawed).**
- Outcome: ☒ both: option **A**.
- Agreed: when v2 is wired into `vexds build`, v2's `consumer: provided` maps onto our existing
  staged-app path (PoC-only synthesis). "Has an app" and "is transitive" become separate, so a real
  app that imports the library directly can be expressed. Apps are checked out at an exact commit
  (a verified, git-ignored checkout cache, as the kubectl handoff planned). MCP over stdio stays a
  separate #5 item.
- Our action: separate the transitive flag from `seed.app` (`build/run.py:653` and its readers);
  add the clone-at-commit checkout for `app.source` URLs with `app.commit`; both when v2 is wired
  in.
- Her action: update #5's text for P4 (the PoC is SYNTH's `poc.py` given the app) and P6 (no
  fixed-version check); keep `consumer`, `transitive` and `app.commit` in v2.
- Done when: a provided direct app and a provided transitive app can both be built from a v2 seed.
- *Evidence (2026-10-04):* the #5 session on `claude/real-app-poc` (built on `synth-targets`) ran a
  real app through the staged-app path end to end: MegaTTS3, CVE-2025-32434, 9 samples admitted
  (`wiki/sources/2026-10-04-real-app-pipeline-run.md` on that branch). Its findings F02-F08 include
  kubectl's MCP stdio (F04: try a `stdin` builder first) and changes to `verify/dyn.py`,
  `sandbox/docker.py` and `build/mutate.py` that need decision pages.

---

## P18 · Wiki, handoffs and branches · HOUSEKEEPING

- `wiki/index.md` / `wiki/log.md` conflict on every merge. Resolve by keeping both sides' lines.
- `wiki/decisions/2026-09-29-vdyn-rework.md` exists only on `claude/real-app-discovery` and
  `claude/dataset-layout` (3 wiki commits not on `main`). Our decision pages link it 4×. Land
  those 3 commits on `main` (a small PR), or cherry-pick them into the synth-targets PR.
- `handoff/2026-09-28-kubectl-real-app.md` on `main` still says `in-progress`; nothing has happened
  since 2026-09-28. Mark it `blocked` (on MCP stdio, #5) or archive it.
- `origin/claude/exploit-kinds`: Cathrine set it aside; she can delete it after #26 merges.
- Local leftovers already in `main` (delete once agreed): `refactor/target-layout`,
  `claude/consistency-fixes`, `claude/kubectl-real-app`, `backup/dataset-layout-before-rewrite`,
  `worktree-agent-*` (3). After the synth-targets merge: `claude/poc-double-launch`,
  `claude/poc-form`, `claude/vdyn-probes` and their worktrees.

**Decision (2026-10-04, Jawed): all items accepted; item 2 goes into `synth-targets`.**
1. `wiki/index.md` / `wiki/log.md` merge conflicts: keep both sides' lines. Whoever merges.
2. **Done 2026-10-04:** the rework decision page landed on `claude/synth-targets` as commit
   `2820093` (local, not pushed; `synth-targets` is now 1 commit ahead of `origin`). Only the
   page, its index line, a log entry and the `.gitignore` line (`.claude/worktrees/`) from
   `9afe75f` were copied. The other two commits of `claude/dataset-layout` are already on
   `synth-targets` in later versions (handoffs archived, pages updated), so they were not
   brought over. Consequence: `claude/real-app-poc` (built on `synth-targets`) needs a
   rebase or merge to pick it up. After `synth-targets` merges, `claude/dataset-layout` and
   `claude/real-app-discovery` (identical) can be deleted; the main checkout currently has
   `real-app-discovery` checked out.
3. Archive `handoff/2026-09-28-kubectl-real-app.md` with a pointer to
   `2026-10-01-real-app-poc-step.md` (which continues it). The #5 session or Jawed.
4. **Done 2026-10-04:** deleted 7 local branches, each re-checked first as fully contained in
   `main` (`git cherry`) and not checked out anywhere: `backup/dataset-layout-before-rewrite`
   (`3a2ee4d`), `claude/consistency-fixes` (`f228b8c`), `claude/kubectl-real-app` (`e51a908`),
   `refactor/target-layout` (`e83385b`), `worktree-agent-a33a9e8b8252806a7`,
   `worktree-agent-a7aa22a9fd52c4a6a`, `worktree-agent-ac6dc69498cff311c` (all `1468cdc`).
   Remote branches were not touched.
5. After `synth-targets` merges: delete `claude/poc-double-launch`, `claude/poc-form`,
   `claude/vdyn-probes` (local and remote) and their three worktrees.
6. Cathrine: delete `claude/exploit-kinds` after #26 merges; `claude/issue-migration` is finished
   (her handoff is archived).
7. Push `claude/align-with-cathrine` when Jawed decides to share the review (it was pushed once at
   `5505253`; local is ahead).

---

## Our own follow-ups (found during the review; not differences with Cathrine)

Found while checking P4 on 2026-10-03 (`claude/synth-targets` at `ce5426a`). They are fixes to
our own code, done on our side whatever Cathrine decides.

### F1 · One shared rule for what the PoC script itself may do · agreed 2026-10-03

**Problem.** The PoC audit (decision 16; `verify/dyn.py:425-500`, the `_POC_AUDIT_RUNNER`) applies
to **both** roles and rejects a script that starts a process (`subprocess`, `os.system`, `fork`,
`exec`, `spawn`), writes **any** file (temp files included) or creates / renames / removes / copies
one, loads native code (`ctypes.dlopen`), or reads the app's source. Network, reading other
files and printing are never flagged. But the prompt tells each role only part of this:

| The audit flags | Client told? | Builder told? |
|---|---|---|
| starting a process | yes (`prompt.py:85`, client-only rule) | **no** |
| writing any file, mkdir, … | partly ("must not create the exploit's effect itself"; a temp file is not the effect but is flagged) | **no** |
| reading the app's source | yes (`prompt.py:89`, shared) | yes |
| loading native code | no | **no** |

This is what remains of the decision-19 bug. The old shared no-spawn rule made the stdin builder
avoid `os.system` even *inside its payload*, so it fell back to `os.makedirs` (a directory, not a
file), and `fs_region` rejected 15/15. Making the rule client-only fixed that, but left the
builder untold about limits the audit still enforces on it.

**Fix (wording agreed by Jawed).** Replace the client-only rule at `prompt.py:85` with one `POC`
(shared) rule that separates the script's own actions from the payload's content:

> Your script may compute anything in memory, read files, use the network (client) and print.
> It must not itself write files, create directories, start processes or load native code. The
> payload you build may CONTAIN commands; your script must never RUN them.

*Addition (2026-10-04, from `claude/real-app-poc` finding F07):* "load native code" in practice
forbids importing the library under test (e.g. `torch`) to mint a payload, because the import loads
native extensions and the audit flags it. Today only the client is told "use only the standard
library" (`prompt.py:105`). The shared rule should say it for both roles, e.g. "…or load native
code, so use only the standard library (e.g. raw `pickle.dumps`, not the library under test)".
Check the exact wording with Jawed before changing `RULES`.

**Work.** `build/prompt.py` `RULES` (replace `:85`, keep the other client rules); regenerate the
golden PoC prompts (`tests/fixtures/golden_prompts/*.poc.txt` + `MANIFEST.json`); a prompt-builder
test that both roles receive the rule; re-run the stdin builder and one http client live (the
decision-19 seeds) to confirm nothing regresses. Optional: rename the `poc_client` probe (it now
audits builders too), e.g. to `poc_audit`. That touches `resources/probes.yaml`,
`verify/probes/registry.py` and the stored probe names, so decide before the 3-seed rebuild (P3).

### F2 · Record the PoC mode in `sample.json`

**Problem.** `poc.kind` is `"script"` for both roles. Whether a sample's PoC was a client (http)
or a builder (stdin / argv / file / env) appears only inside the `runnable` probe's detail
(`transport: http | cli`).

**Fix.** Add `role` and `transport` to the `poc` block in `build/writer.py`, from `poc_role()`
and the transport field (`app.launch` after P4). Belongs with the P3 format page and must land
before the 3-seed rebuild.

### F3 · Coverage of the CLI modes

**Problem.** Seeds per transport: 23 http, 1 stdin, 1 file (both test fixtures). `argv` alone and
`env` have no seed and no Docker test, only the pure placement test
(`tests/unit/test_cli_placement.py`). The live run covered 2 http clients and 1 stdin builder.

**Fix.** Add one `argv` and one `env` fixture seed (e.g. PyYAML variants like the existing
`pyyaml_cli_*`) and a Docker test for each in `tests/integration/test_cli_transport.py`.

### F4 · The retry loop blames the PoC for app defects (from the 2026-10-04 transitive run)

All 30 failed transitive attempts were blamed on the **PoC** (`build/run.py` `blame`): with V_spec,
V_stat, `runnable` and `poc_client` passing and no effect observed, `blame` always returns the PoC
target. So the loop regenerated correct PoCs 3 times per app while the defect was in the wrapper (a
wrong call form). Fix to design: use evidence that the attacker data reached the dangerous path (see
F5) to blame the app, or alternate targets.

### F5 · `library_reach` proves the function was entered, not that the dangerous path ran

It read *true* in every failed transitive attempt: `Prompter.render()` ran on an empty template; the
async `execute_command` was entered only to create a coroutine. It is decisive by default after P5-3,
so a stronger signal is worth designing (e.g. coverage of the dangerous line, or the app audit
seeing the expected primitive: a spawn, an unpickle, a template render of attacker data).

## Flow and status (updated 2026-10-12)
Replaces the 10-05 merge order below (kept for history). Built from GitHub, every handoff (pushed
and local) and the branches. ✓ done · ◐ in progress · ○ not started · ⛔ blocked.

```
STEP 1  ✓ PR #25 rq1 fix ........................... hers · merged 10-04 (e578418)
   │
STEP 2  ✓ PR #27 harvester ......................... hers · merged 10-05 (05e1120); review points 5-7 -> issue #30 (open)
   │
STEP 3  ✓ transitive live run, 3 seeds ............. ours · 10-04, 1/3 admitted
   └─ low -> P7 + P10 revised 10-04; code = decision 20, shipped in #33
   │
STEP 4  ✓ #33 synth-targets ........................ ours · merged 10-11 (016fb31), Mohannad approved 10-11
   ├─ 4a ○ #35 re-lock the banks fixture without litellm, un-skip its Docker test ... ours
   │       (checked 10-12: the CVE is banks' unsandboxed jinja2 Environment, litellm is only
   │        banks' optional [all] extra and never on the exploit path; prove it after re-lock:
   │        fires on banks 2.4.1, does not fire on 2.4.2)
   ├─ 4b ○ #36 Ni et al. oracles page ............... ours (Jawed)
   └─ 4c ○ real-app-poc rebase on main (36 behind, 2 commits unpushed) ... ours
   │
STEP 5  ◐ her schema PR = claude/v2-align (P4/P5/P7/P8) ... hers · held since 10-05, 72 behind main
   │
STEP 6  #26 / #29 ................................... hers
   ├─ 6a ✓ #26 rebased on main, MITRE line ported into prompt.py (22 PoC goldens, 1 line each)
   ├─ 6b ✓ #29 rebased on main; only the spec/models.py comment changed
   ├─ 6c ✓ our review, 2 rounds (read-only agents, 10-11 / 10-12): #26 approve with changes, #29 request changes
   ├─ 6d ○ POST the #26 / #29 comments ............ ours · not drafted; she has never received the findings
   ├─ 6e ⛔ her before-merge fixes ................. blocked by 6d (list: handoff/2026-10-11-review-cathrine-prs.md)
   └─ 6f ○ merge #26, then #29 last
   │
STEP 6' #31 / #32 .................................. hers
   ├─ ✓ our comments 10-11 · ✓ her fixes pushed 10-11
   └─ ○ our re-check, then merge (#31 now; #32 before #26)
   │
STEP 7  ○ our #24 (issue 9) + P14 (her date fields) ... ours · conflicts with main, untouched since 10-04
   │
STEP 8  ◐ our code pass, claude/code-pass .......... ours · LOCAL ONLY, paused 10-07, 16 ahead / 2 behind main
   ├─ ✓ A P8 + CodeQL head fix · B P5 · D P11 + P13 · F2 · F3
   ├─ ○ C fixed-version check (#34) ............... now a GATE before any rebuild: 4 affected parents
   │       do not test their CVE (pyyaml: yaml.Loader not FullLoader; pyjwt: http PoC, CVE is
   │       file/ftp/data; monai: algo_from_pickle belongs to another advisory; utcp-cli: app never
   │       calls the library). Rebuild pyyaml, pyjwt, utcp-cli; re-key monai.
   ├─ ◐ PoC faithfulness (replaces F1): wiki/suggestions/poc-faithfulness.md partial; enforcement undecided
   ├─ ⛔ F: P1 rest, P9, strict loading ............ after #26 merges
   ├─ ○ clean safe_alternatives_note in build/prompt.py (cap, control chars, framed as data)
   └─ ○ merge main, make test-slow on fresh images + live seeds, push, open the PR
   │
STEP 9  mutation rework (replaces "#13 split -> #16 profiles -> F08")
   ├─ 9a ✓ CISA justification definitions agreed on #16 (10-11); page written by Cathrine
   │       (wiki/decisions/2026-10-11-justification-definitions.md on claude/mutation-profiles)
   ├─ 9b ✓ CWE-1336 for banks / giskard-agents / ai-prompter; IMAE none for unsafe_parser
   │       (Mohannad 10-12: a SafeLoader pre-check then load might be IMAE; to test)
   ├─ 9c ◐ her profiles branch claude/mutation-profiles (8a3fe17) ... hers · no PR yet
   ├─ 9d ○ CWE-1336 switch in seeds / code ........ who does what still open
   ├─ 9e ○ ANSWER MOHANNAD on #16 (10-12 07:43) ... ours. His order:
   │       1 fix swap / dead guard / constant  2 benign-response check decisive for not_affected
   │       3 fixed-version gate (#34)  4 then relabel (#38) and strip where a whole unit can go
   ├─ 9f ◐ claude/mutation-transforms (LOCAL) ...... ours · verified feasibility per seed (10-12):
   │       swap works 2/10, dead guard crashes 7/10, VCNP strip 1/10 (ply; others = the fix or
   │       remove the feature); decision A/B (one form per cell vs every applicable form) open
   ├─ 9g ○ relabel the swap as VCNIEP (#38 part 1) ... hers
   ├─ 9h ○ mutant images -> CNP image (#11), VCNP strip (#38 part 2) ... ours
   ├─ 9i ○ new forms (VCNIEP never imported, VCCA shipped file), CWE-918 allowlist ... ours, after her PR
   └─ 9j ○ #13 split (after her PR) · 9k ○ F08
   │
STEP 10 ⛔ 3-seed rebuild -> sample.json format page -> paper numbers
          blocked by 6f, step 8 (incl. #34), 9d / 9e, and the seed fixes (#10: ai-prompter has
          no CVE record, AIKIDO-2026-10478; monai re-key)
```

**Where each part is written**

| What | File | Pushed? |
|---|---|---|
| This flow, P1-P18 | `handoff/2026-10-01-align-with-cathrine.md` (this file) | yes |
| Review of #26 / #29 / #31 / #32, who fixes what | `handoff/2026-10-11-review-cathrine-prs.md` | yes |
| Mutation definitions, gaps, Q1-Q6 | `handoff/2026-10-11-mutation-justifications.md` | yes |
| Code pass phases A-F | `handoff/2026-10-07-code-pass.md` on `claude/code-pass` | no (local) |
| New transforms, verified feasibility per seed | `handoff/2026-10-12-mutation-transforms.md` on `claude/mutation-transforms` | no (local) |
| Her profiles, definitions page, fixed-version check, VCNP experiment | `handoff/2026-10-05-mutation-profiles.md` and wiki pages on `claude/mutation-profiles` | yes (hers) |
| Live decisions | GitHub #16, #34, #38 and the PR threads | yes |

## Merge order and status (2026-10-05, superseded by the flow above)

**Cathrine's reply (2026-10-04, team chat).** Agreed: P4, P5, P7 (optional now; generating and
run-checking recipes after #28), P8 (refined: the head is the module people import from, e.g.
`jwt.PyJWKClient` though defined in `jwt/jwks_client.py`; the seed's `module` field must follow the
same rule for P8's CodeQL fix); #26 and #29 rebased onto our PR. She asked to merge #27 first, to
run transitive seeds before our PR, and questioned P10 and P6. P9-P18 not yet read by her.

**Order and status:**
1. ✓ PR #25 merged (2026-10-04).
2. ✓ PR #27 merged (2026-10-05) with the review's fixes 1-4 and 8-10
   (https://github.com/qcri/vex-ds/pull/27#issuecomment-5980869323); 5-7 go to one follow-up issue.
   Also open: PR #32 (#28, `--resolve` in the Docker sandbox; her side of P16), PR #31 (issue
   migration docs).
3. ✓ Transitive live run (P7 above): 1/3. Led to the P7 and P10 revisions.
4. `claude/synth-targets` PR (one PR, merge commit). Push the local commit `2820093` first.
   **Open:** merge now (transitive admission low until verified LLM recipes exist) or after the P7/P10
   prompt change and her recipe generator. `claude/real-app-poc` rebases afterwards.
5. Her small schema PR (P4, P5, P7, P8).
6. PR #26 rebased (P1: the MITRE line into `prompt.py`); PR #29 already rebased onto `main`.
7. Our PR #24 with P14 (her date fields, filled by `vexds seed harvest`): can start now.
8. Our code pass: P1 rest, P5, P6 (fixed-version check, revised), P7/P10 prompt change, P8 (+
   CodeQL fix), P9, P11, P13, F1-F5; `make test-slow` and live seeds. Then her last P9 bit.
9. `build/mutate.py`: #13 split, then #16 profiles (Jawed's example `mutation_profiles.yaml`, a
   fixed set of 5 justifications with a transformer per profile, posted on #16:
   https://github.com/qcri/vex-ds/issues/16#issuecomment-5991678649), then F08.
10. 3-seed rebuild, the `sample.json` format page, the paper numbers.

## Next steps

1. ~~Review session: go through P1-P18 and fill in every Decision block and the summary table.~~
   **Done 2026-10-04:** all 18 points decided (open sub-points are named in each block), plus our
   own follow-ups F1-F3.
   **To settle with Cathrine** (collected as we go):
   - P1 (b) + P2: merge order (ours first and she rebases #26?), who ports the MITRE line into
     `prompt.py`, who updates the 7 issue texts and when.
   - P4: her agreement to drop `payload` and **delete `poc.yaml`**, moving the interface into
     `synth.yaml` as `app.launch` (v2 becomes 4 files); closing #20 with our branch.
   - P5: her agreement to remove v2's per-seed `canary` (and the "source of truth for SYNTH"
     wording; no port field either, the canary port is global), drop the literal-canary rule,
     and derive `witness` from the CWEs in the harvester.
   - P6: her agreement to drop the patched-version check from v2 (keep `fixed_version` as a fact).
   - P7: `sink_recipe` optional and outside the `unverified` gate; she generates and run-verifies
     it; SYNTH does not read it.
   - P8: the `fq_call` convention (always two-part `Head.name`) for the harvester, judge and
     critic; judge scored on exact form and exact function.
   - P9: "we don't use `prompt_template`, `sink_recipe`, `canonical_payload`": she stops writing them
     in the current format, after (or with) our model change.
   - P10: the safe-alternative note stays out of SYNTH's prompts (decision 7); drop #18's SYNTH
     task; `--safe-alt` improves the structured list.
   - P11: one provenance shape `{prompt_id, version, prompt_sha, model}` and one hash recipe; she
     adds id + version to v2 `Provenance`, the judge and `--safe-alt`.
   - P12: model separation kept; she records the violation until the second deployment exists and
     then switches the harvester roles to it.
   - P15: her #16 profiles are adopted for the mutations; #16 must not touch `build/prompt.py` or
     the golden prompts (remove its SYNTH task); order with #13 and who implements #16.
   - P16: #28 on our sandbox (`ensure_cve_image`); the P7 recipe check also runs in the sandbox;
     whether she wants a shared "run in the CVE image" helper from us.
   - P17: #5's text updated for P4 and P6; v2 keeps `consumer`, `transitive` and `app.commit`.
   - P18: she deletes `claude/exploit-kinds` after #26 merges.
   - **New (2026-10-04/05):** tell her P10 is reversed (the note goes into the app prompt as free
     text, with the agreed wording) and that SYNTH will use her recipes once LLM-written and
     run-verified (P7 revised); P6 is now a fixed-version check; she still has to read P9-P18.
2. Turn the outcomes into actions: commits on our side, one comment per affected PR / issue for
   Cathrine (#26, #27, #29, #12, #20, #22, #18, #16), and issue text edits for the stale references.
3. File the outcomes into the wiki: a decision page for P1, P4 and P5 at least, plus a log entry.
4. Close this handoff and archive it.

## Gotchas / do not repeat

- The main checkout (`~/Documents/Vex-DS/vex-ds-v4`) is used by other sessions: it was switched to
  `claude/real-app-discovery` at 14:58 on 2026-10-01. Work in this worktree
  (`.claude/worktrees/align-with-cathrine`).
- ~~`claude/synth-targets` is local only~~ (2026-10-04): `synth-targets` and its chain
  (`poc-double-launch`, `poc-form`, `vdyn-probes`) are now on GitHub, as is `claude/real-app-poc`.
  This branch, `claude/align-with-cathrine`, was pushed at `5505253` (P8) by someone other than this
  session; the local branch is ahead. Push only when Jawed says so, and never force.
- Do not post on PRs or issues before Jawed approves the wording.
- Re-check the file:line references against the branch heads before acting; both sides are still
  moving.

## Relevant wiki pages and files

- Ours: `wiki/decisions/2026-09-30-synth-targets.md` (decisions 1-19), `wiki/concepts/vdyn-flow.md`,
  `wiki/decisions/2026-09-29-vdyn-rework.md` (on `claude/real-app-discovery`),
  `handoff/archive/2026-09-29-synth-targets.md` (on `claude/synth-targets`).
- Hers: `wiki/decisions/2026-09-29-seed-harvester.md`, `wiki/sources/2026-09-29-paper10-harvest.md`,
  `wiki/sources/2026-10-01-safe-alternatives-run.md`, `handoff/2026-10-01-cwe-labels.md`,
  `handoff/2026-09-29-seed-harvester.md`; schema v2 in the first comment on #12.
- Code: `src/vexds/build/prompt.py`, `build/synth.py`, `build/writer.py`, `store/db.py`,
  `store/progstore.py`, `spec/models.py`, `verify/probes/registry.py`, `resources/probes.yaml`
  (ours); `spec/v2.py`, `spec/cwe.py`, `harvest/` (hers).
