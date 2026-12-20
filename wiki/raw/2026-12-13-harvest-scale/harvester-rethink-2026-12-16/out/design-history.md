# Harvester redesign: design intent and facts for four questions

Agent: design-history (harvester rethink, 2026-12-16). Read-only. Code and wiki at `origin/main` (9856d8b5) unless
another ref is named. `M:` = `origin/main:src/vexds/`. The original harvester (before the port to v4) lives in
GitHub repo **qcri/vex-ds-old**, branch `cshalby/seed-schema-v2` (the v4 wiki calls it "qcri/vex-ds"; the
current qcri/vex-ds is the v4 repo). Files read from there are cited `old:<path>`; copies are in
`/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/9522fd35-8238-4e53-8d9a-68f15ee28792/scratchpad/old/`.
GitHub threads read with `gh issue view` (#12, #46, #54) and `gh pr view` (#143), read-only.
Paper: the repo's `paper/` on origin/main holds only a README (the LaTeX is in Overleaf, `paper/README.md`). I read the
newest local drafts, `/home/user/Documents/Vex-DS/paper-drafts-2026-12-10/ov-short/*.tex` (files dated 10-15 Dec), cited
`paper:<file>:<line>`. The walkthrough `out/harvester.md` is not repeated here; its step numbers (S1–S17) are used.

---

## 1. Renaming the seed fields (entry point / root cause / sink / effect)

### 1.1 Where the current names come from

| Field | Origin and meaning when it was named |
|---|---|
| `fq_call` | Predates v4: the v3 legacy model `VulnLocation{module, symbol, fq_call}` (`1a4be6e8:pipeline/vexds/models.py:42-45`, the v4 root commit). In v3 it was the **raw primitive** the app called (`yaml.load`, `eval`), read by Bandit/semgrep as "the sink". `wiki/raw/v3-docs/FAITHFUL_VERIFIERS.md:41-50` re-anchored it: "`cve.location.fq_call` (= `c.loc`) → the CVE'd library's API the app calls directly in `app.py`". The paper of that time defined `c.loc` as "Vulnerability location (API symbol in L)" (`raw/v3-docs/NOTE-cloc-and-private-functions.md:8-12`). `old:docs/CVE-TO-SEED.md:10` then says "`cve.location.fq_call` (== the paper's `c.api`) — the call through which a consumer reaches the vulnerable code". So `c.loc` → `c.api` → `api_c` are successive paper names for the same field. |
| `sink:` block (v2) | Cathrine's schema v2 proposal on **#12** (2026-09-29): `sink: {module: "module that defines the vulnerable API", fq_call: "the call a consumer makes to reach the vulnerable code (c.api)", safe_alternatives}` (#12 thread, the yaml block under "sink:"). The block name carries v3's usage, where the call the app made *was* the dangerous primitive. Ported as `M:spec/v2.py:199-233`; the `Head.name` form was fixed by decision `2026-10-05-schema-v2-alignment` (P8). |
| `library_reach_function` | v3 "faithful verifiers" branch: "the real in-library vulnerable function name inside that file (e.g. `load_from_yaml`)" (`1a4be6e8:pipeline/vexds/models.py:214-219`). `NOTE-cloc-and-private-functions.md` §4.2: "When 1 ≠ 2 (private vuln fn, e.g. pandasai `_execute_code`): `fq_call` = public entry E; `library_reach_function` = internal V. This split is our extension". #12's v2 spec: "function inside L that must execute (may differ from sink.fq_call, e.g. Prompt → text)". So by design it was the **root cause / reached internal function**, not the entry point. |
| `vulnerable_functions` | Cathrine's #46 proposal (VCNP review of #57, 2026-10-25): `sink: {fq_call: "the door SYNTH's app uses", entry_points: [yaml.load, …], vulnerable_functions: [...] "from the fix"}`, with "**library_reach** checks `vulnerable_functions`" (#46 thread). Decision `wiki/decisions/2026-10-25-vcnp-vulnerable-functions.md` adopted `vulnerable_functions` (Jawed; Mohannad agreed); `entry_points` was **not built** (same page, line 88: "`entry_points` (Cathrine's other list on #46 …) is not built"). |
| `harmful_calls` | #143 review (Mohannad's titiler case; Jawed's decision 2026-11-19): "a new [human] field … `harmful_calls: [jinja2.Template]` # the call(s) inside vulnerable_functions that do the harm" (#143 thread; `wiki/concepts/mutation-vcca.md:181-206`; commits 258a89ec, 3ad530b2). Three states: a list, `entry`, or absent. |
| `v_dyn.witness` | v3 `witness: Literal["filesystem","ssrf_canary"]` (`1a4be6e8:pipeline/vexds/models.py`, VDyn). v2 keeps it as "which kind of effect to expect" (`M:spec/v2.py:383-387`); `file_read` added by decision `2026-11-10-file-read-witness`. |
| `sink.module` | v3 `VulnLocation.module`; #12: "module that defines the vulnerable API". Today the harvester writes the resolved **public import module** (`M:harvest/facts.py:262-265`). |

### 1.2 Is the vocabulary already fixed? Yes, and it conflicts with the proposal

**Decision `wiki/decisions/2026-11-24-paper-terminology.md` (Jawed, status `stable`)**, item 7, "Three levels of
vulnerable code" (lines 83-96):

| Say | Not | Seed field |
|---|---|---|
| `api_c` ("vulnerable API") | c.api, sink, entry point | `sink.fq_call` |
| `F_c` ("vulnerable functions") | | `sink.vulnerable_functions` |
| `H_c` ("harmful calls") | | `sink.harmful_calls` |

and, verbatim (line 93-94): **"'Entry point' means only the program's entry. 'Sink' stays only in the harvester's own
terms (raw sink, sink recipe)."** Item 5 (line 67-75): `v_dyn.witness` is called an **"effect channel"** in the
paper; "witness" means only the proof `w` of a label. The page renames prose only: "Nothing changes in the meanings,
only the names" and data field names are kept (line 113, item 10).

The paper drafts follow it: `\capi` = `\mathit{api}_c` (`paper:main.tex:54`, comment "the API of L the consumer calls
(seed sink.fq_call)"); `paper:formalization.tex:112-134` defines "vulnerable API", "vulnerable functions F_c" ("the
functions that this fix changes or makes unreachable or, when the fix only adds a guard, the functions that perform
the guarded operation"), "harmful calls H_c"; `paper:appendix.tex:121-145` (Table `tab:vuln-levels`) maps each to its
seed field. Term counts in the drafts: `\capi` in 7 files (~110 lines), `F_c` 34 lines, `H_c` 20 lines, "vulnerable
function(s)" 25 lines, "harmful call" 12 lines; **"root cause" 0**; "entry point" 11 lines, all meaning the
consumer's entry (routes, network entry point: `paper:eval_v2.tex:236,249,334`, `paper:formalization.tex:359,378`,
`paper:appendix.tex:1694,1789,1795`) except one harvester sentence, `paper:appendix.tex:497` ("the function a fix
changes is usually the internal sink rather than the entry point a consumer calls").
Wiki (non-raw): "root cause" 0 hits; "entry point(s)" 11 hits, all program/library-door sense
(`concepts/mutation-vcniep.md:105`, `concepts/mutation-vcnp.md:24`, `decisions/2026-10-25-...:12`, `suggestions/real-world-labelling.md:28`, …).

**Existing uses of "entry" in code/data that a rename would collide with:**
- `v_dyn.entry_function: "do_POST"`, `v_dyn.entry_file: "app.py"` = the consumer's entry (`M:spec/v2.py:390-391`; adapter `M:spec/adapt.py:168-169`).
- `program.entry_point: "app.py"` in every `sample.json` (`M:build/writer.py:279`) and DB column `entry_point` (`M:store/db.py:74`).
- `harmful_calls: entry` is a reserved *value* ("the harm runs on every path through the function", `M:spec/v2.py:211-218`).
- `entry_points` was proposed (#46) for the **list of public doors** into the bug (`yaml.load`, `load_all`, `full_load`, …), not for the single `fq_call`.

The brief's own model (entry point / root cause / sink / effect) maps 1:1 to the decided names
(api_c / F_c / H_c / effect channel); only the words differ.

### 1.3 Rename cost (counts on origin/main)

`git grep -c` per area, **files/lines**. Field names are unique tokens except `witness` (the word is also the
sample witness `w`) and `module` (generic); for those the narrower pattern is given.

| Pattern | spec | harvest | build | verify | relabel | evaluate | resources | store | sandbox | cli | tests/unit | tests/fixtures | wiki (all) | datasets (committed) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `fq_call` | 3/24 | 6/35 | 8/75 | 7/66 | 2/19 | 4/8 | 5/5 | 2/4 | 1/8 | 0 | 29/164 | 10/13 | 68/218 | 211/295 |
| `vulnerable_functions` | 3/25 | 1/8 | 3/12 | 4/21 | 0 | 0 | 2/3 | 0 | 0 | 1/1 | 5/105 | 7/7 | 18/57 | 34/36 |
| `harmful_calls` | 3/20 | 0 | 1/3 | 2/15 | 0 | 0 | 1/1 | 0 | 0 | 0 | 3/63 | 6/6 | 4/9 | 31/62 |
| `library_reach_function` | 3/6 | 4/10 | 1/2 | 3/4 | 0 | 1/1 | 1/1 | 0 | 0 | 0 | 6/17 | 9/10 | 22/32 | 65/122 |
| `v_dyn.witness` or `witness:` | 3/5 | 1/1 | 1/1 | 1/3 | 0 | 0 | 1/1 | 0 | 0 | 0 | 8/10 | 8/9 | 9/12 | 50/68 |
| `sink.module` (v2 spelling) | 2/2 | 2/4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2/3 | 1/1 | 0 | 42/42 |

(bare `\bwitness\b`: spec 4/11, verify 6/37, tests/unit 16/68, wiki 45/155: mostly the other meaning.)

Where the references sit:
- **Only `spec/`, `harvest/` and tests use the v2 names.** `build/`, `verify/`, `relabel/`, `evaluate/`, `store/`,
  `sandbox/` read the **legacy** `Seed` (`seed.cve.location.fq_call`, `loc.module`, `seed.verification.v_dyn.library_reach_function`);
  a grep for `seed.sink.` outside spec/harvest finds no code, and `build`/`verify` never touch `SeedBundle`. The single
  translation point is the adapter `M:spec/adapt.py:150-173` (v2 `sink.*`/`v_dyn.*` → legacy `cve.location.*`/`verification.v_dyn.*`).
  So a rename **of the v2 file fields only** touches `spec/v2.py`, `spec/adapt.py`, `harvest/emit_v2.py`, `harvest/transitive.py`,
  `harvest/vulnfuncs.py` (reads seed dicts), `harvest/cli.py`, their tests, and the seed files below.
- A rename that also changes the **legacy/runtime** names reaches the DB schema (`seeds.location_fq_call`, `M:store/db.py:49,416`;
  read by `M:evaluate/inputs.py:159,235`, `M:relabel/direct.py:344,363`), the CodeQL/semgrep rule templates that substitute
  "the seed's cve.location.fq_call" (`M:resources/rules/semgrep/*.template.yaml`, `M:resources/rules/codeql/VstatTaint.ql:6`),
  the probe catalogue text (`M:resources/probes.yaml:163,302-317`), env vars (`VEXDS_LIBREACH_FUNC`, `M:verify/dyn.py:1865`),
  and stored records: **140 `sample.json`** (each embeds `seed.cve.location.fq_call`), **13 `seed.json`**, **2 `vexds.db`** under `datasets/`.

Seed files that carry the fields (would need migrating):
- **Committed v2 seeds: 42 seed directories** (`datasets/paper10-direct/spec/seeds` 17, `datasets/paper10/spec/seeds` 15,
  `datasets/realworld-direct/spec/seeds` 3, `datasets/realworld-transitive/spec/seeds` 7), plus **8 staging copies**
  (`datasets/realworld-*/<app>/staging/seed.yaml`), plus **1 v2 fixture** (`tests/fixtures/seeds_v2/ply-cve-2025-56005`)
  and **8 legacy fixture files** (`tests/fixtures/seeds/*.yaml`). 59 files contain `fq_call:`; 40 `vulnerable_functions:`;
  37 `harmful_calls:`; 59 `library_reach_function:`; 57 `witness:`.
- The local, git-ignored `datasets/` holds the same 50 `seed.yaml` (no extra). Not in the repo: the harvest-scale seeds
  (`D/build20-seeds` 34, `D/build50only-seeds` 52, `D/build100only-seeds` 82 `seed.yaml`; `D/runs/*` 392 drafts).
- Golden prompt snapshots (`tests/fixtures/golden_prompts`) contain the text "fq_call"-derived lines; the paper drafts name
  `sink.fq_call`, `sink.vulnerable_functions`, `sink.harmful_calls` in Table `tab:vuln-levels` (`paper:appendix.tex:142-144`).

**Migration mechanism.** None for v2 → v2'. `_File.schema_version: Literal[2] = 2` (`M:spec/v2.py:89`) and every model is
`extra="forbid"` (`M:spec/v2.py:74`), so an unknown (renamed) key fails to load and only version 2 is accepted. `load_seed`
dispatches on `schema_version == 2` → adapter, else legacy (`M:spec/models.py:771-785`). The only "migration" precedent is
the one-off v1→v2 conversion of `paper10-direct` (decision `2026-10-18-v2-migration`, step 5: "converted from the legacy
files, no model call; SYNTH's prompts byte-identical (16/16)"), and the v2 loader's hint for old drafts ("an old v2 draft
(with `canary`, `payload` ...) gets a hint to re-harvest", `handoff/archive/2026-10-05-v2-align.md`). Step 8 of that plan
(delete the legacy format) is not done.

### Facts that matter for the decision (Q1)
- A **stable decision already fixes the vocabulary** (`2026-11-24-paper-terminology`, item 7): api_c / F_c / H_c, "vulnerable API /
  vulnerable functions / harmful calls"; "entry point" is reserved for the **program's** entry and "sink" for harvester
  jargon only. The lead's names would reverse two of those rules; a change needs a new decision page that supersedes item 7.
- "Entry point" already names `v_dyn.entry_function`/`entry_file` (`do_POST`/`app.py`), `program.entry_point` in every sample,
  a DB column, and Cathrine's unbuilt `entry_points` list (all doors). "Root cause" appears nowhere in the code, wiki or paper.
- `library_reach_function` was **designed** as the internal function V when the entry E ≠ V (v3 note, #12, #46); the harvester
  fills it with the entry point's own name (see §4).
- Cost splits cleanly: renaming **v2 file keys only** is spec + harvest + adapter + tests + 59 seed files (the adapter absorbs it);
  renaming the **runtime** names also hits build/verify/relabel/evaluate, the DB column, rule templates, and 140+13 stored records.
- There is no schema-version bump path (`Literal[2]`, `extra="forbid"`); a rename needs either `schema_version: 3` with a loader
  branch, or accepting both keys for a while, or a one-shot rewrite of all seeds (unverified which the team prefers; no decision found).

---

## 2. The eligibility gate

### 2.1 Design intent (original `eligible.py`)

`old:tools/enrich/eligible.py:1-14` (fetched from qcri/vex-ds-old):
> "Selection gate: is a CVE eligible to become a VEX-DS seed? The OFFLINE selection step (per the team): we do NOT synth a
> consumer program for every CVE. A CVE is admitted to seed-authoring only if it meets BOTH criteria: C1 CLASS … C2 LOCATION:
> a vulnerable API location (c.api) can be identified -- prose names a callable, or the fix commit changed a public source
> function. Also requires it to be a PyPI (Python) target."

C2 is `top.confidence() in ("high","medium")` (`eligible.py:33-35`: "a c.api candidate at MEDIUM+ confidence (fix-corroborated
or a dotted symbol / specific identifier in prose). A low bare word does not satisfy C2."). Three piles, "nothing discarded"
(`old:tools/enrich/README.md:30-46`). The same README, "Known limits" (lines 89-91): "**`c.api` from a fix commit is the
internal sink; the public callable a consumer calls … usually appears in prose — `capi.py` surfaces both, but the final map-up
is a human check.**" And for the bridge to seeds (lines 64-70): "auto-filled fields are STILL emitted with a `# NEEDS_HUMAN:`
flag … Nothing enrich guesses is treated as final -- a human confirms even filled values … The V-gate remains the sole arbiter
of admission." `old:docs/CVE-TO-SEED.md` §J: "Every rule above only decides what to *attempt*; nothing here can admit a
mislabeled sample."

So the gate was a **cheap triage of which CVEs are worth a human's and SYNTH's time**, written when there was no resolver,
no judge and no recipe in the pipeline; correctness of the c.api was left to a human and to V.

### 2.2 What changed in the port, and when

- Ported 2026-09-29 (`f35134ef`) into `M:harvest/facts.py:133-162`; docstring keeps the piles (`facts.py:8-14`).
- `0097de5f` (2026-09-29, same day as `--resolve`/`--judge`): added `or (judged and top.public_api)` to C2 (`facts.py:146`):
  "A judged pick that is a real public API counts as confident." This is the **only** way resolution data enters the gate,
  via `public_api` from `ground` (S8), not via `resolve.resolve` (S11).
- PR #27 review (Jawed, 2026-10-04): "A raw sink (`pickle.loads`, `eval`) is never a confident c.api, so it cannot make a CVE
  eligible" (`decisions/2026-09-29-seed-harvester.md:105`; `facts.py:147-150`).
- #30/#40 (2026-10-12/13): any failed fetch → `incomplete`, never eligible (`facts.py:137-141`).
- No later change to the gate criteria. **No decision page sets or revisits gate criteria** beyond those review items
  (searched `wiki/decisions`, `handoff/`, log for "eligib", "unresolved", "does not resolve").

### 2.3 Why resolution does not count

- `--resolve`, `--judge`, `--recipe` are **opt-in**: "All are off by default: they are slow, and the LLM steps need credentials"
  (`M:harvest/facts.py:205-213`). The gate has to give a disposition without them, so its inputs are the offline facts.
- Fail-open rule for the sandbox: "A probe that could not run … is not an answer: `resolve` returns `probe_failed`, `public_api`
  returns None, the harvest records a gap … and the drafts say 'could not be checked' rather than 'does not resolve'"
  (PR #32 review, `decisions/2026-09-29-seed-harvester.md:54-63`). That rule is about probe failures; nothing found says a
  *clean* not-found should be ignored. A not-found pick only changes `fq_call_head_from` to "guessed" and skips the recipe
  (`facts.py:268-277, 317-326`). **Not decided anywhere; I infer it is an omission of the port (unverified).**
- Resolution does enter scoring: `ground` marks names "named in the advisory but not defined by the package" −5
  (`M:harvest/capi.py:243-248`), but exempts fix-changed names and class sinks, and `reanchor` forces confidence `medium`
  (`capi.py:134-138`), which alone satisfies C2. That is how alerta's unresolved `read` was eligible (walkthrough §1).
- Every harvested v2 field the gate leaves uncertain is listed in `unverified` (`M:harvest/emit_v2.py:171,200`), and
  `SeedBundle.buildable` refuses the seed until a person clears it (`decisions/2026-09-29-seed-harvester.md:69-74`:
  "Nothing harvested is final … no harvested v2 seed is buildable as written"). The design's real gate on fq_call is that
  **human review**; the harvest-scale test's "option A" bypassed it.

### 2.4 Proposed checks: earliest step where the data exists

| Check | Data needed | Earliest step it exists today (origin/main) | Used today? |
|---|---|---|---|
| **(a)** fq_call resolves and is a function | resolver probe: `found`, `callable`, `qualname`, `via_class`, `outside_package` (`M:harvest/resolve.py:250-252`); `public_api` with function vs class (`resolve.py:276-282`); `shape`: `is_class`, `is_coroutine`, params (`resolve.py:310-311`) | **S8** for every candidate (public API set: exported function, class, or class method); **S10** for the top 8 (the judge's `signature()` already calls `resolve()` + `shape` per candidate, `M:harvest/facts.py:180-187`, `resolve.py:507-528`); S11 for the pick | `found` → provenance note only; `callable` and `is_class` computed but **never read** by the harvest (grep). |
| **(b)** a call path fq_call → root cause exists | resolved pick (S11) + root-cause names: S4 `extract` (hunk-header defs) or `vulnfuncs` AST diff (separate command, not called by harvest) + a call graph | Names exist after **S4** and S11; **no call graph exists in the harvester**. Partial pieces elsewhere: the recipe source probe lists the pick's **direct** callees (`M:harvest/recipe.py`, `CALLEE_CHARS`, `_user` 861-899); `build/context.py` `dependency_path` (static callers, staged apps only); `crawl/callers.py` (text search in M). | No. The judge is told to "map UP to the public caller" but gets no caller data (walkthrough S10). |
| **(c)** the pinned version contains the bug | pin (S2) + fix diff (S3) + the pinned code | Statically after **S3** (pin + patch known); `vulnfuncs` already diffs the **affected wheel vs the fixed wheel** function by function (`concepts/vulnerable-functions-from-fix.md`, method step 2; `M:harvest/vulnfuncs.py:605-741`), no import needed. Dynamically only with an exploit: the build's **fixed run** (decision 23, `decisions/2026-09-30-synth-targets.md:627-660`) after SYNTH. | No static check in the harvest. The fixed run rejects the parent at build time (paper: pyyaml CVE-2017-18342, `paper:appendix.tex:1590-1594`). |
| **(d)** the recipe reaches the root cause | recipe run (S15) with `reach_function` = a root-cause function | **S15**, if S4/vulnfuncs supplied the name; the probe already supports reach ≠ sink (`recipe.py:864-865`, `_check` 902-906, `--reach` on `vexds seed recipe`, `M:harvest/cli.py:195-197`) | No: harvest passes reach = the pick (`facts.py:252,266`), so 25/25 verified recipes are `reach_is_sink` (walkthrough). |

Order in `_harvest` today: S8 ground (`facts.py:241-245`) → S9 reanchor (246) → S10 judge (248) → S11 resolve (255) → S13
gate (288) → S15 recipe (317). The gate runs **before** the recipe, so (d) cannot feed it in the current order.

### 2.5 Reasons found for checking late (or not in the harvester)

1. **Cost and credentials**: Docker and LLM steps are optional so the gate works without them (`facts.py:212`). The old crawl
   went further and ran a coarse prefilter "to save network" (`old:tools/enrich/README.md:41-43`).
2. **Division of labour**: harvester proposes, a human confirms, V decides (`old:docs/CVE-TO-SEED.md:18-29, §J`; decision
   `2026-09-29-seed-harvester` "Nothing harvested is final"). CVE-TO-SEED states the limit openly: V's no-mislabel guarantee
   "does **not** extend to a wrong `c.api` … treat `c.api` as human/recon-verified, not gate-guaranteed" (lines 19-29).
3. **No exploit in the seed** (decision `2026-10-05-schema-v2-alignment`, P4/P5): the harvester holds only harmless inputs,
   so "the bug fires on the pin and not on the fix" can only be shown after SYNTH writes a PoC (the fixed run). #12's
   first v2 spec had put that check in the harvester ("the canary fires on `affected_version`; … does not fire on
   `fixed_version`; V_dyn confirms that `library_reach_function` actually ran", #12 thread "Verification of LLM-written fields");
   it moved to build time when the payload left the seed.
4. **Fail-open on sandbox failures** (PR #32): a failed probe must not count as "no".
5. History of the fixed-version differential: first **rejected** in `decisions/2026-09-29-vdyn-rework.md:76-83` ("would need a
   `fixed_version` per seed, a second image per seed … several seeds have no clean patched release"), then adopted as the fixed
   run (decision 23, 2026-10-13) after 4 of 10 paper samples fired on the fixed release.

None of these sources argues that a check whose data already exists (a, the static half of c) should wait for the end.

### Facts that matter for the decision (Q2)
- The gate is a port of a **triage** step designed for a human-reviewed flow; its C2 "confident c.api" is a score threshold,
  not a correctness check. No decision page defines gate criteria beyond the #27/#30 review fixes.
- Resolution counts only through `public_api` scoring and the `judged and public_api` clause; a clean not-found is not gated.
  No decision says it should not be; the only related rule is "a failed probe is a gap, not a no".
- Data for (a) exists at S8/S10 for all top candidates, before the judge picks; `callable`/`is_class` are computed and unused.
- Data for (c) exists statically after S3 (and `vulnfuncs` already does the affected-vs-fixed wheel diff); the dynamic
  version needs a PoC and lives in the build (fixed run).
- (b) has no data source in the harvester (no call graph); (d) needs only a different `reach_function` argument and a gate
  placed after S15.
- The reasons for lateness on record are cost/opt-in, human review, and "no exploit in the seed"; option A removed the human
  step those reasons relied on.

---

## 3. The affected version

### 3.1 How the pin is chosen

`M:harvest/sources.py:540-581` `_resolve_pin` (docstring: "The version to build against: the last affected release. Never
invented."), fed by `_parse_osv` (`sources.py:383-402`):
1. OSV `last_affected` event of a PyPI range; else **the newest listed OSV `versions[]` entry** (stable preferred,
   label `osv: newest listed affected version`, `sources.py:399-402`);
2. else a package-less GIT range's `last_affected` if it is a PyPI release;
3. a pin at or above the fix is dropped; a pre-release becomes the highest stable release at or below it (since 2026-10-28);
4. else the highest PyPI release below `fixed` (at/after `introduced`); else, no fix but `introduced`, the latest release
   ("provisional"); else unset.

Only the **first** `introduced` and first `fixed` events are kept (`sources.py:391-395`), so multi-range advisories
(backport lines) are reduced to one boundary.

In the harvest-scale run (latest row per id, 104 eligible): **103 pins = "osv: newest listed affected version", 1 = the same
"(a pre-release)"**; none came from `last_affected` or a PyPI fallback. 69 of 102 with a `fixed_version` share major.minor
with it; the other 33 are mostly the previous minor (e.g. tablib 3.9.0 → 3.10.0, gradio 6.15.2 → 6.16.0).

### 3.2 Design intent and decisions

- `old:docs/CVE-TO-SEED.md` "Missing / ambiguous version" (lines 249-258): "Pin the **last affected release** … **Never fall
  back to `introduced`** (the *first* vulnerable version)." Table C (lines 318-325): "Several disjoint affected ranges → take
  the range containing the fix `c.api` came from; else newest affected, flag" — **TODO**; "Pinned version not installable on
  target Python → nearest installable affected" — **TODO**. Conflict rules (line 423): "pin inside the **intersection** of the
  affected ranges across sources … pin only a version *all* sources call affected"; fixed boundary = lowest `fixed` on the same
  release line (line 424). The v4 code implements neither the intersection nor the same-line rule (it takes OSV first).
- No document states *why* last-affected rather than first-affected. The design it served pairs the pin with the **first fixed
  release** for a differential: the old harness "run[s] the same driver on the first fixed version. Fires on both ⇒ REJECT"
  (`old:docs/HANDOFF-cve-to-seed-automation.md:145-150`), and CVE-TO-SEED §0 ("it must fire on the pinned **affected** version,
  and on the first **`fixed`** version it must run to completion and not fire"). Adjacent versions make that differential
  isolate the fix. **This motivation is my inference (unverified).**
- v4 decisions: `2026-09-29-seed-harvester` (PR #27 review: "Versions come from PyPI-ecosystem entries … A pin at or above the
  fix is dropped"; 2026-10-28: "A pre-release is not the version to build against", pyyaml 5.1b1 → 3.13 because the beta already
  behaved like the fix, "0 of 15"). The paper describes the rule (`paper:appendix.tex:425-434`: "The pin is OSV's
  `last_affected` … else the highest stable release the advisory lists as affected … A pin is never invented").
- **No decision compares "newest affected" vs "just before the fix" vs several versions.** In the code the two coincide for a
  single range; they differ only for multi-range advisories (unhandled, CVE-TO-SEED TODO).
- `fixed_version` rule (decision 23): "the advisory's first patched version, and only that … a release no advisory names proves
  nothing"; f5244de0 additionally requires it to be on PyPI. `upstream_fix` (≠ `fixed_version`) is where F_c is read from
  (`decisions/2026-10-25-vcnp-vulnerable-functions.md:37-45`: pyyaml's fix is 5.4, its fixed run uses 6.0.1).

### 3.3 Is the advisory range used anywhere else?

- **VEX statements: no.** The OpenVEX statement's product is the program (`pkg:vexds/program/<id>`), with one status/justification
  (`M:build/writer.py:304-315`); the single pinned version appears only as `program.manifest.pinned_deps` (`writer.py:283`), in
  the requirements (`M:store/progstore.py:311,641`) and the DB `seeds.library_version`. No range is stored with a sample.
- **Labels for other versions: no.** The formal seed is `s = (λ, v, c)` with one `v`, "the version at which L is pinned"
  (`paper:formalization.tex:100-105`); V_dyn's differential is `L@v` vs `L@v_fix` (`formalization.tex:368-373`). Nothing claims a
  label for other versions in the range.
- **Real-world consumers: yes.** The crawl keeps per-library affected ranges (`M:crawl/codefirst.py:39-48, 128-130`, e.g. pyarrow
  `">=0.14.0,<14.0.1"`) and selects the app commit "whose pin lies in the vulnerable range" (`paper:appendix.tex:1778-1785`;
  `suggestions/transitive-crawl.md` step 3). So real-world samples are built at whatever affected version the app locks, not at
  the harvester's pin.
- **Evaluation (indirectly):** the evaluated generators reason from OSV version ranges (`paper:rq3-appendix-v2.tex:206-212`:
  Qwen4's agent queries OSV ~51 times per run, "which gives version ranges, not the function"). The dataset gives them a pin in
  range for every sample, affected or not_affected.

### 3.4 Would several affected versions fit the design?

Facts only (no recommendation):
- Schema: `library.affected_version` is one string (`M:spec/v2.py:137-160`); `seed_id = <pypi>-<cve>` (`facts.py:329`); one
  per-CVE image per (library, version) (`sandbox.docker.ensure_cve_image`, decision `2026-09-29-seed-harvester:44-53`). A second
  version is today a second seed directory.
- Version-dependent seed fields: `fq_call` resolution, `module`, `vulnerable_functions` (installed paths/qualnames "read from each
  affected release", `concepts/mutation-vcca.md:203-205`), `harmful_calls` (call text as the library writes it), the recipe
  ("ran in the sandbox on X==v"), VCNP's file hashes (`decisions/2026-10-25-...:524-525`). All would need re-checking per version.
- Known hazards at older versions: APIs renamed across versions (CVE-TO-SEED Table E: "resolve against the *pinned* version's
  source"), install failures on modern Python (decision `2026-11-04-older-app-python`: floor 3.8, own interpreter per app),
  range edges that are already fixed (pyyaml 5.1b1).
- Precedent for one CVE with several programs: transitive twins and real-world apps at their own locked versions
  (realworld seeds), which already put the same CVE at different versions in the dataset.

### Facts that matter for the decision (Q3)
- The pin is "last affected", in practice OSV's newest listed version (103/104 in the run); the rule comes from the old
  CVE-TO-SEED doc ("never fall back to introduced") and was refined only for pre-releases (2026-10-28).
- No decision weighs newest-affected vs just-before-fix vs several versions; they coincide except for multi-range advisories,
  which are unhandled (old TODO; v4 keeps only the first `introduced`/`fixed`).
- The range is not stored in any seed or sample and not used in VEX statements or labels; only the real-world crawl uses ranges
  (to choose an app commit), and evaluated generators read ranges from OSV.
- Every [llm]/[human] sink field is version-specific, and the schema has one `affected_version` per seed; several versions mean
  several seeds (each with its own image, resolution and recipe).

---

## 4. The recipe (`harvest/recipe.py`, #54)

### 4.1 What it is for

**Problem it solved** (`M:harvest/recipe.py:1-8`; decision 20, `decisions/2026-09-30-synth-targets.md:409-442`): SYNTH's app
prompt named the c.api but not how to call it; consumers called it wrongly and never reached the library (ai-prompter's
`template_string=` vs `template_text=`, terminal-controller's un-awaited async call: 15/15 failures each; utcp-cli and monai
0 of 15 admitted in the #34 trial rebuilds). A verified recipe is shown to SYNTH's **app** prompt as a "HOW TO CALL THE SINK"
block (`M:build/prompt.py:184-233`, `verified_recipe()`); the PoC prompt does not get it (`paper:impl.tex:116-123`). Since
2026-10-22 a hand-written recipe counts too if it was run (`by: human, verified: true`).

**What it checks** (`recipe.py:10-27`, `make_recipe` 976-1055, `_one` 909-937, `verdict` 948-973): the judge's model writes
≤15 lines calling `fq_call` with `INPUT` in the attacker's slot, plus two harmless values. Before running, it is refused for
try/except or `suppress`, mocks, monkeypatching imported modules, writing a file at INPUT's path, an unused INPUT
(decision `2026-09-29-seed-harvester.md:148-199`). It then runs 3 times in the locked-down per-CVE container under a profiler
and passes only if: the sink's **own code object** was entered; the **reach function** ran; no error; the sink got `INPUT` itself;
INPUT's text reached the reach function's arguments; the two results differ (or, if the result is unstable, INPUT was traced).
Up to 2 retries with the failure fed back. It carries **no payload**.

### 4.2 `reach_function` vs the sink

In the recipe module "sink" means **the call the recipe makes, i.e. `fq_call` (api_c)**, not H_c. `reach_function` is a
second, deeper function that must run during the call: "the step where the attacker's data is used dangerously (choose the
arguments and INPUT so that it runs)" (`recipe.py:864-865`), matched by name inside the library or as `module.function`
outside it (`pickle.loads`). The prompt shows its source (`_user`, 884-895). If reach equals the sink's name the check
"cannot tell which path ran inside it, and `checked` says so" (`recipe.py:1040, 1049-1050`).

Design intent for the reach: #12's v2 spec ("`library_reach_function` … function inside L that must execute (may differ from
sink.fq_call, e.g. Prompt → text)"; the recipe "kept only when running it fired the effect and reached
`library_reach_function`"), and #46 ("library_reach checks `vulnerable_functions`"). The hand-made precedent is monai:
`vexds seed recipe --reach pickle.loads` (`sources/2026-10-25-recipe-generation.md:14-15`).

### 4.3 Why reach = the pick in the harvest

- `facts.py:252`: `reach_fn = top.name.split(".")[-1]`; `facts.py:266`: replaced by the resolved qualname's tail. Passed to
  `make_recipe(reach_function=reach_fn)` (`facts.py:320`) and written as `v_dyn.library_reach_function` (`facts.py:365`;
  provenance "qualname of '<call>' in the installed library", `emit_v2.py:197-199`), **listed in `unverified`** (`emit_v2.py:200`;
  `M:spec/v2.py:424`).
- Origin: the old `to_seed.py` pre-filled it the same way, flagged for a person: `library_reach_function = _auto("real in-library
  function for '<name>'; VERIFY", name.split('.')[-1])` (`old:tools/enrich/to_seed.py:214-215`). The v4 port kept the value
  (0097de5f; "The resolved function name goes to `v_dyn.library_reach_function` as before", `handoff/archive/2026-10-05-v2-align.md:117-119`).
- So reach = pick is a **placeholder meant to be replaced on review**, not a decision. No decision page chooses it. The known
  limit is recorded twice (`decisions/2026-09-29-seed-harvester.md:192-194`; `sources/2026-10-26-recipe-step4.md:25-26`:
  "When the seed's reach is the sink itself (pyyaml, snorkel, banks, ai-prompter), the check cannot tell which path ran inside it").
- Open, agreed but not built: `sink.taint_param` (#54, 2026-10-27, "an optional seed field for the recipe check": INPUT must land
  in the attacker's parameter) after ai-prompter's recipe put INPUT in the wrong argument (`sources/2026-10-26-recipe-step4.md:36-38`).
  `git grep taint_param origin/main -- src` finds nothing.

### 4.4 Downstream use

- **SYNTH app prompt**: `synth.sink_recipe` via `verified_recipe()` (provenance `verified: true` required). Paper: "with its sink
  recipe when the seed has one (24 of the 32 seeds)" (`paper:impl.tex:116-123`).
- **`v_dyn.library_reach_function`** (the same value the recipe used as reach) is read by: V_dyn's `library_reach` probe,
  decisive for every non-excepted seed (`M:resources/probes.yaml:153-166`; `M:verify/dyn.py:1865`); the PoC prompt's library
  source (`M:build/context.py:96-106`, decision `2026-11-03-poc-context`); `library_not_reached` for VCNIEP/CNP; the rejection
  report (`M:evaluate/metrics/rejections.py:224`). With reach = fq_call, V_dyn's attribution reduces to "fq_call ran".
- The recipe's own `checked`/`reach_is_sink` text is not read by the build (only `sink_recipe` and its provenance).

### 4.5 In plain words, with examples

The recipe is a tiny, tested "how to call it" snippet. A model reads the library's real source and writes the call the app
should make, with the word `INPUT` where the attacker's data goes. The sandbox runs it twice with two harmless values and
checks that the library really executed that call with `INPUT` as an argument and that `INPUT` changed what happened. If so,
SYNTH is shown the snippet so its app calls the library the right way. It proves the call is *well-formed and takes the
input*; it does not prove the input reaches the bug.

- **Harvested (reach = sink), tornado CVE-2025-67724** (`D/runs/retry-20-1/harvest.json`): fq_call `RequestHandler.set_status`,
  reach `set_status`. Recipe: build an `Application`, a fake connection and a `RequestHandler`, then
  `handler.set_status(200, reason=INPUT)`; inputs `'All Good'`, `'Not Found Here'`. `checked`: "entered
  tornado.web.RequestHandler.set_status and set_status, no error; INPUT reached it; results not compared (nothing returned);
  the reach is the sink itself, so which path ran inside it is not checked."
- **Hand-run (reach ≠ sink), monai CVE-2025-58757** (`sources/2026-10-25-recipe-generation.md:13-15`):
  `pickle_operations({"..._transforms": INPUT}, key="_transforms", is_encode=False)` with `--reach pickle.loads`: the check
  also requires that `pickle.loads` ran with INPUT itself among its arguments, i.e. the call took the path to the dangerous step.

### Facts that matter for the decision (Q4)
- The recipe exists to make SYNTH call api_c correctly (decision 20); it is checked with harmless inputs only, because the seed
  holds no exploit (decision 2026-10-05). #12's first spec also wanted affected-fires / fixed-does-not; that moved to the build.
- `reach_function` is the deeper function the run must reach; the probe, the CLI (`--reach`) and V_dyn's `library_reach` all
  support reach ≠ api_c, and #12/#46 intended it to be the internal/vulnerable function.
- reach = pick in the harvest is a carried-over **pre-fill flagged for human review** (old `to_seed.py`; v2 `unverified`), not a
  decision; with review skipped (option A) it became the final value in every harvested seed.
- The same field drives V_dyn attribution and the PoC prompt's source context, so setting it to a root-cause function would change
  three things at once: the recipe check, V_dyn's `library_reach`, and what the PoC model sees.
- `taint_param` (INPUT in the right parameter) was agreed on #54 and never built.

---

## Not verified / gaps
- PR #27/#32 review threads were read only through the wiki's summaries, not on GitHub; `gh issue view` prints no comment dates
  (dates come from the wiki pages that cite them).
- Why "last affected" was preferred over other versions is inferred from the differential design (§3.2), not stated in a source.
- The local paper drafts may differ from the Overleaf master; counts in §1.2 are from `paper-drafts-2026-12-10/ov-short`.
- Golden-prompt and stored-record counts are file counts containing the token, not a migration plan.
