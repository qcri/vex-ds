# How the VEX-DS harvester works (`vexds seed harvest`)

Code read at `origin/main` (9856d8b5) and at `f5244de0` (what the harvest-scale test ran).
`F:` = `f5244de0:src/vexds/harvest/`, `M:` = `origin/main:src/vexds/harvest/`. When only one is given, the
file is identical in both (`git diff origin/main f5244de0 -- src/vexds/harvest` touches only `cli.py`,
`facts.py`, `emit_v2.py`, `sources.py`; see section 0).

## 0. How the harvest-scale test called it

- `D/run_step.sh`: `run_harvest.py --from-file <ids> --out runs/<name> --format v2 --judge --recipe --transitive`,
  run from worktree `agent-ac48c4232183c421c`; every `runs/*/meta.txt` says `commit f5244de0e302…`.
- **Flags on:** `--judge` (implies `--resolve`, `F:facts.py:219`), `--recipe` (also implies `--resolve`),
  `--transitive`, `--format v2`. **Off:** `--safe-alt` (no safe-alt LLM call ran: 0 of 104 eligible rows have
  `safe_alt`), `--eligible-only` (seeds written for every row), `--no-cache` (cold caches in `D/cache/`).
- **Model:** `VEXDS_RECON_MODEL=claude-opus-4-6` (Foundry). It is used for the judge and the recipe. All
  `runs/*/llm_calls.jsonl` lines are `vexds.harvest.judge` (172) or `vexds.harvest.recipe` (242), all
  `claude-opus-4-6`, 0 errors. SYNTH also used Opus 4.6, so 102 of 104 eligible rows have
  `judge.same_model_as_synth: true`. The schema says the model separation is "not met".
- `run_harvest.py` only adds timestamps and a token log (it monkey-patches `Messages.create`). `drive_harvest.py`
  harvests batches of 10 from `selection/ranked-all.txt` until N are "accepted", meaning
  `disposition == eligible and v2.valid` (`drive_harvest.py:accepted`). Incomplete rows are retried once.
- After that, `D/prepare_seeds.py` ("option A") empties every `unverified` list and marks those fields
  `verified: true … NOT reviewed`. It sets `mutation_profile` for CWE-94/918/91/77 and skips seeds whose CWEs
  are all in a NO_ORACLE set (79, 89, 90, 91, 915, 20, …).

**f5244de0 vs origin/main (harvester only):** f5244de0 adds `sources.fixed_release` (`F:sources.py:613`), which keeps
`fixed_version` only when PyPI has that release, and otherwise gives a reason `UNSET (<case>)`. It adds
`sources.fixed_commit` (`F:sources.py:664`), which writes `library.fixed_commit {repo, commit}` when there is no PyPI
release. It adds `sources.no_fix_skip` (`F:sources.py:649`, called at `F:cli.py:85`), which writes no seed when
there is neither. It also adds `emit_v2` provenance for those fields (`F:emit_v2.py:118-121,161-165`). On
origin/main, `fixed_version = m.fixed or fixed_versions[0]` without any PyPI check (`M:facts.py:335`). Nothing
else differs: the ranker, judge, resolve, recipe, classify and safe-alt are the same. In the run, 1 CVE was
skipped for "no fix".

**vulnfuncs.py:** the harvest does not import or call it. Its only reference outside itself is the separate command
`vexds seed vulnerable-functions` (`origin/main:src/vexds/cli/commands.py:43`). Neither `facts.py`, `cli.py`
nor `emit_v2.py` mentions it at either commit.

---

## 1. Pipeline, step by step

The per-CVE driver is `harvest()` → `_harvest()` (`F:facts.py:210-386`; `M:facts.py:205-381`). `cli.harvest_main`
(`F:cli.py:19-117`) loops over ids, checks that Docker is up when resolve/judge/recipe is on (`F:cli.py:62-67`),
then writes the seed and the `harvest.json` row. One exception per id becomes an `error` row (`F:cli.py:73-77`).

| # | Step | Input → output | Function (file:line) | Kind | Thresholds / notes |
|---|---|---|---|---|---|
| S1 | **Aggregate advisories** | CVE/GHSA id → `MultiAdvisory`: descriptions per source, CWEs, PyPI name, version events, references, `fix_commits`, `git_repos`, dates, state | `sources.aggregate` `M:sources.py:600-643` (`F:711`); pullers `_pull_cve_state` 304, `_pull_nvd` 325, `_pull_osv`/`_parse_osv` 351-411, `_pull_ghsa` 443, `_follow_osv_aliases` 414, `_accept_cpe_product` 475, `_pull_gemnasium` 512 | **network**: cveawg.mitre.org, NVD 2.0 API, api.osv.dev (+ GHSA/PYSEC aliases), api.github.com/advisories, GitLab gemnasium-db raw, pypi.org JSON | Cached in `$VEXDS_HARVEST_CACHE`, v5. Not cached on a fetch failure. Reused only for 24 h unless "settled" (NVD+OSV+GHSA answered and a CWE is present, `M:sources.py:590`). gemnasium's blanket CWE-937/1035 are dropped. **`fix_commits` = every `github.com/<o>/<r>/commit/<sha>` URL among the references of any source** (`_add_ref`, `M:sources.py:284-290`). Nothing checks that it is *the fix*. |
| S2 | **Pin the affected version** | MultiAdvisory → `last_affected`, `version_source`, `fixed`, `introduced` | `_resolve_pin` `M:sources.py:540-581` (called in S1, line 630) | network (PyPI releases) + code | Order: OSV `last_affected`, then the newest listed OSV version (stable preferred), then a package-less GIT range's last_affected if it is a PyPI tag, then the highest PyPI release below `fixed` (at or after `introduced`), then the latest PyPI release when there is no fix ("provisional"), else unset. A pin at or above the fix is dropped. A pre-release becomes the highest stable release at or below it. |
| S2b | *(f5244de0 only)* **Fixed release / fix commit** | MultiAdvisory → `fixed_version` (only if on PyPI) + reason; else `fixed_commit` | `fixed_release` `F:sources.py:613`, `fixed_commit` `F:sources.py:664`; used `F:facts.py:288-290` | network (PyPI JSON) | The fix commit comes from the OSV GIT `fixed` event first, then a commit link. It must be a full 40-hex sha, restricted to the PyPI project's own GitHub repo when PyPI names one. |
| S3 | **Fetch fix patches** | `fix_commits` → raw `.patch` texts | `fixcommit.gather_patches` `fixcommit.py:121-131` (`F:facts.py:234`) | **network**: github.com `<commit>.patch`. Only if no commit link: OSV GIT `compare/<intro>...<fixed>.diff` | Cached by URL sha1. Fetch failures go into `fetch_failures`, so the row becomes `incomplete`. PR links and release diffs are **not** used here (only in safe-alt, S10). |
| S4 | **Extract changed functions** | patches → `{name: Changed(files, added_def, hunk_ctx)}` | `fixcommit.extract` `fixcommit.py:103-118` | deterministic regex | Names = the `def` in each `@@ … def X` hunk header (`_HUNK_DEF`; this is the nearest def *above* the hunk, as git's context) and any added `+def`/`+class`. Only `.py` files that are not test, doc or example paths (`is_test_path`, l.46: any path containing "test" or "example", or "/docs/"). Commit messages are stripped first (`_without_messages` l.70). `Changed.score()` (l.59) is **never called**. |
| S5 | **Classify** | advisory prose + reported CWEs → `category` (`deserialization`/`taint_style`/None), `inferred_cwe`, evidence | `classify.infer` `classify.py:61-94`; `profile_for` 97-111 | deterministic regex + table | `_RULES` l.19-30 are keyword → (category, CWE), first match wins. A reported CWE that maps (via `resources/cwe_categories.yaml`) wins. Prose decides only when every reported CWE is generic (`GENERIC_CWES` l.34). CWEs spanning 2 categories → None. A specific unmapped CWE → None. `profile_for` → `kind`, `effect`, `safe` default and `vstat` engine (`CWE_PROFILE` l.40-57). |
| S6 | **Import names** | pypi_name + fix file paths → `own` (top-level modules, best first) | `capi.import_names` `capi.py:183-205` (`F:facts.py:239`) | deterministic | The first directory of fix paths (skipping src/lib/…) by count, then dist name variants (`py`/`python_` prefix stripped). |
| S7 | **Propose c.api candidates** | merged advisory text, raw patch text, fix names, category → ranked `Cand` list | `capi.propose` `capi.py:171-177` → `propose_baseline` 153-168 (`F:facts.py:240`) | deterministic regex + score | Sources: dotted symbols in prose (`_DOTTED`, filtered by `_looks_like_callable`), bare names next to "()/method/function/…" (`_NEAR`; minus stop words, ≥4 chars), every fix-changed name (`in_fix`), and **class canonical sinks** (`CLASS_SINKS` l.56-79) when a trigger regex matches prose **or the raw patch** (for example `\.\./` or "traversal" → `os.path.join` for *any* taint_style CVE). **Score** (`Cand.score` l.120-132): +4 dotted with a Capitalised head (Class.method); +4 class_sink; +3 dotted in prose; **+1 changed by fix**; public_api **+6 if named_in_text else +2** (set in S8); −5 unresolved; −8 dunder; −4 private. `in_prose_near` adds 0. **Confidence** (l.134-138): reanchored → always `medium`; score ≥6 `high`, ≥3 `medium`, else `low`. |
| S8 | **Ground in the public API** (`--resolve`) | ranked list + `public_api(purl, last_affected)` → re-scored list (+ added symbols) | `resolve.public_api` `resolve.py:497`; `capi.ground` `capi.py:208-252` (`F:facts.py:245-250`) | **Docker sandbox** (per-CVE image built from PyPI once; probe runs with `--network none`) | Public API = `dir()` of each import root that does not start with `_`, functions and classes, plus one level of class methods (`_PUBLIC_API` resolve.py:260-286). A submodule function that is not re-exported is **not** public. `is_public`: exact name; a bare name matches **any method's tail**; for a dotted name, drop the own-module head. `named_in_text` = the tail occurs in **advisory + raw patch** text (haystack `F:facts.py:250`). A fix-changed public name therefore also gets +6. Not public, not in the fix, not a class sink → `unresolved` (−5). Public API names whose tail (≥4 chars) is in that text are **added** as new candidates. Probe failure → API `None`, ranking unchanged, a gap is recorded. |
| S9 | **Re-anchor a raw sink** | ranked list → ranked list | `capi.reanchor` `capi.py:269-280`; `is_raw_sink` 255-266 (`F:facts.py:251`) | deterministic | If the top is a raw sink (eval/exec/compile, or a lowercase dotted name whose head is not an own module), replace it with **the shortest public fix-changed name** (sort key `(startswith "_", len)`). `reanchored_from` is set, so confidence becomes `medium`. |
| S10 | **LLM judge** (`--judge`) | top-8 candidates as records → re-ordered list + verdict | `facts._judge` `F:facts.py:180-201` (`M:175-196`); `judge.rank` `judge.py:125-164`; prompt `judge.SYSTEM` `judge.py:37-49` | **LLM**: `$VEXDS_RECON_MODEL` (run: claude-opus-4-6), max_tokens 600, adaptive thinking, effort low; cached per prompt sha | Records (`TOPK=8`, judge.py:33): `name`, `visibility` (public/not-in-package/private/unknown), `changed_by_fix` (bool), `named_in_advisory` (advisory tokens only), `signature` (from a `shape` probe, resolve.py:507). User msg: cve, class, the advisory (deduplicated, **first 1500 chars**, judge.py:107-114), candidates. **No diff text, no source code.** Prompt: "treat changed_by_fix as the INTERNAL sink -- map UP to the public caller rather than picking it". But the judge "cannot add a name" (judge.py:8; `_parse` keeps only known names, l.122), so it must pick one of the given candidates. Skipped when ≤1 record. `judged` = the reply's first name is the new top (`F:facts.py:284`). |
| S11 | **Resolve the pick** (`--resolve`) | top name → `{found, module, defining_module, qualname, via_class, file, roots}` | `resolve.resolve` `resolve.py:483-494`, probe `_RESOLVE` 94-258 (`F:facts.py:258-271`) | Docker sandbox | 5 lookups: module prefix + attrs; a top-level export; a walk of submodules and their classes (bare method → `via_class`); builtins; relative to the root. Outside the package (e.g. `_pickle`) → `outside_package`. If found: `module`, `import_name` and `reach_fn` (= qualname tail) come from the probe. **Not found does not stop or demote anything.** It only changes `fq_call_head_from` to "guessed". |
| S12 | **fq_call form** | top name, module, qualname, via_class → `Head.name` | `fq_call_form` `F:facts.py:30-58`, call `F:273-279` | deterministic | A dotted name keeps `Class.method` or `<module tail>.name`. A bare name becomes `<module tail>.name` or `<Class>.name`. The head is guessed from the package when unresolved (run: 11 of 104 eligible). |
| S13 | **Selection gate** | category, top, judged, raw-sink test, fetch failures, exclusion → `disposition` + `gaps` | `_disposition` `F:facts.py:138-167` (`M:133-162`) | deterministic gate | Piles, in order: `excluded_status` (REJECTED/RESERVED/withdrawn/disputed, `M:sources.py:249-267`) → `incomplete` (any fetch failure, including a fix patch) → `not_buildable` (no PyPI name) → **`eligible` iff c1 (category not None) and c2** where c2 = top.confidence ∈ {high, medium} **or** (judged and top.public_api), and the top is not a raw sink (unless reanchored) → otherwise `rejected_buildable` if a CWE or a top exists, else `not_buildable`. **Resolution, the recipe and the fix are not part of the gate.** |
| S14 | **Safe alternatives** (`--safe-alt`, **off in the run**) | fix diffs (commit/PR `.diff`, else OSV range, else PyPI release diff) + c.api → note + checked alternatives | `fixcommit.gather_fix` `fixcommit.py:221-244` (`F:facts.py:292-297`); `safealt.suggest` `safealt.py:236-273`; prompt `SYSTEM` l.68-82, v2 | **LLM** (same model as judge) + network + Docker check | ≤3 diffs, 7000 chars each, fenced as untrusted. Each alternative is refused if it is the c.api itself or a DANGEROUS call. Otherwise it must be a callable of an allowlisted stdlib module (imported on the host) or must resolve in the package (Docker). Only `verified and drop_in` alternatives replace the class default (`F:facts.py:321-324`). Off → `safe_alternatives` = class default (`classify.CWE_PROFILE[...]["safe"]`). |
| S15 | **Recipe** (`--recipe`, only if S11 found) | fq_call, reach_fn, advisory → verified `sink_recipe` or error | `recipe.make_recipe` `recipe.py:976-1055` (`F:facts.py:326-335`); prompt `recipe.SYSTEM` l.575-601 (v9); user msg `_user` l.861-899; checks `problem` l.798, `_one` l.909, `verdict` l.948 | Docker probes (`recipe_source`, `recipe_check`) + **LLM** (same model), up to 3 attempts | The LLM writes ≤15 lines calling fq_call with `INPUT` plus 2 harmless inputs. It sees the source of the function, its class `__init__`, direct callees, the reach function's source and the advisory (2500 chars), but **not the fix diff**. Host-side refusals: try/except, suppress, mock, monkeypatching, writing the INPUT file, INPUT unused or assigned, identical inputs. The sandbox runs it 3× under a profiler. It passes if the sink's code object is entered, the reach function ran, there is no error, INPUT reached the arguments as is, and the results differ or are traced. In the harvest, **reach_fn = the pick's own name** (`F:facts.py:257,271`), so all 25 verified recipes have `reach_is_sink: True` ("which path ran inside it is not checked", recipe.py:1051). |
| S16 | **Emit v2** (+ transitive) | `Harvest` → `v2/<seed_id>/{seed,synth,verification,mutation}.yaml`, validated | `emit_v2.build` `F:emit_v2.py:109-213`, `write` 216, `check` 232; `transitive.make_transitive` (`F:cli.py:96-101`) | deterministic | See section 2. `check` validates with `SeedBundle` (`spec/v2.py`). Every harvested seed is a DRAFT because `unverified` is non-empty. |
| S17 | *(f5244de0)* **No-fix skip** | Harvest → skip row, no seed | `no_fix_skip` `F:sources.py:649`, `F:cli.py:83-88` | deterministic | Applies only when `fixed_version` and `fixed_commit` are both None and the reason starts `UNSET (`. |
| — | Legacy emitter (`--format legacy/both`, not used in the run) | `Harvest` → one `<pkg>_<cve>.yaml` | `emit_legacy.build` l.70, `to_yaml` l.215 | deterministic | Same facts. Every inferred value gets an inline `# NEEDS_HUMAN:` comment with a type-legal placeholder (synth prompt, PoC, recipe placeholder). It also writes kind/effect/canary, which v2 does not. |

Counts over the run (latest row per id across `D/runs/*/harvest.json`, 104 eligible). For the top pick:
resolved found 85 / not found 19 (4 outside the package); confidence high 80 / medium 24; reanchored 20; `why` contains
`changed-by-fix` 29 and `+in-advisory` 66; judge applied 102; recipe attempted 81, verified 25 (all reach = sink);
witness ssrf 15 / filesystem 89; safe_alt 0.

Worked example of S7→S9→S13 (CVE-2026-34400, alerta-server, CWE-89 SQLi, `runs/b031/harvest.json`): the raw patch or
prose matched the taint_style trigger for `os.path.join`, so the class sink was added and ranked top. `reanchor`
replaced it with the shortest fix-changed name `read` (confidence `medium`). The judge kept `read` first. `resolve`
found **no** `read`, and the gate still said `eligible`. The seed has `fq_call: alerta.read` (head "guessed"),
`library_reach_function: read`, `witness: filesystem` (for an SQLi), and the safe alternative `sqlite3.Cursor.execute`
(class default for CWE-89).

---

## 2. Field provenance (v2 seed, `F:emit_v2.py:build`)

"unverified?" = listed in the file's `unverified` (so it is reviewed or verified before the seed is buildable). Option A
(`prepare_seeds.py`) cleared all of these without review.

### seed.yaml

| Field | Set by step | How | unverified? |
|---|---|---|---|
| `schema_version`, `seed_id` | S16 | `<pypi_name lower>-<id lower>` (`F:facts.py:339`) | no |
| `language` | S16 | constant `python` | no |
| `library.purl` | S1 | `pkg:pypi/<pypi_name>` (OSV/GHSA package, or the CPE product if its repo matches) | no (provenance `auto`) |
| `library.import_name` | S6 / S11 | `own[0]`, overridden by the resolved module root. Written only if it differs from the dist name | no |
| `library.affected_version` | S2 | `last_affected` (`_resolve_pin`) | no |
| `library.fixed_version` | S1/S2 (main); S2b (f5244de0) | main: advisory fix boundary. f5244de0: only if the release is on PyPI | no |
| `library.fixed_commit` | S2b (f5244de0 only) | `{repo, commit}` when there is no PyPI fixed release | no |
| `library.python_version` | S16 | constant `3.11` | no |
| `library.upstream_fix`, `extra_reqs`, `system_deps` | — | **never written** | — |
| `advisory.id`, `uri`, `aliases` | S1 | verbatim | no |
| `advisory.cwe` | S1 | as listed by the sources (gemnasium blanket CWEs dropped) | no |
| `advisory.disputed` | S1 | `excluded_reason` set | no |
| `advisory.dates`, `disclosed`, `disclosed_by` | S1 | each record's publication date; earliest, ties to own id | no |
| `advisory.description` | S1 | `judge.dedup_advisory` (1500-char cap) | no |
| `mutation_profile` | — | **never written** (derived from the CWEs at load; option A set it by hand for 94/918/91/77) | — |
| `sink.module` | S11 (else S6 guess) | resolved public module, else `_module_of(top)` | **yes** |
| `sink.fq_call` | S7–S12 | heuristic rank → reanchor → judge → `fq_call_form`. Provenance `by: llm` with the judge's `why` and the 6 candidates | **yes** |
| `sink.safe_alternatives` | S5 (S14 if on) | class default from `CWE_PROFILE`, or checked LLM drop-ins | **yes** |
| `sink.safe_alternatives_note` | S14 | LLM note (only with `--safe-alt`; absent in the run) | yes when present |
| `sink.vulnerable_functions` | — | **never written** ([human]; vulnfuncs.py proposes but only prints) | — |
| `sink.harmful_calls` | — | **never written** ([human]; nothing proposes it) | — |
| `provenance.*` | S16 | auto/llm/derived notes per field | — |

### synth.yaml

| Field | Set by | How | unverified? |
|---|---|---|---|
| `transitive: false`, `consumer: synthesized` | S16 | constants (the `-transitive` twin sets `transitive: true`, `reach_via: []`) | no |
| `app.launch` (http, port 8000, POST /, text/plain) | S16 | constant default | no |
| `sink_recipe` | S15 | only if verified. Provenance `by: llm, verified: true` | no (counts as execution-verified) |
| `reach_via`, `app.source/commit/lockfile/...` | — | never written | — |

### verification.yaml

| Field | Set by | How | unverified? |
|---|---|---|---|
| `v_dyn.witness` | S16 from S1 CWEs | `Harvest.witness`: `"CWE-918" in cwe` → `ssrf_canary`, else `filesystem` (`F:facts.py:124-128`, `M:119-123`). `file_read` is never chosen | **no** (provenance `derived`) |
| `v_dyn.library_reach_function` | S11 / S12 | qualname tail of the resolved pick, else the last segment of the pick. **Always the entry point itself, not the root cause** | **yes** |
| `v_dyn.library_reach_file`, `entry_function`, `entry_file`, timeouts | — | not written (schema defaults) | — |
| `v_stat.engine` | S5 | `CWE_PROFILE[..]["vstat"]` (codeql, or semgrep for CWE-78); the transitive twin → codeql | no |
| `v_stat.mode` | S16 | `vstat_mode_for("synthesized")` | no |
| `v_stat.rule` | S16 | `B000` only for bandit (never chosen) | no |
| `v_spec.must_call` | — | not written (defaults to fq_call) | — |

### mutation.yaml

| Field | Set by | How | unverified? |
|---|---|---|---|
| `skip.inline_mitigations_already_exist` | S16 `_skips` (`F:emit_v2.py:38-51`) | when the CWE profile allows VCNIEP but no Xi_cwe sanitizer is known for the CWEs | no |
| `justifications` | — | never written (None = every built form in the profile) | — |

Also computed but **not written to v2**: `category`, `kind`, `effect`, `inferred_cwe`, `class_evidence`, `fix_commits`,
the full `capi` list (only its names go into provenance `candidates`), `resolved`, `gaps`, `disposition` (these are only
in `harvest.json`).

---

## 3. What is checked vs not checked (for the chosen entry point `sink.fq_call`)

| Property | Checked? | Where / why not |
|---|---|---|
| **Exists** in the pinned version | Partly. Checked with `--resolve`; **not a gate** | `resolve.resolve` (`F:facts.py:260`). Not found → only a provenance note "NOT resolved" (`emit_v2._resolved_note`) and no recipe. 19 of 104 eligible were unresolved. |
| **Importable** as written (`Head.name`) | Only via the recipe | The fq_call string is never re-resolved by the harvest. `make_recipe` resolves `fq_call` (recipe.py:985) and runs it, so it is checked only for the 25 verified recipes. |
| **Public API** | Score only, plus one gate path | `ground` (capi.py:208) adds +6/+2. The gate accepts `judged and public_api` (`F:facts.py:151`). "Public" = exported at the top level or a method of an exported class. A bare name counts as public if *any* class has a method with that tail. |
| **Takes attacker input** | No | The judge prompt asks for "a parameter that could carry attacker input" from a signature string. Nothing checks it. The recipe checks that harmless INPUT reaches the call's arguments, not that it is the vulnerable parameter. |
| **"The fix changed it"** (or it reaches what the fix changed) | No | `in_fix` is +1 in the score and a boolean for the judge. No check connects the entry point to the fix: no call graph, and no profiling of fix-changed functions during the recipe run (reach = sink itself). |
| **Behaviour** (the call reaches the code path) | Only with a verified recipe, and only "entered the function" | recipe `_CHECK` profiler; harmless inputs, no exploit. "which path ran inside it is not checked" when reach = sink (always in the harvest). |
| **Effect kind** (write / read / SSRF / exec) | No | witness from the CWE number only (`F:facts.py:124-128`). `kind`/`effect` from the `CWE_PROFILE` table are not written to v2. Nothing reads the diff or the advisory for the effect. |
| **Pinned version contains the bug** | No | `affected_version` comes from advisory ranges + PyPI ordering (S2). It is not compared with the fix diff's `-` lines, and the code is not run with a payload. |
| **Fixed version exists** | f5244de0: on PyPI only | `fixed_release` (`F:sources.py:613`). origin/main: no check. Whether the fixed version *fixes* it is left to V (fixed run). |
| **Fix commit is the fix** | No | Any GitHub commit URL in references counts (`M:sources.py:287`). f5244de0's `fixed_commit` restricts it to the project's repo, but only for `library.fixed_commit`, not for the patches in S3. |
| **Class / category** | Regex + table | `classify.infer`. Required for `eligible` (c1). |
| **Raw sink** | Yes (gate) | `is_raw_sink` (capi.py:255). A raw top is not eligible unless reanchored. |
| **Record status** (rejected/disputed/withdrawn) | Yes (gate) | `excluded_reason` (`M:sources.py:249`). |
| **Model separation** | Recorded only | `same_model_as_synth` goes into provenance. It was true in 102 of 104 eligible rows. |

---

## 4. Where the fix commit / diff is used

Feeds a decision:
1. **Collect commit URLs** from references: `M:sources.py:284-290` (`_add_ref`).
2. **Fetch patches**: `fixcommit.gather_patches` fixcommit.py:121-131 (`F:facts.py:234`). A failed fetch makes the row `incomplete` (`F:facts.py:235`, gate `F:facts.py:142-146`).
3. **Changed-function names**: `fixcommit.extract` fixcommit.py:103-118 (`F:facts.py:236`).
4. **Import name / own modules** from the fix file paths: `capi.import_names` capi.py:194-199 (`F:facts.py:239`). This feeds `library.import_name`, `is_raw_sink` and `ground`'s dotted-public test.
5. **Candidates + score +1** `in_fix`: `propose_baseline` capi.py:164-167. Also `ground` exempts in-fix names from `unresolved` (capi.py:247).
6. **Class-sink triggers** search the raw patch text: `propose` capi.py:173-176 (`F:facts.py:240`).
7. **`named_in_text` and the added public symbols** use advisory + raw patch tokens: `ground` haystack (`F:facts.py:250`, capi.py:230,246-251).
8. **Re-anchor target** = shortest public fix-changed name: `reanchor` capi.py:274-279 (`F:facts.py:251`).
9. **Judge record `changed_by_fix`** (bool only): `F:facts.py:187`. The prompt says to treat it as the internal sink.
10. **Safe-alt prompt** (diff text, off in the run): `gather_fix` fixcommit.py:221 (`F:facts.py:296`), `safealt.suggest` l.242-257.
11. *(f5244de0)* **`library.fixed_commit`** and **no-fix skip**: `fixed_commit` `F:sources.py:664`, `no_fix_skip` `F:sources.py:649`. These use the commit id only, not the diff.

Could be used and isn't:
- **Root cause / `sink.vulnerable_functions`**: the changed functions (S4) are already computed but not written. `vulnfuncs.py` (AST diff) is not called by harvest.
- **`sink.harmful_calls`**: dangerous calls removed or guarded in the diff's `-`/`+` lines (open, subprocess, urlopen, …) are not extracted.
- **Linking the entry point to the root cause**: no call-graph or source search from the pick to a fix-changed function. The judge is told "map UP to the public caller" but gets no caller names and cannot add any.
- **Judge and recipe prompts**: neither gets the diff hunks (the judge gets a bool; the recipe gets the function source, not the change).
- **Recipe reach**: `reach_function` could be the fix-changed function (the probe supports a reach ≠ sink, recipe.py:864-865, 916-918). The harvest passes the pick's own name.
- **Effect / witness**: the diff (e.g. a new `realpath`/`..` check on a read vs a write path, URL allow-list, `shell=False`) could pick `file_read` vs `filesystem` vs `ssrf_canary`.
- **Version contains the bug**: the `-` lines could be matched against the installed `affected_version` source in the sandbox.
- **Validating the fix commit** (that it touches the PyPI package's repo and `.py` sources) before using it for S3–S9.
- `Changed.score()` (fixcommit.py:59-64), which weighs non-test files, added defs and hunk context, is dead code.

---

## 5. Diagram spec

Nodes (id | label | kind):

| id | label | kind |
|---|---|---|
| N1 | Advisory ids (OSV pool, ranked) | input |
| N2 | Aggregate advisories (CVE.org, NVD, OSV, GHSA, gemnasium, PyPI) + pin affected version | network |
| N3 | Fixed release / fix commit (f5244de0) | network |
| N4 | Fetch fix patches (commit .patch / OSV range diff) | network |
| N5 | Extract changed functions (hunk headers, added defs) | code |
| N6 | Classify (CWE table + prose regex) → category, profile | code |
| N7 | Propose + score c.api candidates (prose, fix +1, class sinks) | code |
| N8 | Ground in public API (Docker probe) | code (sandbox) |
| N9 | Re-anchor raw sink → shortest fix-changed name | code |
| N10 | LLM judge: re-rank top 8 (Opus 4.6, no diff) | LLM |
| N11 | Resolve pick + Head.name form + reach fn = pick | code (sandbox) |
| N12 | Selection gate (eligible / rejected_buildable / not_buildable / excluded / incomplete) | gate |
| N13 | Recipe: LLM writes call, sandbox runs it (reach = sink) | LLM + sandbox |
| N14 | Safe-alt LLM from fix diff (OFF in run) | LLM |
| N15 | Emit v2 seed (+ transitive twin); witness from CWE | output |
| N16 | Option A: clear `unverified` without review (prepare_seeds.py) | gate (manual bypass) |

Edges (from → to: label):
- N1 → N2: id
- N2 → N3: fix events, references (f5244de0)
- N2 → N4: `fix_commits` (any commit URL), GIT ranges
- N4 → N5: patch text
- N2 → N6: prose + CWEs
- N2 → N7: prose
- N4 → N7: raw patch text (class-sink triggers)
- N5 → N7: changed names (+1)
- N6 → N7: category → class sinks
- N7 → N8: ranked candidates
- N4 → N8: patch tokens (named_in_text)
- N8 → N9: re-scored list
- N5 → N9: fix names
- N9 → N10: top 8 records (visibility, changed_by_fix bool, signature) + advisory (1500 chars)
- N10 → N11: pick (one of the given names)
- N11 → N12: top, confidence, judged, public_api
- N6 → N12: category (c1)
- N2 → N12: fetch failures, excluded status
- N11 → N13: fq_call, reach_fn (= pick) [only if resolved]
- N4 → N14: fix diffs [off]
- N12 → N15: disposition (seeds written for every pile, no `--eligible-only`)
- N13 → N15: sink_recipe if verified
- N6 → N15: CWEs → witness, v_stat engine, safe default
- N3 → N15: fixed_version / fixed_commit / skip
- N15 → N16: eligible + valid = "accepted"

Nodes with known faults (brief findings and this report):
- **N7**: the score favours advisory/public names (+6 public+in-text, +3 dotted prose, +4 Class.method) over fix-changed (+1). Class-sink triggers fire on unrelated text (alerta CWE-89 → `os.path.join`). *Brief: 20 of 32 never-admitted were wrong sink.*
- **N8**: "public" = top-level export. A bare name matches any method tail. named_in_text also counts patch text.
- **N9**: shortest fix-changed name, not the most relevant one. Confidence is forced to `medium`.
- **N10**: cannot add the real entry point. No diff. Same model as SYNTH (102/104). *Brief: in 11 of 43 seeds its own note says no candidate is the real entry point.*
- **N11 / N12**: "--resolve checks a name exists, not what it is" (brief). A not-found pick is still eligible (19/104).
- **N13**: reach = pick, so it never checks a path to the root cause (25/25 `reach_is_sink`).
- **N15**: witness from the CWE number only (`file_read` never). `vulnerable_functions` and `harmful_calls` are never written, so VCNP is refused and the VCCA reach check is only recorded. *Brief: 7 wrong witness.*
- **N16**: no human review of the [llm] fields.

---

## 6. Open questions / unverified

- I did not check *why* `public_api`/`resolve` disagree in cases like alerta `read` (reanchored, not public, not found). That it got +1 from the fix and `medium` from reanchor is from `harvest.json`. The trigger that added `os.path.join` (prose vs patch text) is inferred, not traced.
- The brief's "+6 if named in text and public": since `ground`'s haystack includes the raw patch (`F:facts.py:250`), a fix-changed *public* name also gets +6. The real asymmetry is public top-level export vs internal helper, not advisory vs fix. Verified in the code; how often it decided a pick is not measured.
- The `@@ … def X` hunk header names the def enclosing the hunk's *start context*. For a hunk in a function that follows another, git may report the previous def. Not measured how often S4 mis-attributes.
- `is_test_path` drops any path containing "test" (e.g. `pytest_*` plugins, `contest/`, `latest.py`). The impact on the run is not measured.
- The 1500-char advisory cap for the judge (`dedup_advisory`) may cut off the sentence naming the API in long GHSA texts. Not measured.
- Whether `vexds build` (not the harvester) re-derives `mutation_profile`/`v_spec.must_call` the same way for these seeds is outside this report.
- Stats in section 1 take the latest row per id across `runs/*/harvest.json` in mtime order, the same as `drive_harvest.state()`. 104 eligible vs the summary's 103 accepted is the one row with an invalid v2 (msmcp-azure, null affected_version, per `runs/step20/SUMMARY.md`).
