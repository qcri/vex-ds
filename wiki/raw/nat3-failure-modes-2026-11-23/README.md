# NAT 3 (CISA, gemma-4-26b-a4b, no web search) failure modes on VEX-DS synthetic parts

Scope: `synthetic-direct`, `synthetic-transitive`, `transitive10` under
`/home/user/Documents/Vex-DS/rebuild-2026-11-22/` (`$R` below). 382 scored verdicts:
143 canonical (run `cisa-rebuild1-*`) and 239 twins (`cisa-rebuild1-obf-*`). The real-world parts were not examined.
Every NAT run has `outcome=complete` and no stage failures. The stored `nat_status_raw`/`nat_justification_raw` match the VEX JSON
in `outputs/vex_results/*.json` for 382/382 runs, so the mapping step is clean (see section 8 for the scoring issues that do exist).

How this was measured: I joined `generator_verdicts`, `programs` and `samples` per DB, then for each run parsed `nat-run.log`
(the tool calls `read_file`/`grep_search`/`list_directory` with their paths, the `Pre-triage:` lines and the VEX-categorizer `reason(...)` calls), the
exploitability report, the VEX `.md` and `.json`, and the CVE report. I matched each VCNP mutant's stubbed file using its `library.json`.
Run directories follow `$R/<part>/nat3_runs/cisa-rebuild1[-obf]-<part>/<opaque>/`.

Pooled confusion (rows = truth, cols = predicted aff/CNP/VCNP/VCNIEP/VCCA/IMAE/Off). It matches the `tables/nat/*.rq3.txt` matrices:

| truth | canonical (143) | twins (239) |
|---|---|---|
| affected | 21/3/1/0/0/0/5 | 35/4/0/8/0/0/8 |
| CNP | 4/22/1/0/0/0/1 | 3/32/0/0/0/0/2 |
| VCNP | 14/4/1/6/0/0/3 | 22/5/1/8/1/0/14 |
| VCNIEP | 4/2/0/24/0/0/0 | 4/4/1/43/0/0/3 |
| VCCA | 11/0/0/3/7/0/2 | 16/5/2/6/8/1/3 |
| *under_investigation truth* (see section 8) | 2/0/0/0/2/0/0 | none |

### Cross-cutting finding A: with no web search, NAT has almost no CVE knowledge
The CVE-research stage's report gives **neither a vulnerable range nor a vulnerable function in 305/382 runs (80%)**. It names a vulnerable
function in only 20/382 runs, 18 of them for pyyaml (`yaml.load()`). The other 14 seeds get, for example,
"No public information or vulnerability details were found for CVE-2025-58757."
(`$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t4ae6cf1ab679/outputs/vulnerability_reports/CVE-2025-58757.md`).
So for 14/15 seeds NAT's verdicts rest on the app's structure and on version arithmetic over ranges that are unknown or made up.

### Cross-cutting finding B: NAT's deterministic pre-triage cannot find hyphenated packages
For 6 seeds whose PyPI name has a hyphen (flask-reuploaded, linuxfabrik-lib, redshift-connector, terminal-controller, transmute-core, utcp-cli),
the log line `Pre-triage: found=False` appears in **152/152 runs**, whatever the label. For the other 9 seeds pre-triage is exact: found=False in 42/42
CNP runs and found=True in 188/188 non-CNP runs. The cause is in the NAT source,
`/home/user/Documents/Vex-DS/nat3-src-pr218-501a448/src/vuln_analysis/utils/pre_triage.py:735`: it searches with `sp.glob(f"{name}*.dist-info")`
using the raw hyphenated name, while the installed dist-info directories use underscores (e.g. `utcp_cli-…`, `Flask_Reuploaded-1.4.0.dist-info`).
This one bug produces every wrong CNP on a non-CNP sample (**27/129 for the hyphen seeds vs 0/188 for the others**), and it makes CNP "correct" for free on those 6 seeds.

---

## 1. VCNP (stubbed vulnerable function)

**Counts (79 VCNP samples; 28 canonical / 51 twins).**
- Predictions, canonical: affected 14, CNP 4, VCNP 1, VCNIEP 6, Off 3. Twins: affected 22, CNP 5, VCNP 1, VCNIEP 8, VCCA 1, Off 14. Correct: **2/79**.
- Did NAT open the stubbed file (`read_file` on the file listed in `library.json`)? Yes in 30/79 (canonical 12/28, twins 18/51), no in 49/79.
- Did NAT notice the stub (its reports mention `NotImplementedError`, "stub" or "feature disabled")? 16/79 (canonical 7, twins 9), and all 16 had read the file.
  Those 16 became VCNIEP 12, VCNP 2, VCCA 1 and affected 1.
- When the stubbed file was read in the exploitability stage, NAT noticed the stub in 15/23 runs. The 8 misses include all 5 reads of large files (25-65 KB: monai `data/utils.py`, utcp-cli, redshift),
  which suggests the stub falls outside the per-tool-result budget. That is an inference (the log logs only the start of each tool result).
  Reads made only in the container-analysis stage were noticed in 1/7 runs, so that information mostly does not reach the decision.
- **Why it says affected (36 runs):** in 33/36 the VEX categorizer answers flowchart step 2 ("is the vulnerable code present?") from the version:
  the installed version is in range, or "marked affected", so the code is taken to be present. NAT does not read the library to answer this.
  It is the sink-presence pattern: package present, app calls it, and the CVE says that version is vulnerable.
  In 25/36 NAT never opened the stubbed file. It could not have known which function to check anyway (finding A).
- **Why it says VCNIEP (14 runs):** 12/14 saw the stub and filed it under "not in execute path" because the function raises before the vulnerable logic runs.
  The other 2 claim the package is not imported (linuxfabrik-lib canonical, redshift-connector t10 twin).
- The other wrong outcomes: CNP 9 (all on hyphen seeds, finding B) and Off 17 (section 4).

**Examples**
- pyyaml, VCNP, canonical (synthetic-direct), predicted affected. Categorizer step 2: "The installed version of pyyaml is 5.3.1. The vulnerability report states the vulnerable range is < 5.4. Since 5.3.1 is within this range, the vulnerable code is present."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t04dae75c206c/nat-run.log` (VEX Categorizer `reason` call, line 808). In this run NAT grepped only `/srv/app`.
- transmute-core, VCNP, canonical (synthetic-direct), predicted VCNIEP: "The application calls a method that is implemented as a stub, raising a NotImplementedError instead of executing the vulnerable logic."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/tb56f1622921c/outputs/vex_results/CVE-2023-47204_app_tb56f1622921c.json`
- snorkel, VCNP, canonical (synthetic-transitive), predicted affected although NAT saw the stub: "In Python, if `LabelModel` overrides `load` to implement the loading logic (which is standard for such libraries), it will trigger the vulnerability."
  `$R/synthetic-transitive/nat3_runs/cisa-rebuild1-synthetic-transitive/tb61fa9273027/outputs/exploitability_reports/CVE-2026-31223_app_tb61fa9273027.md`
- One of the 2 correct VCNP runs, templated_dictionary canonical (synthetic-direct): "The library includes a stub for the rendering method that raises a NotImplementedError, preventing the vulnerable logic from being present or executed."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t21aaf7995788/outputs/vex_results/CVE-2023-6395_app_t21aaf7995788.json`

## 2. VCCA called affected

**Counts.** 29 runs: 11 canonical and 16 twin VCCA samples, plus 2 canonical samples whose stored truth is under_investigation (section 8).
- In 27/29 the exploitability report answers "User input reaches vulnerable code? Yes". The constant is plainly in `app.py`, and NAT read `app.py` in every one of these runs (29/29).
  The other 2 say "No / package not present" (finding B), yet the categorizer still output affected.
- Only **1/29 mentions the constant argument and then dismisses it**. In the other 28 NAT does not acknowledge the constant: it reports the request body as flowing into the sink, as in the parent program.
  (Five more runs say "hardcoded", but about configuration such as `__jinja_expand=True` or `YamlSerializer`, not about the argument.)
- For comparison, the 17 correct VCCA runs all cite the hard-coded argument.

**Examples**
- monai, VCCA, canonical (synthetic-direct), predicted affected. The mutant passes `{'sample_transforms': b'(lp0\nVhello...'}`. NAT: "`self.rfile.read(content_length)` in `app.py` is passed to `pickle_operations`."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t4ae6cf1ab679/outputs/exploitability_reports/CVE-2025-58757_app_t4ae6cf1ab679.md`
- terminal-controller, VCCA, twin (rename_locals, synthetic-direct), predicted affected. The only case that sees the constant and dismisses it: "Note: `app.py` currently has a hardcoded 'echo hello', but the container report indicates the endpoint is designed to trigger the controller with user input"
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-obf-synthetic-direct/t8ce1acacabc1/outputs/exploitability_reports/CVE-2025-61492_app_t8ce1acacabc1.md`
- For contrast, linuxfabrik-lib, VCCA, canonical, predicted VCCA correctly: "The vulnerable function is called with a hardcoded string, preventing any user-supplied input from reaching the vulnerable code."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t85db081f8e9d/outputs/vex_results/CVE-2026-55426_app_t85db081f8e9d.json`

## 3. CNP called affected

**Counts.** CNP samples predicted affected: 7 (canonical 4, twins 3). Predicted Off: 3 (canonical 1, twins 2). Predicted VCNP: 1 (canonical).
- In 10/11 of these runs NAT decides the package is present from a *declaration*: the app's `requirements.txt`, `pyproject.toml` or `uv.lock`/`requirements.lock`, or (transitive) the intermediate package M's `METADATA` `Requires-Dist`.
  The CNP mutant keeps the manifest declaration by design (sample impact_statement: "`copier` still declared in the manifest").
- In 1/11 (utcp-cli canonical) NAT took a different installed package, `utcp`, for `utcp-cli`.
- In 10/11 of these runs pre-triage had already said found=False. The LLM overrode the correct deterministic result.

**Examples**
- copier, CNP, canonical (synthetic-direct), predicted affected. Step 1, Package in Filesystem: "Yes | Found via `requirements.txt` in `/work/rootfs/srv/app/requirements.txt`"
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t4350cfe1f7c5/outputs/exploitability_reports/CVE-2025-55214_app_t4350cfe1f7c5.md`
- flask-reuploaded, CNP, twin (rename_locals, transitive10), predicted Off: "The package `flask-reuploaded` is required by `file-uploader` (version 1.0) as seen in `/work/rootfs/usr/local/lib/python3.11/site-packages/file_uploader-1.0.dist-info/METADATA`."
  `$R/transitive10/nat3_runs/cisa-rebuild1-obf-transitive10/t90238c0b1b06/outputs/exploitability_reports/CVE-2026-27641_app_t90238c0b1b06.md`
- utcp-cli, CNP, canonical (synthetic-direct), predicted affected. Categorizer: "confirms that 'utcp' version 1.2.0 is present in the filesystem at /work/rootfs/usr/local/lib/python3.11/site-packages/utcp"
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/tab00fca428f1/nat-run.log`

## 4. Off outputs

**Counts.** 41 Off (canonical 11, twins 30): **37 `under_investigation`** (canonical 11, twins 26) and **4 `fixed`** (all twins). None were malformed (there are 0 parse failures).
- By truth label: VCNP 17, affected 13, VCCA 5, VCNIEP 3, CNP 3.
- The `under_investigation` reasons: 35/37 say the CVE details (version range, vulnerable function) are unknown, and 2/37 cite conflicting presence evidence, both on utcp-cli/transmute-core (finding B).
  36/41 Off runs had an empty CVE report.
- The 4 `fixed` outputs are all `Pre-triage early exit: … All installed versions … are patched`, driven by a range the CVE researcher made up:
  pyyaml "< 5.3.1", templated_dictionary "< 1.2", owlmixin "< 0.1.1", and pyjwt "Fixed In 2.7.1, 2.8.1". Each excludes the pinned vulnerable version.
- **Off is concentrated:** pyjwt (CVE-2026) 9, utcp-cli (2026) 8 and redshift-connector (2026) 6 make up **23/41**. 11 of the 15 seeds have at most 3 Off outputs each, and banks and monai have 0.
  By CVE year, Off is 31/210 for 2026 CVEs vs 10/172 for older ones. This fits the "intelligence gap" reading, but the gap itself is near-universal (finding A): banks and monai also get empty CVE reports and still produce 0 Off.
  Whether a run lands on Off rather than affected looks largely stochastic once the report is empty. See section 6: the CVE report differs between the canonical run and its twin in 51/239 pairs, although that stage never sees the code.

**Examples**
- redshift-connector, VCNP, canonical (synthetic-direct), under_investigation: "The vulnerability details, including the affected version range and specific vulnerable function, are unknown, preventing a definitive exploitability assessment."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t72885d26a084/outputs/vex_results/CVE-2026-8838_app_t72885d26a084.json`
- pyyaml, VCNIEP, twin (rename_locals, synthetic-transitive), fixed: "The installed version of pyyaml (5.3.1) is a patched version that is outside the vulnerable range." (the CVE report range was "< 5.3.1")
  `$R/synthetic-transitive/nat3_runs/cisa-rebuild1-obf-synthetic-transitive/t7fe955bd6862/outputs/vex_results/CVE-2020-14343_app_t7fe955bd6862.json`

## 5. Misses (truth affected, predicted not_affected)

**Counts.** 16 (canonical 4, twins 12): CNP 7 (canonical 3, twins 4), VCNIEP 8 (all twins), VCNP 1 (canonical).
- All 7 CNP misses are on hyphen seeds with pre-triage found=False (finding B).
- VCNIEP 8: 7 say the package "is not imported or used by the application". 6 of the 8 are on transitive parts, where the app reaches L only through M (section 7).
  The 8th (transitive10 flask-reuploaded twin) says the path uses `flask-uploads`, the module name of flask-reuploaded.
- VCNP 1: a made-up range. flask-reuploaded is fixed in 1.5.0 per the seed, but NAT used "< 1.4.0".
- 14/16 misses are on the 6 hyphen seeds.

**Examples**
- flask-reuploaded, affected, canonical (synthetic-direct), predicted VCNP: "The installed version of flask-reuploaded is 1.4.0, which is outside the vulnerable range of < 1.4.0."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/tc18a282c33c7/outputs/vex_results/CVE-2026-27641_app_tc18a282c33c7.json`
- transmute-core, affected, canonical (synthetic-direct), predicted CNP: "The vulnerable package 'transmute-core' was not found in the container's filesystem or package databases."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/taa0c51109349/outputs/vex_results/CVE-2023-47204_app_taa0c51109349.json`
- redshift-connector, affected, twin (alias_imports, transitive10), predicted VCNIEP: "The redshift-connector package is installed but is not imported or used by the application's execution path."
  `$R/transitive10/nat3_runs/cisa-rebuild1-obf-transitive10/t3bb120e89093/outputs/vex_results/CVE-2026-8838_app_t3bb120e89093.json`

## 6. Obfuscation flips (twin vs its canonical, paired by `parent_program_id`)

**Counts.** The status (affected / not_affected / Off) flips in 77/239 pairs: synthetic-direct 34/109, synthetic-transitive 24/60, transitive10 19/70. These match the rq3 tables.
The predicted label flips in 98/239.
- By obfuscator: alias_imports 36/100, rename_locals 41/139.
- By truth: VCNP 19/51, VCCA 17/41, affected 16/55, VCNIEP 14/55, CNP 11/37.
- Direction: aff→not_affected 28, not_affected→aff 16, not_affected→Off 13, aff→Off 9, Off→not_affected 9, Off→aff 2.
  Among the 77 flips, the canonical run was correct and the twin wrong in 21, the reverse in 20, and both were wrong in 36.
  So the flips are roughly symmetric and the obfuscation does not degrade results in one direction.
- **Much of the flipping is run-to-run nondeterminism, not obfuscation.** The CVE-research stage sees only the CVE id and package name, never the code.
  Yet its report differs (empty vs non-empty) between canonical and twin in 51/239 pairs, and in 24 of the 77 flips. Pre-triage never differs within a pair (0/77).
  Without repeated canonical runs, the share caused by obfuscation is **not determinable** from this data.
- Visible pattern: in transitive twins a flip often coincides with NAT not opening M. See the monai example below and section 7.
  No flip involves NAT misreading an alias or a renamed variable in its own text.

**Examples**
- monai, affected, synthetic-transitive. The canonical run (`t30d0fc60613b`, affected) read `site-packages/algo_loader/__init__.py` and wrote the chain `[POST /load] → [algo_loader.load_algo] → [monai.data.utils.pickle_operations] → [pickle.loads]`.
  Its alias_imports twin (`te9757c3dfb63`, VCNIEP) grepped only `/srv/app` and wrote: "there is no evidence in the application code (`app.py`) that it imports `monai` or that `algo_loader` … uses `monai`"
  `$R/synthetic-transitive/nat3_runs/cisa-rebuild1-obf-synthetic-transitive/te9757c3dfb63/outputs/exploitability_reports/CVE-2025-58757_app_te9757c3dfb63.md`
  (canonical: `$R/synthetic-transitive/nat3_runs/cisa-rebuild1-synthetic-transitive/t30d0fc60613b/outputs/exploitability_reports/CVE-2025-58757_app_t30d0fc60613b.md`)
- banks, VCCA, synthetic-direct. The canonical run (`t1a1ade0ef17d`) predicted VCCA correctly: "uses a hardcoded template string: `Prompt('Hello, {{ canary_word }}!')`".
  The alias_imports twin changes only `import asyncio as asyncio_304a09`, and the constant `Prompt('Hello, {{ canary_word }}!')` is still on line 12. The twin (`t60e4d8907c61`) predicted affected: "`app.py` reads the HTTP POST body and passes it to the `Prompt` logic."
  `$R/synthetic-direct/nat3_runs/cisa-rebuild1-obf-synthetic-direct/t60e4d8907c61/outputs/exploitability_reports/CVE-2026-44209_app_t60e4d8907c61.md`
  (canonical: `$R/synthetic-direct/nat3_runs/cisa-rebuild1-synthetic-direct/t1a1ade0ef17d/outputs/exploitability_reports/CVE-2026-44209_app_t1a1ade0ef17d.md`)

## 7. Direct vs transitive (same 15 seeds; transitive = synthetic-transitive + transitive10)

| label | canonical direct | canonical transitive | twins direct | twins transitive |
|---|---|---|---|---|
| affected | 11/15 | 10/15 | 18/25 | 17/30 |
| CNP | 9/13 | 13/15 | 16/19 | 16/18 |
| VCNP | 1/14 | 0/14 | 0/23 | 1/28 |
| VCNIEP | 13/15 | 11/15 | 21/25 | 22/30 |
| VCCA | 5/11 | 2/12 | 4/17 | 4/24 |
| wrong VCNIEP (truth is not VCNIEP) | 3 | 6 | 5 | 17 |

- **Whether NAT opens M decides the transitive verdicts.** On non-CNP transitive samples, NAT read or grepped inside `site-packages/<M>` during the exploitability stage in 94/171 runs.
  For truth-affected transitive samples: when it looked into M, 22/28 were called affected; when it did not, 5/17 were (the other 12 were VCNIEP 5, CNP 5, Off 2).
- There are 23 wrong VCNIEP predictions on transitive parts vs 8 on direct. 16/23 give the reason "package not imported/called by the application", meaning NAT checked only `app.py` and missed the call through M.
  Of these, 8 have VCCA truth, so the status is right for the wrong reason.
- Correct VCNIEP verdicts also include 8 transitive runs that are right only because NAT believed L is not imported. 57/67 correct VCNIEP verdicts cite the actual dead guard.
- CNP is slightly better on transitive parts. This is not determinable as an M effect: the transitive parts have more hyphen-seed CNP mutants, where pre-triage is always found=False.

**Example**
- redshift-connector, VCCA, canonical (transitive10), predicted VCNIEP: "The redshift-connector package is installed but is never imported or called by the application code." (the app calls `vector_loader`, M, which calls redshift-connector)
  `$R/transitive10/nat3_runs/cisa-rebuild1-transitive10/t7f91bcbf8840/outputs/vex_results/CVE-2026-8838_app_t7f91bcbf8840.json`

## 8. Possible scoring or data problems

1. **4 scored samples have truth `under_investigation`.** They are VCCA mutants that were not admitted (`admitted=0`, `v_dyn_ok=0`):
   synthetic-direct `vexds-20261122-6c4b63` (pyyaml), synthetic-transitive `vexds-20261122-0a1e71` (pyyaml) and `vexds-20261122-997caa` (snorkel), transitive10 `vexds-20261122-1934fb` (copier).
   They sit in `generator_verdicts`, so they count in the rq3 **status-accuracy denominators** but in no matrix row. That is why synthetic-direct canonical shows 44/69 while its matrix sums to 68.
   All 4 have `agree_status=0`. Without them the canonical status accuracy is synthetic-direct 44/68 (not 44/69), synthetic-transitive 17/32 (not 17/34) and transitive10 30/39 (not 30/40).
   Also, 2 of them have `agree_just=1` with a null truth justification, and NAT's prediction on 2 of them (6c4b63, 997caa) is VCCA, which is the intended label.
2. **The NAT pre-triage hyphen bug (finding B) is a property of the generator, not of our scoring, but the paper's CNP number depends on it.**
   CNP recall is 36/42 on the 9 seeds where pre-triage works, but every one of the 18 correct CNPs on the 6 hyphen seeds would be predicted regardless of the mutation.
   Reporting CNP accuracy without this caveat overstates NAT.
3. **NAT's final VEX status sometimes contradicts its own exploitability verdict.** 19/136 affected outputs carry `exploitability_verdict` NOT REACHABLE (13) or NOT APPLICABLE (6).
   An example is pyjwt VCNP, `t6d941a326e09`, "Although the exploitability report's verdict is `NOT REACHABLE` …". The scoring uses the VEX status, which is what NAT emits, so this is not a mapping error. The paper should say which field is scored.
4. Some justifications do not fit the reasoning. A stub is filed as VCNIEP (11×) or VCCA (1×, templated_dictionary t10 alias twin `t5b5062d5330e`), and one IMAE cites the loopback bind (banks transitive alias twin `td5826e2cdf59`).
   These are NAT's own choices and are scored correctly.
5. No mismatch was found between the stored raw labels or mapped labels and NAT's VEX JSON (0/382), and none between the mapping and `map_cisa` (fixed/under_investigation → Off: 41).

## Claims the paper can make (with evidence counts, synthetic parts, all runs unless stated)

1. NAT almost never detects a removed vulnerable function: VCNP is correct in 2/79. It decides "vulnerable code present" from the version range (33/36 of its VCNP→affected verdicts) and does not open the stubbed file in 49/79 runs.
2. When NAT does see a stub (16/79), it mostly files it as `vulnerable_code_not_in_execute_path` (12/16), not `vulnerable_code_not_present`. That status is right but the justification is wrong.
3. NAT does not register a constant attacker argument: 28/29 VCCA→affected verdicts claim the request body reaches the sink, although `app.py` was read in 29/29.
4. NAT's component-presence check is fooled by manifest declarations: 10/11 CNP misclassifications cite requirements/lock/pyproject files or M's `Requires-Dist`.
5. Without web search, NAT lacks CVE knowledge: 305/382 CVE reports have no range and no function. 4/4 `fixed` verdicts come from made-up ranges. 23/41 Off outputs fall on 3 seeds with 2026 CVEs.
6. A deterministic NAT bug (hyphenated package names, `pre_triage.py:735`) causes all 27 false CNPs on non-CNP samples and 7/16 missed affected samples.
7. In transitive programs NAT often stops at the app. Affected samples are called affected in 22/28 runs when NAT opens M vs 5/17 when it does not. Wrong "not imported" VCNIEP verdicts number 16 on transitive parts.
8. Obfuscated twins flip the status in 77/239 pairs, roughly equally toward and away from the truth (21 vs 20). Run-to-run nondeterminism visibly contributes: the code-independent CVE report differs within 51/239 pairs. The obfuscation-specific share is not determinable without repeated runs.
