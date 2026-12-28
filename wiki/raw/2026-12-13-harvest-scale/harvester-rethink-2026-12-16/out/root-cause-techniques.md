# Root-cause function identification: techniques from the literature and practice

Literature search, 2026-12-17. Scope: how other people find the **root-cause / vulnerable
function** of a known CVE (not the sink, not the entry point). CLEAR (arXiv 2608.03134) and
arXiv 2612.00291 are cited only for comparison.
Tags: **[V]** checked against the primary source (paper abstract/full text, official docs or
source code). **[S]** taken from an abstract or search snippet, full paper not read.
**[U]** could not be verified.
"Fit" means our setting: PyPI wheels, OSV/GHSA advisories, sometimes no linked fix commit,
and we can run code in Docker.

---

## 1. From the fix (patch-based)

### 1.1 Eclipse Steady / Vulas: changed constructs of the fix commit
- Ponta, Plate, Sabetta, "Beyond Metadata: Code-centric and Usage-based Analysis of Known
  Vulnerabilities in Open-source Software", ICSME 2018, arXiv 1806.05893 [V]. Extended in
  EMSE 2020, doi:10.1007/s10664-020-09830-x [S]. Tool: github.com/eclipse/steady.
- Input: the fix commit(s), found by hand in project "KB".
- How it picks the function: a *construct change* is (construct, add/delete/modify, AST at
  commit n, AST at commit n-1). Constructs are package, class, constructor or method, and the
  definition names Java and Python. A fix spread over several commits is diffed first vs
  last. A nested change adds both the class and the method. The paper's footnote says that
  if a commit also has unrelated changes, "a post-processing of the construct changes is
  required", and that step is manual [V]. A library is vulnerable if its copy of a changed
  construct has the same AST as the vulnerable one. If not, tree differencing decides
  whether it is closer to the vulnerable or the fixed AST [V].
- Accuracy: no numbers for localization. The EMSE paper reports that Steady findings were
  true positives in an SAP sample [S].
- Fit: this is essentially what we do now (wheel AST diff limited by the fix commit). It
  gives us nothing new on noisy commits. The "nearest AST" idea is the useful part, for
  checking that a wheel really holds the vulnerable version of the function.

### 1.2 Go vulndb `symbols` / govulncheck
- Sources: go.dev/security/vuln/database, `vulndb/doc/format.md`,
  `vulndb/internal/symbols/{populate,patched_functions}.go` [V, source code read].
- Input: the fix commit links in the report.
- How it picks the function: `vulnreport symbols` calls `symbols.Populate`, which clones
  each fix repo. `Patched()` checks out the fix commit and its single parent (merge commits
  are rejected), indexes every top-level `FuncDecl`, and marks a function as patched if it
  was deleted or its `go/printer` text changed. Added functions are never reported. Test
  files and testdata are skipped. There is no exported/unexported filter.
  `format.md` says `symbols` "should be the symbols initially detected or identified in the
  CVE or other source". A human reviews and edits them. `derived_symbols` are computed from
  `symbols` by `vulnreport fix` (static analysis, typically the exported functions that
  reach them) and must not be edited by hand. So Go keeps the **root cause** (`symbols`,
  often unexported) separate from the **entry points** (`derived_symbols`) [V].
- Accuracy: none published [U].
- Fit: high, as a design pattern. Their diff is the same as ours (changed text of each
  function, fix vs parent). What they add is (a) a mandatory human or LLM review step and
  (b) two separate fields for root cause and entry points.

### 1.3 OSV / PyPA `ecosystem_specific.imports`, GHSA `vulnerable_functions`
- PyPA advisory-database README: `ecosystem_specific.imports` is a list of
  `{attribute, modules}` entries, meant to cut false positives. The README does not say how
  it is filled [V].
- Our own count of the OSV PyPI dump (osv-vulnerabilities bucket, 2026-12-17): **6 of 27,295
  records** have `imports`, all of them PYSEC. Examples: `orjson.loads`, `orjson.dumps`,
  `local_operator.agents.import_agent`. These are public APIs, i.e. entry points rather
  than root causes [V, own measurement].
- GHSA: the REST API has a `vulnerabilities[].vulnerable_functions` field [V, docs]. The
  2022 changelog "Dependabot alerts show vulnerable function calls (Python beta)" says the
  functions are "curated as part of the publishing process", covering 79 pip advisories at
  launch [S]. Our own sample of 700 reviewed pip advisories through the REST API (300
  recent, 400 published 2021-06..2022-12) found **0** with a non-empty
  `vulnerable_functions` [V, own measurement].
- Fit: not usable as a data source for us. Too sparse, and where present it names the
  entry point.

### 1.4 Commercial curated data (Snyk, Semgrep Supply Chain)
- Snyk blog "Reachable vulnerabilities": analysts annotate each vulnerability with the
  vulnerable functions, "chosen on a case by case basis. Some of them literally contain the
  vulnerable code, while others contain the functions which enable the vulnerable
  behavior". Python reachability reached GA Dec 2025–Jan 2026 [S, vendor].
- Semgrep Supply Chain: the security research team hand-writes one reachability rule per
  CVE (all critical/high CVEs for GA languages, Python included). Rules match
  `module.submodule.function` plus argument and data-flow conditions, and the scope extends
  to "third-party callers of the vulnerable functions" [S, vendor].
- Fit: both are manual, and their labels mix root cause, enabler and entry point. Snyk
  admits that mix openly, which is exactly the distinction we want to keep apart.

### 1.5 Removing incidental changes from a fix commit
| Work | Venue | Input | Method | Reported result | Lang |
|---|---|---|---|---|---|
| PrimeVul (Ding et al.), arXiv 2403.18624 | ICSE 2025 [S, venue not shown on arXiv page] | fix commit + NVD text | ONEFUNC: vulnerable only if it is the only function the commit changes. NVDCheck: vulnerable if the NVD text names the function, or names its file and it is the only function changed in that file | Manual check of 50 functions: NVDCheck 92%, OneFunc 86%, vs BigVul 25%, CVEfixes 51.7%, DiverseVul 60% [V] | C/C++ |
| VulSifter / CleanVul (Li et al.), arXiv 2411.17274 | preprint (v7, Sep 2025) | fix commit | LLM plus heuristic filters score each changed function's relation to the fix | F1 0.82. Genuine fixes in the data go from 28.7% to 90.6% [S] | multi |
| ReposVul (Wang et al.), arXiv 2401.13169 | [U] (ICSE-Companion 2024?) | fix commit, CWE, commit msg | File level: the LLM (Tongyi, YES/NO) and static tools (Semgrep/RATS for Python) must agree. Files where they disagree are dropped | Manual check of 50 CVEs per language: **Python 80%** (LLM only 72%, tools only 74%). Average 85% [V] | C, C++, Java, **Python** |
| PyVul (Quan et al.), arXiv 2509.04260 | preprint | fix commit | GPT-4 few-shot + CoT cleansing of changed functions | **94% function-level** label accuracy, 100% commit-level. 1,157 vulns, 2,082 vulnerable functions. Raw function labels about 40% correct before cleansing [V abstract; 40.4% and 8,374→2,082 from secondary review, S] | **Python** |
| DISPATCH, USENIX Sec 2025 | peer-reviewed | entangled commit | PatchGraph + two-stage dependency analysis splits a commit into per-vulnerability patches | >91.9% recall, ≥20% better than prior work, on OpenSSL/Linux/ImageMagick/Nginx [V abstract] | C |

- Fit: high. PyVul is the closest match (Python, function level, LLM). Its numbers say a
  raw "functions changed by fix" label is right only about 40% of the time for Python,
  which matches our failures on noisy commits. NVDCheck is a free deterministic first
  filter: our "function named in the advisory" rule is the same idea. All of these classify
  *changed* functions only, so they cannot recover a root cause the patch did not touch
  (see 2.1, VFArchē).

### 1.6 Finding the fix commit when it is not linked
| Tool | Venue | Input | Method | Reported result | Open source |
|---|---|---|---|---|---|
| FixFinder (Hommersom, Sabetta et al.), arXiv 2103.13375 | DOI 10.1145/3649590 (ACM TOSEM by prefix [U]) | advisory text + repo | heuristics + NLP features, ranked by learned model | 1,248 advisories / 2,391 fix commits: fix at rank 1 for 65.06%, in top 10 for 84.03% [V] | basis of SAP **Prospector** [U: inferred from shared authors, not stated] |
| Prospector (SAP project-kb) | tool | CVE id, repo URL, optional `--version-interval`, keywords | rule-based relevance score per candidate commit | No paper numbers. A PR compared it with about 1,400 private statements and released 133 matches [S] | yes |
| VFCFinder (Dunlap et al.), arXiv 2311.01532 | ASIA CCS 2024 | GHSA advisory + repo | NL-PL models rank commits, top-5 output | top-1 80.0%, top-5 96.6%. On advisories with no patch link: top-1 81.2%, top-5 96.1% [S abstract] | github.com/s3c2/vfcfinder |
| PatchFinder (Li et al.), arXiv 2407.17065 | ISSTA 2024 | CVE description + repo | TF-IDF + CodeReviewer retrieval, then fine-tuned CodeReviewer re-ranks | 4,789 CVEs / 532 projects: Recall@10 80.63%, MRR 0.7951 [S] | yes |
| Tracer (Xu et al.), arXiv 2112.02240 | ESEC/FSE 2022 | CVE id | follows reference graphs across NVD/GitHub/issue trackers | up to 273.8% more CVEs covered than heuristics [S]. A 2025 replication says it degrades when references are late [S] | code withdrawn, forks exist [S] |
| Xu et al., arXiv 2509.15777 | preprint | CVE + repo | version-driven candidate filtering + LLM multi-round voting | 750 vulns, "outperforms current approaches", no numbers in abstract [V] | ? |

- Fit: high. Our advisories come from GHSA/OSV and always give an affected range and a fixed
  version. The commits between the last affected tag and the first fixed tag are already a
  small candidate set. 2509.15777 names "search-space reduction" as the main lever, and
  Prospector has `--version-interval` for this. VFCFinder was trained on GHSA advisories
  and is open source. The ecosystem mix of its data is [U].

---

## 2. Without the fix

### 2.1 Localization from the advisory text
- **VFFinder** (Wu, Wen, Yu, Guo, Jin), "Effective Vulnerable Function Identification based
  on CVE Description Empowered by LLMs", ASE 2024, doi:10.1145/3691620.3695013 [S].
  Input: CVE description + source tree. In-context LLM extraction of entities (function,
  class, file and parameter names), guided by description patterns, then priority matching
  against code. On 75 projects: Top-1 4.25x and MRR 2.37x better than baselines (relative
  only; absolute numbers and languages [U]).
- **VFArchē** (Zhang et al.), arXiv 2506.18050, preprint [V]. Two modes.
  - Benchmark: 600 Java CVEs, two annotators plus an adjudicator. Definition: the vulnerable
    function (VF) is "the function that induces the vulnerability", and it "does not involve
    functions along the vulnerable call chains". That is our root cause, as opposed to the
    sink or entry point.
  - **26.67% of VFs are not among the patch's modified functions**, and 61% of those come
    from configuration changes.
  - Patch-present mode: a rule-based Tracker expands from modified code using four
    patterns: replaced methods, replaced classes, added arguments, and configuration
    changes followed through field/static references by data flow. It returns about 17.6
    candidates per CVE, which GPT-4.1 ranks (Swiss tournament, then pairwise top 20).
    MRR 0.78, R@1 67.0%, R@5 92.6%.
  - Patch-absent mode: a CodeBERT cross-encoder scores (description, method) pairs over
    every non-test method and keeps the top 100, which the LLM then ranks. MRR 0.58,
    R@1 42.0%, R@5 80.5%. Best baseline: R@1 16.5%.
  - VFFinder could not be run, so it is not in the comparison table.
- **Empirical study, "fine-grained vulnerability localization via public disclosures and
  pre-trained LLMs"**, Automated Software Engineering (Springer), 2026,
  doi:10.1007/s10515-026-00714-w [S, title from listing only, numbers U].
- **VFLAgent**, SANER 2026, multi-agent vulnerable function localization [U, seen only in
  a reference list].
- Compare: arXiv 2612.00291 (already read) covers agent/grep localization from report text
  on the vulnerable revision. VFArchē's patch-absent numbers (R@1 42%) are a fair
  expectation for text-only localization.
- Fit: medium, as a fallback for "no commit and no usable wheel diff". Our wheel AST diff
  already gives a candidate set far smaller than "all methods in the repo", so the useful
  part is the *ranking* step (an LLM ranks diff candidates against the advisory text), not
  the repo-wide retrieval.

### 2.2 Dynamic: from a PoC or exploit
| Work | Venue | Input | How it picks the location | Reported result | Lang |
|---|---|---|---|---|---|
| VulnLoc / PatchLoc (Shen, Kolluri, Dong, Saxena, Roychoudhury), arXiv 2008.04516 | ASIA CCS 2021 | one exploit, binary | "concentrated fuzzing" builds a test suite around the exploit, then statistical (spectrum) ranking of patch locations | valid patch location for about 88% of 43 CVEs [V abstract]. A later SoK re-run (arXiv 2506.11697) gives file-level top-1 41.8% on 91 cases [S] | C binaries |
| AURORA (Blazytko et al.) | USENIX Sec 2020 | one crashing input | crash-input fuzzing, then predicates that separate crashing from non-crashing runs, ranked statistically. Explicitly separates root cause from crash site | 25 bugs, root cause found "even for complex bugs" [S, no numbers read] | C binaries |
| ATTAIN (Mao, Chen, Hu, Xia), arXiv 2606.09060 | Internetware 2026 | exploit + library versions + LLM | runs the exploit across versions, uses the trace divergence to guide an LLM through the diffs | affected-version F1 93.24% on 224 CVEs / 128 libraries (goal is version ranges, not functions) [V abstract] | [U] |
| FauxPy (Rezaalipour, Furia), arXiv 2305.19834 | EMSE 2024 | failing + passing pytest tests | spectrum-, mutation-, predicate-switching- and stack-trace-based fault localization for Python | 135 BugsInPy faults: spectrum-based best [S] | **Python** |

- Fit: high for confirming and ranking, since we run Docker and our seeds already hold an
  exploit witness. A cheap Python version of VulnLoc/ATTAIN: run the PoC against the
  affected and the fixed wheel with `sys.settrace`/coverage, and take the functions that
  are (a) changed by the diff, (b) executed by the PoC, and (c) where the two runs first
  diverge. This drops incidental changes the PoC never runs and separates the guard (where
  the runs diverge) from the sink (where the harm happens in the affected run only). Spectrum
  ranking (FauxPy/Ochiai) with the PoC as the failing test and the library's own tests as
  passing tests is the off-the-shelf version. No published work does exactly this for
  Python CVEs [U: none found].

---

## 3. Vulnerability-inducing commits (SZZ family)
- **V-SZZ** (Bao et al.), ICSE 2022 [S]: starts from the lines the fix deletes, blames back
  to the earliest commit that touched them, and uses it to derive affected version ranges.
  Found inducing commits for 88 C/C++ and 59 Java CVEs out of 172 annotated.
- **LLM4SZZ** (Tang et al.), arXiv 2504.01404, ISSTA 2025 [S]: F1 +6.9–16.0% over baselines
  (bugs, not vulnerabilities).
- A 2026 agentic follow-up (MAS-SZZ, arXiv 2607.05772 [U, title from listing]) says both
  fail on wrong "anchor selection", meaning SZZ inherits the choice of fix lines.
- Fit: low for root cause. SZZ takes the fix lines as given, so it cannot tell us which
  function is the flaw. It only helps with version ranges, which OSV already gives us.

---

## 4. Root cause vs sink (guard function vs function that does the harm)
- **VulTrigger / InterPVD** (Li, Wang, Zou et al.), arXiv 2401.09767 [S, venue U]: 769 C/C++
  CVEs, each labeled with to-be-patched statements *and* vulnerability-triggering
  statements. 24.3% are inter-procedural (patch and trigger in different functions,
  2.8 call layers on average). Detectors find to-be-patched functions much better than
  triggering ones. This is the clearest measurement of the root-cause/sink split.
- **AutoTrace** (Zibaeirad, Vieira, Zimmermann), arXiv 2607.12058, preprint [V abstract]: the
  reverse direction, from patch to trigger. LLM agents walk a code property graph layer by
  layer with deterministic evidence gates. InterPVD: 75.0% VulnHit, 80.8% FuncHit. Also
  releases SinkTrace-Bench (1,542 matched vulnerable/safe source-to-sink samples).
- **VFArchē** (2.1): defines VF as the inducing function and excludes call-chain functions.
  It also shows that more than a quarter of root causes sit *outside* the patched functions,
  e.g. a config/constant change whose effect shows in a method that reads it.
- **Go vulndb** (1.2): `symbols` (patched, often unexported) vs `derived_symbols` (exported
  callers). **Snyk** (1.4) knowingly mixes "contains the vulnerable code" with "enables
  the vulnerable behavior".
- Compare: CLEAR (2608.03134) defines the same entrypoint → precondition → root cause chain
  but takes the function as given. None of the works above gives a Python-specific rule.

---

## 5. Python-specific summary
- PyVul (arXiv 2509.04260): Python fix-commit functions are about 40% right before
  cleansing and 94% after LLM cleansing [V/S]. ReposVul's Python untangling: 80% [V].
  FauxPy: Python fault localization tooling [S]. PyPA `imports`: 6 / 27,295 records
  [own count]. GHSA `vulnerable_functions`: 0 / 700 pip advisories sampled [own count].
- Steady's construct model names Python. Semgrep and Snyk curate Python functions by hand.
- Small open-source Python scanners on GitHub/PyPI ("reachability-scanner", "reachvex",
  "reachability-triage" with a 25-advisory dataset) take "functions changed by the fix
  commit" as vulnerable [U, not reviewed, not peer-reviewed].

---

## 6. Ranking: what is most worth adopting

| # | Technique | What we would add | Why |
|---|---|---|---|
| 1 | **LLM triage of each changed function** (PyVul / VulSifter / ReposVul, after a PrimeVul-NVDCheck rule) | Run the deterministic NVDCheck-style rule first (advisory names the function, or names its file and only one function changed there). Then an LLM labels each remaining changed function root cause / supporting / incidental, with advisory, CWE and commit message as context | The only family validated on **Python** (94% function-level). Fixes our "noisy commit" and "many functions" failures directly. Same direction as 2612.00291's labelling. Cheap |
| 2 | **Differential PoC execution in Docker** (VulnLoc / ATTAIN idea; FauxPy for spectrum ranking) | Trace the witness on the affected vs fixed wheel and keep changed ∩ executed ∩ first-divergence functions | Uses what we already have (Docker, witnesses). Independent of commit quality. Separates guard from sink by construction. Needs a PoC, so it is a second-pass check, not a first-pass source |
| 3 | **Version-bounded fix-commit recovery** (Prospector `--version-interval`, VFCFinder, PatchFinder) | When no commit is linked, rank the commits between the last affected and first fixed tag | Covers our "no linked commit" case. VFCFinder reports top-5 about 96% on GHSA advisories without patch links [S]. Open source |
| 4 | **VFArchē-style expansion beyond the patched functions** | When the diff changes a module-level constant, regex, default or new helper, follow data flow/calls to the functions that use it, then let the LLM rank them | About 27% of VFs are outside the modified functions in their Java benchmark. Python fixes that edit a constant or regex fall in the same class |
| 5 | **Go vulndb two-field model** | Store `root_cause` (patched) and `entry_points` (derived by call graph) separately, with an explicit review flag | No new algorithm, just the schema Go uses in production. Keeps root cause from being confused with entry point, which PyPA `imports` and Snyk do not avoid |

Not recommended as primary: SZZ variants (they inherit the fix lines), repo-wide text
retrieval without a diff (R@1 about 42% in VFArchē's own best case), and GHSA/OSV function
fields (empty for PyPI in practice).
