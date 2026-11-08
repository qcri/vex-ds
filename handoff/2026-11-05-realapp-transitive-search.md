---
topic: real-world transitive cases (4 needed), the overnight screens, and the PR follow-ups of 2026-11-05
status: open
owner: CathrineShalby
created: 2026-11-05
branch: claude/crawl-transitive-targets (crawler), claude/poc-native-lib (#105), claude/staged-heavy-apps (#104)
---

## Goal

Four admitted **transitive** real-world apps for the paper, where transitive means exactly two hops
(app -> M -> L: the app calls M, M's own code calls the vulnerable library L; Cathrine, 2026-11-05).
Three hops do not count, and neither does a lockfile "required by" with no call chain.

## Current state (verified)

Admitted transitive (3): dtale 650a746 and featurebyte 43650b9 (both app -> pandas.read_parquet ->
pyarrow), and **openml.org 0961cb8** (round 4 on 2026-11-05, 2 samples:
`server/data/views.py:213` `pd.read_parquet`, `find_class -> builtins.exec` in the app, benign and
pyarrow-14.0.1 runs clean). Admitted direct: titiler-multidim, plagiarism-detection, cirrocumulus
6347bc1 (pyarrow, 2 samples). The #23 status comment (2026-11-05 11:07) has an edit block with this.

Not counted:
- **titiler-eopf 208a4ce** is 3 hops (app -> titiler.xarray -> zarr 3 -> fsspec, via
  `zarr.storage.FsspecStore.from_url`). A zarr < 3 restage is not exploitable
  (`fsspec.filesystem("reference")` needs `fo`) and breaks the app's `zarr>=3.0.9`. Dropping it from
  the count is still to be confirmed.
- **evidently 5d36007** is stopped. In rounds 3 and 4 an attempt passed V_dyn, but the pyarrow 14.0.1
  run fired too: the PoCs set the collector's `reference_path` into the watched folder and the app
  wrote its own parquet there.

Screened NO (details in `~/vexds-work/realapps/NOTES.md`):
- reportlab: camper is Python 2; PratoAberto-API's input never becomes a color.
- GitPython: the clone-and-read loaders (langchain GitLoader, gitingest) never commit. Tested with
  GitPython 3.1.58/3.1.59: GHSA-239g alone and chained with GHSA-284h; no hook ran.
- transformers CVE-2026-4372: needs the optional `kernels` package; 164 leads, none had it together
  with a user-chosen model.
- pyarrow-readers: 4 live, 6 past-commit and 30 unpinned leads, all NO; one direct case,
  bluesky/tiled, not staged.

PRs, all on 2026-11-05:
- **#105:** Copilot's two points fixed in de416b9 (RECORD files rather than top-level folders; a
  `find_class` counts only for a code-running global), plus 5320cb9 (frameless native threads). Pushed
  c62aaf2, reply posted, slow suite 1673 passed.
- **#104:** all 11 of Jawed's points (2ccf9ed, f8eebb2), reply posted, description fixed, slow suite
  1699 passed.
- **#103:** follow-up posted listing the 5 points still open at b6eb3ea.
- **#102:** answered "option A" (every seed gets `advisory_text` for the rebuild, and the paper says
  the PoC model sees the advisory). **Not done yet**: see Next steps.

Disclosure: Mohannad OK'd private contact for plagiarism-detection (#23, 13:11). Cathrine opened
meshackbahati/plagiarism-detection#25 asking for a private channel; it gives no details.

## Running overnight (started 2026-11-05 ~16:00-16:50)

Status lines are appended to `~/vexds-work/crawl-2026-11-05-wide/done`.

| What | Output | Done when |
|---|---|---|
| pyarrow-datasets crawl, then the transformers-wrappers crawl (`queue2.sh`) | `crawl-2026-11-05-wide/pyarrow-datasets/` | `pyarrow-datasets rc=` |
| crash watcher: re-runs pyarrow-datasets with `--refilter` if `candidates.json` is missing (`watch-datasets.sh`) | same | `pyarrow-datasets ok` or `pyarrow-datasets refilter rc=` |
| pyarrow-readers-split crawl: the 3 capped searches split into 25 (`run-split.sh`) | `crawl-2026-11-05-wide/pyarrow-readers-split/` | `pyarrow-readers-split rc=... candidates=yes/NO` |
| screener agents (read code, no Docker) | `~/vexds-work/screen-{pdfminer,pyarrow-datasets,pyarrow-split}-2026-11-05/REPORT.md`, plus `stage/<repo>-<sha7>/` drafts for each STAGE lead | the REPORT.md exists |

The agents live in the 2026-11-05 Claude session. If that session is gone, read the REPORT.md files
and do the screens that never finished by hand, with the same checks.

## Update 2026-11-05 ~17:05: the pdfminer screen found 3 transitive STAGE leads (all live)

app -> pdfplumber -> pdfminer (2 hops), uploads kept under client-chosen names:
- akashkumar-1808/Studlyf_v2 @ 7e87d88: pdfplumber 0.11.4; needs MongoDB at start
- Manemax937/LegalAssistant @ f410a2d: pdfplumber 0.11.5; SQLite
- Nikhilp29/ATS-Resume-Analyzer @ d9700a1: pdfplumber 0.11.7; needs model files via Git LFS

Summary: `~/vexds-work/screen-pdfminer-2026-11-05/REPORT.md`. Drafts (seed.yaml and requirements.in only)
are in its `stage/`. Before a build: write the app/ glue and a lock; decide the fixed-version run (pdfplumber
pins pdfminer exactly, so either pdfminer 20251107 with a `pip check` failure, or pdfplumber 0.11.8); check
the hop chain by hand. All three are live, so they go on the disclosure list once admitted.

**Queued ~17:15:** one agent stages and builds all three in order (LegalAssistant, ATS-Resume-Analyzer, then
Studlyf) on `~/VEXDS-run38` 4920a60 only, after an rmi recorded in `rmi-log.txt`. It runs up to 4 rounds each.
Results go in `~/vexds-work/realapps/<name>/pipeline/STATUS.md` (ADMITTED / NOT ADMITTED / BLOCKED).
Nothing else uses Docker overnight.

**17:25 status:**
- **Studlyf is BLOCKED:** it needs a real MongoDB at startup. See its `STATUS.md`.
- **LegalAssistant and ATS-Resume-Analyzer** are building, round 1 since 17:08.
- **pyarrow-datasets:** the rerun succeeded (17:08), giving 1 live lead and 0 past leads with the call. Its screen is also
  checking unpinned apps that had a call file before 2023-11-08.
- **pyarrow-readers-split:** finished at 17:22 (5 live, 1 past with the call), but 236 of its 377 history lookups
  failed on quota. `split-r2.sh` reruns that pass on a copy (`pyarrow-readers-split-r2/`) once the quota is back,
  and the split screener also screens r2's new leads.
- **Do not trust `rc=`** in `done` lines written by `queue2.sh`: it does not capture the exit code. Check the files.

## Update 2026-11-06 ~15:55

**pdfminer builds: 2 admitted, each with 2 samples** (round 1, `~/VEXDS-run38` 4920a60):
- Manemax937/LegalAssistant f410a2d
- Nikhilp29/ATS-Resume-Analyzer d9700a1

Both passed the effect, reach, client-audit, benign and fixed-version (20251107) checks. **Two checks are still open
before they count as transitive** (details in `realapps/NOTES.md`):
- **LegalAssistant:** confirm the effect came through the 2-hop path. The build keeps no app trace, so rerun with one.
- **ATS:** `benign_handled` was unmeasured; this is a gap in the record, not a failure.

Both are live apps. The private-channel request texts are in `realapps/DISCLOSURE-DRAFTS-2026-11-06.md` (Cathrine posts
them). Studlyf is BLOCKED: it needs MongoDB. The staging/build agent was stopped by Anthropic's safeguards ([cyber]).

**Screens finished overnight, 0 STAGE each:**
- pyarrow-datasets: `screen-pyarrow-datasets-2026-11-05/REPORT.md`
- transformers-wrappers: summary in NOTES.md; only 4 apps install kernels, all one SageMaker template, DIRECT

**Re-queued 11-06 ~15:50:**
- the split crawl's second history pass (`split-r2.sh` into `pyarrow-readers-split-r2/`)
- a new split screener for both passes, reusing the stopped one's work: `screen-pyarrow-split-2026-11-05/REPORT.md`

## Update 2026-11-06 ~16:45: the two pdfminer checks

These checks ran on `~/VEXDS-run38` 4920a60, with the 11-05 images built from that code. Each admitted parent was
exported (`vexds export`) and run with replay's isolation. The only diagnostics were a `sitecustomize` in
site-packages; the app code was untouched. Files are in `/local/cshalby-vexds/check-1106/` and the details in
`realapps/NOTES.md`, under "two open checks (2026-11-06)".

- **LegalAssistant f410a2d: 2 hops confirmed, counts as transitive.** The PoC fires pdfminer twice:
  - on upload, through the app's `index_pdf` → langchain `PDFPlumberLoader` → pdfplumber → pdfminer: 3 hops;
  - on `/risk-analysis`, through `extract_pdf_text` (api_server.py:499) → pdfplumber → pdfminer: 2 hops.

  With only `PDFPlumberLoader.load` made to raise, the same PoC is still admitted. The 2-hop unpickle is then the
  only one, and the benign checks are clean.
- **ATS-Resume-Analyzer d9700a1: 2 hops confirmed** (app.py:171 → :164 → pdfplumber `extract_text` → pdfminer
  `_load_data`, one exploit unpickle). `benign_handled` was unmeasured because of the setup, not the app:
  - the harmless resume makes NLTK load WordNet on the first request;
  - under coverage, that load outlasts the PoC client's 10 s timeout;
  - the runner is then SIGKILLed while it is still writing its trace.

  The fix is in the glue: `app/app.py` calls `utils.preprocess_text("warm up")` before `app.run`, and the app code is
  unchanged. A test copy gave `benign_handled` measured and clean. **Round 2 rebuild started 11-06 ~16:45**
  (`run.sh 2 8`, backup of the round-1 glue in `pipeline/app.py.r1-backup`). Round 1's samples stay until round 2
  is checked.

## Next steps

0. Done 11-06 16:25. **ATS round 2 is ADMITTED** with 2 samples (synth and obf-alias_imports, attempt 0.2). The parent
   has `benign_handled` measured and clean (no errors; statuses 200 and 302), plus `benign_no_effect` and
   `fixed_no_effect` (20251107) clean. The app has one pdfplumber call site (`ats/app.py:162`), so the new PoC goes
   through the same stack-checked 2 hops. **Use build-2's samples, not build-1's.** That makes 5 transitive: dtale,
   featurebyte, openml.org, LegalAssistant and ATS. Both new apps are live, so they go on the disclosure list
   (`realapps/DISCLOSURE-DRAFTS-2026-11-06.md`).

1. Read the three REPORT.md files. For each STAGE lead, check the hop chain yourself (file:line per
   hop), then copy its `stage/` draft to `~/vexds-work/realapps/<repo>-<sha7>/pipeline/` and add
   `run.sh` and `run.out`, modelled on `openml.org-0961cb8/pipeline/`.
2. Build on `~/VEXDS-run38` at 4920a60 (= ad8a806 + the #105 review fix; local branch
   `claude/run-py38-apps`). First `docker rmi` every `*-v0-2-0` image and record it in
   `~/vexds-work/realapps/rmi-log.txt`. Run in parallel only from that same code.
   `run.sh <round> 8`.
3. Count samples (`find build-N -name sample.json`), not run.out's `admitted=N`, which counts an
   attempt the fixed-version run later rejects (evidently, rounds 3 and 4).
4. #102 option A: fill `advisory_text` with `vexds seed advisory <seed>` (it prints YAML to paste) for
   the seeds in `datasets/paper10/spec/seeds` and `datasets/paper10-direct/spec/seeds`. That is 20
   seeds; Jawed said 24, so ask which 4 are missing. Run a clash check first: the seed files are
   shared, and Jawed's `claude/transitive-m-dependency` may touch them. Then add the paper sentence.
5. If no transitive lead is left: past commits from 2025-06 to 2026-02 that had both `kernels` and a
   user-chosen SentenceTransformer model (the only untried transformers route), and repos with fewer
   than 2 stars.

## Gotchas / do not repeat

- The crawler's `rc=0` in `done` did not mean success: pyarrow-readers died in its history pass
  (`pinned()` called len(None); fixed in 97dea0b). Check that `candidates.json` exists.
- When #104 lands, the local real-app seeds that need a long start (dtale, lnldb,
  text-generation-webui) need `verification.v_dyn.start_timeout_seconds: 60`. The default is 8 s now.
- Auto mode refuses `gh issue create` on other people's repos: give Cathrine the link and the text.
- `vexds replay` does not run the benign pass (`harness.json` has `"baseline": false`). To measure the benign
  probes on a stored program, `vexds export` it, set `baseline` to true, then `docker build` and run it with
  replay's isolation flags.
- A real app that loads something lazily on its first request (NLTK corpora, models) can exceed the PoC
  client's 10 s timeout under coverage, and the runner is then killed before it writes its trace. Warm the
  load up in the staging glue.
- One harness image tag for every worktree (`vexds-harness:base-py*-v0-2-0`): never run Docker from
  two different code versions at once.

## Relevant wiki pages and files

- `wiki/decisions/2026-11-05-poc-native-lib.md` (on #105): the native-load rule and its #105 tightening
- `wiki/suggestions/transitive-crawl.md`, `wiki/suggestions/real-world-labelling.md`
- `~/vexds-work/realapps/NOTES.md`: every screen and NO above, and the disclosure list
- `src/vexds/crawl/codefirst.py` (crawler targets) on `claude/crawl-transitive-targets`

## Update 2026-11-06 ~16:40: all queued screens finished; nothing is running

(Corrected 11-08. This section was first written without the parallel session's ~16:45 check results above.)

- **pyarrow-readers-split:** both passes screened, 17 new leads, all NO (`screen-pyarrow-split-2026-11-05/REPORT.md`).
  Under the maintained + 2-star rule, the pandas/dask/geopandas route to pyarrow looks exhausted.
- **Transitive count: 5**, all 2 hops confirmed: dtale, featurebyte, openml.org, LegalAssistant f410a2d and
  ATS-Resume-Analyzer d9700a1. ATS uses build-2's samples (2, `benign_handled` measured and clean).
- **Before using the two live apps' samples:** post `realapps/DISCLOSURE-DRAFTS-2026-11-06.md`.

## Decision 2026-11-08 (Cathrine): where the real apps go

The real apps get their own datasets: `datasets/realworld-direct/` and `datasets/realworld-transitive/`. They do not go
into paper10 / paper10-direct, which stay defined as the paper's 10 seeds. Each new dataset gets its own `.gitignore`
exception and a README stating the build code.

- **When:** commit only after #100, #101, #102, #104 and #105 merge and the rebuild on main passes. The 11-05/06
  samples were built on a local combination of open PRs.
- **Live apps:** they go in only after their owners have been told, or after the app is fixed.
  - plagiarism-detection: the owner was told through private vulnerability reporting, so it can go in.
  - LegalAssistant and ATS-Resume-Analyzer wait on their disclosures (`realapps/DISCLOSURE-DRAFTS-2026-11-06.md`).
- **First contents:**
  - realworld-direct: plagiarism-detection c6aa6fa, cirrocumulus 6347bc1, titiler-multidim 1f31282
  - realworld-transitive: dtale 650a746, featurebyte 43650b9, openml.org 0961cb8; then LegalAssistant f410a2d and
    ATS d9700a1, once disclosed

**Update (2026-11-08, later the same day): committed now.** Cathrine wants them in the private repo so the progress is
not lost. Branch `claude/realworld-datasets` (a82a4db, pushed, no PR yet) adds `datasets/realworld-direct/` (3 apps) and
`datasets/realworld-transitive/` (5 apps), each with a `.gitignore` exception and a README.
- Each app: `<app>-full.tar.gz` is its whole `~/vexds-work/realapps/<app>/` folder, nothing left out. File counts were
  checked against the sources. ATS is split into 90 MB parts, which GitHub warns about (over 50 MB) but accepts.
- Each app also has a `staging/` folder of unpacked files for reading.
- The rebuild on main and the lineage layout are still to do. Not for publication: the live apps are marked in the READMEs.
- Local copies of the admitted builds' archives are also in `~/vexds-work/realapps-archive-2026-11-08/`.

## 2026-11-08: meeting prep, PRs, disclosures, and the full CVE table

**Done today**
- **#107** opened: `datasets/realworld-direct` (3 apps) and `datasets/realworld-transitive` (5 apps). Each app's whole
  folder is archived with nothing left out. Private, not for publication yet.
- **#101:** Jawed's new V_spec check ran on all 12 real apps; the result is posted on #101. No admitted case is lost.
  text-generation-webui fails, correctly (it calls `torch.load` itself). The two pdfminer seeds needed
  `reach_via: [pdfplumber.open, Page.extract_text]`, fixed in the local seeds; the old ones are kept as
  `seed.yaml.before-reachvia-2026-11-08`. Open question to Jawed: is a dotted `pdfplumber.open` fine for Pysa in V_stat?
- **#103:** approved (08:17), and a short reply posted. It is Jawed's to merge.
- **#104 and #105:** asked Jawed to re-review #104, and to confirm he is still fine with #105 after the Copilot fixes.
- **#23:** a status comment with 5 transitive and 3 direct real apps.
- **Disclosure:**
  - plagiarism-detection: advisory submitted through private vulnerability reporting, #25 answered.
  - LegalAssistant and ATS-Resume-Analyzer: "Security contact?" issues opened by Cathrine.
- **Meeting page:** a private copy of the mutation-rules artifact with an "8 Nov" section and the CVE table,
  https://claude.ai/artifact/CxWC9FWqJj5vFtXdcB9kHo. Only Cathrine can open it. The original page is link-shared, so
  it was left unchanged: it must not name the live, unfixed apps.

**Jawed's #106 (M as a real dependency):** the pyyaml test works. SBOMs now show pyyaml under the wrapper, not the
app. Open for next week's VEX-input decision: an image given to a VEX tool must be built without our own tooling
(pipeline pyyaml, CodeQL, semgrep).

### All CVEs, 2026-11-08

Synthetic seeds and titiler-multidim come from our `seed_table.py` output (Cathrine's handoff)
(`handoff/2026-10-29-more-seeds/seed-table-2026-11-03.md` on `claude/handoff-more-seeds`: 24 seeds, 18 CVEs,
245 samples), parsed rather than retyped. The other 7 real apps were admitted 5 to 8 Nov (#107). Each entry is the
seed or app with its samples in brackets.

**sanitizable_input (9 CVEs)**

| CVE | CWE | Synthetic direct | Synthetic transitive | Real-world |
|---|---|---|---|---|
| CVE-2025-55214 | CWE-22 | copier (12) | - | - |
| CVE-2026-42563 | CWE-78 | dulwich (10) | - | - |
| CVE-2026-55426 | CWE-78 | linuxfabrik-lib (10) | - | - |
| CVE-2023-39631 | CWE-94 | numexpr (13) | - | - |
| CVE-2026-8838 | CWE-94 | redshift-connector (10) | - | - |
| CVE-2023-6395 | CWE-20, CWE-94 | templated_dictionary (11) | - | - |
| CVE-2025-61492 | CWE-78 | terminal-controller (15) | terminal-controller (9) | - |
| CVE-2026-45369 | CWE-78 | utcp-cli (15) | utcp-cli (5) | - |
| CVE-2026-48522 | CWE-918 | - | pyjwt (9) | - |

**unsafe_parser (11 CVEs)**

| CVE | CWE | Synthetic direct | Synthetic transitive | Real-world direct | Real-world transitive |
|---|---|---|---|---|---|
| CVE-2026-44209 | CWE-94 | banks (12) | banks (6) | - | - |
| CVE-2026-27641 | CWE-1336, CWE-22 | flask-reuploaded (9) | - | - | - |
| CVE-2025-58757 | CWE-502 | monai (10) | monai (6) | - | - |
| CVE-2017-16618 | CWE-502 | owlmixin (15) | - | - | - |
| CVE-2017-18342 | CWE-502 | pyyaml 2017 (14) | - | - | - |
| CVE-2020-14343 | CWE-20, CWE-502 | pyyaml 2020 (14) | pyyaml 2020 (9) | - | - |
| CVE-2026-31223 | CWE-502 | snorkel (15) | snorkel (6) | - | - |
| CVE-2023-47204 | CWE-502 | transmute-core (8) | - | - | - |
| CVE-2026-104851 | CWE-1336, CWE-94 | - | - | titiler-multidim (2) | titiler-eopf dropped: 3 hops |
| CVE-2023-47248 (pyarrow) | CWE-502 | - | - | cirrocumulus (2) | dtale (1), featurebyte (2), openml.org (2) |
| CVE-2025-64512 (pdfminer.six) | CWE-502 | - | - | plagiarism-detection (3, live) | LegalAssistant (2, live), ATS-Resume-Analyzer (2, live) |

**Tally** (seeds or apps / distinct CVEs / samples)

| Profile | Synthetic direct | Synthetic transitive | Real-world direct | Real-world transitive | Distinct CVEs |
|---|---|---|---|---|---|
| sanitizable_input | 8 / 8 / 96 | 3 / 3 / 23 | - | - | 9 |
| unsafe_parser | 8 / 8 / 97 | 4 / 4 / 27 | 3 / 3 / 7 | 5 / 2 / 9 | 11 |
| **All** | 16 / 16 / 193 | 7 / 7 / 50 | 3 / 3 / 7 | 5 / 2 / 9 | **20** |

Total: **20 distinct CVEs, 31 seeds and apps, 259 samples.**

Caveats:
- Every real app so far is `unsafe_parser`; no real app has reached an OS-command, path or SSRF sink yet.
- 22 of the 24 seed-table builds need a rebuild on current code (copier and flask-reuploaded are current), and the
  real apps were built on open PRs. All of it is to be rebuilt on one locked main: Cathrine proposed the freeze to Jawed (Teams), waiting on his answer.
- Not in the table: ai-prompter, giskard-agents and ply have older committed builds (paper10, paper10-direct) but no
  end-to-end admission in the seed table. pyjwt has only a transitive build.

### Next
1. Wait for Jawed: re-review of #104, OK on #105, his answer on #101's Pysa question.
2. Merge #100 -> #102 -> #104 -> #105. Agree the freeze of main with Jawed (#101 and #103 also change samples).
3. Rebuild the seeds and the 8 real apps on that main (the pdfminer seeds have the reach_via fix; dtale, lnldb and
   text-generation-webui need `start_timeout_seconds: 60`). Then move to the lineage layout, replace #107's archives,
   and use the counts.
4. Follow up the disclosures: LegalAssistant and ATS-Resume-Analyzer issues, then the scout#1 nudge.
5. #102 option A: fill in `advisory_text`. Ask Jawed which 24 seeds he meant; the seed table above has 24.

## End of day 2026-11-08: where to pick up

**Merged today:** #103 (Jawed), #105 (1743378), #101 (884cd26). Jawed answered the merge gate on #104: the slow
suite is enough, so #100 -> #102 -> #104 can go in.

**The stack, ready to merge (pushed; slow suites on fresh images all passed after Cathrine left: #100 1761, #102 1785, #104 1822; logs in ~/vexds-work/slow-2026-11-08-stack/). Not merged: merge #100, then retarget and merge #102, then #104:**
- After #101 landed, `wiki/log.md` clashed on #100 again. Fixed locally: `~/VEXDS-reachlazy` 62bb426 (main merged),
  `~/VEXDS-pocctx` 1a6a9bb (#100 merged in), `~/VEXDS-heavy` e1ff2e8 (#102 merged in). Unit suites pass on all three.
- (Done, see above.) Slow suites ran in sequence at the end of the day (`~/vexds-work/tools/slow5.sh <out-dir>`; today's results in
  `slow5.status` / `slow5-<worktree>.txt` in the session scratchpad, which may be gone). **Rerun them if the results are lost**, on fresh
  images (`rmi` logged in `~/vexds-work/realapps/rmi-log.txt`), one at a time: the image tag is shared.
- Then: push all three; merge #100; retarget #102 to main (`gh pr edit 102 --base main`) and merge; the same for #104.
  Each merge to main brings a new `wiki/log.md` clash to whatever is still open: `~/vexds-work/tools/logunion.py BASE OTHER
  wiki/log.md` resolves it (entry union by heading, asserts no line is lost).
- Resolved earlier today, now in the pushed branches: #101's `gate.py` imports (both sides kept) plus a test fix
  (b58c0cf: the fake sandbox gets `venv_dir`/`python`; the seed keeps its real engine, as bandit is no longer used by
  any dataset seed); #104's `gate.py` Docker timeout = #103's `900 if is_reach` + #104's `start_wait_extra_s`.

**#105 follow-up (Jawed, 13:13): `ctypes.dlsym`.** Branch `claude/poc-dlsym` (~/VEXDS-dlsym), fd3531a, pushed, no PR
yet. A native symbol lookup is a violation outside the seed library's own files, like `ctypes.dlopen`; two tests,
both failing on old code; unit suite 1719 passed; wiki decision bullet and log entry. To do: slow suite (after the
stack's), open the PR, tell Jawed on #105. The worktree has no venv: use
`env PYTHONPATH=$PWD/src ~/VEXDS-native/.venv-host/bin/python -m pytest` (checked: it loads the worktree's code), or
`make venv`.

**Posted today:** #109 (agreed with all of Jawed's recommendations on real-app mutants); #110 (NAT order OK; the old
v3 stack is probably not Cathrine's; NAT staging must copy `shared/deps/` after #108).

**Waiting on others:**
- #108 (Jawed's M-as-dependency): Mohannad asked for two fixes before the rebuild (M names that exist on PyPI, e.g.
  snorkel's `model-registry`; the build must fail when app.py imports L) and a `gate.py` merge with #101. Jawed's.
- banks needs a new lock (litellm 1.51.x deleted from PyPI) before the 24-seed rebuild.
- plagiarism-detection fix: Cathrine to push `~/vexds-work/plagiarism-fix-2026-11-08` (branch
  `fix-pdfminer-cve-2025-64512`, 4b66ab4) to the advisory's temporary private fork and open the PR there.
- LegalAssistant and ATS owners: no reply yet to the "Security contact?" issues.

**Then (unchanged):** the freeze, the 24-seed + 8-real-app rebuild on locked main (after #108), lineage layout,
replace #107's archives, #102 option A (`advisory_text`).
