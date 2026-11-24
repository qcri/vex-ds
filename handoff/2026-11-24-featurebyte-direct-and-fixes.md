---
topic: featurebyte direct seed, two SYNTH/V_spec fixes, OWASP tool check
status: in-progress
owner: Cathrine (Claude session)
created: 2026-11-24
branch: claude/featurebyte-direct (seed + both fixes, on 87cf4071); claude/vspec-attr-chain (the two fixes on main, for the PR)
---

## Goal

1. featurebyte as a **direct** real-world seed (#150; Jawed's go-ahead 2026-11-24), shared with
   Jawed as a draft release so NAT can run on it and it joins the 10-consumer tables.
2. The two framework fixes it needed, as one PR on main.
3. A check of the OWASP SBOM-VEX-Taint-Analysis tool (#155): bugs, closeness to NVIDIA's
   blueprint, CISA mapping, and a run.

## Current state (what is done, what is verified)

**featurebyte direct: admitted.** Seed
`datasets/realworld-direct/spec/seeds/featurebyte-43650b9-ghsa-5wvp-7f3h-6wmm-direct/`
(copy of the transitive seed; route `POST /feature_list/historical_features_sql` ->
`dataframe_from_arrow_stream` -> `pa.ipc.open_stream`, `common/utils.py:138`; VCNP, VCNIEP and VCCA
skipped by the seed because `POST /observation_table/upload` reaches pyarrow through
`pandas.read_parquet`).
- Build: `~cshalby/vexds-work/fb-direct-2026-11-24-v2/realworld-direct` (RUN.txt, vexds.db,
  rq1.log), commit 204797b4 = 87cf4071 + seed 903aef63 + both fixes, `--retry-poc 8`, fresh images,
  10.4.64.27. Admitted on attempt 7 of 8 ($2.21); fixed run clean; 2 samples (affected + 1
  `alias_imports` variant), 0 disagreements. CNP skipped by the build (four files import pyarrow
  without calling open_stream).
- Earlier runs, kept: `fb-direct-2026-11-24` (3 attempts, matcher fix only, not admitted: wrong
  feedback), `fb-direct-2026-11-24-r8` (stopped after one SYNTH call; its orphan container was
  removed and logged in `realapps/rmi-log.txt`).

**Fix 1, V_spec matcher** (1f1d0a90 on claude/vspec-attr-chain): `_call_matches_symbol` resolved
`alias.attr(...)` but not `alias.sub.attr(...)` (`import pyarrow as pa; pa.ipc.open_stream(...)`),
so V_spec found 0 calls. Old vs new on all 11 real-world seeds and the 202 files of the committed
paper10/paper10-direct programs: only featurebyte-direct changes. Tests:
`tests/unit/test_vspec_attr_chain.py` (13). `make test-slow` on 1f1d0a90: 2645 passed, 0 failed.

**Fix 2, retry feedback** (3349b097): `poc_client` also fails when the PoC loaded the library's
native code to build its payload and the app showed no execution from it. `blame()` and
`retry_feedback()` read that as "the script caused the effect itself", so featurebyte's first run
was told so on every retry. Now, with no violation and no effect, it falls through to "the effect
did not appear" + the app's report; with an effect it stays the script's (decision
2026-11-05-poc-native-lib). Tests: `tests/unit/test_poc_native_feedback.py` (9). Unit suite on
both fixes: 2590 passed. `make test-slow` on 3349b097: 2657 passed, 5 skipped, 0 failed (fresh images, 10.4.64.27).

**Posted today:** #159 reply (stopgap merge vs the other-tools runner; OSV transitive is 7/33),
#151 review comment (pattern for "payload built with the library, never reached"), #150 SYNTH
source archive (`p150-synth-source-2026-11-24.tar.gz` in draft release
p150-glueclean-data-2026-11-23; ATS from `realapps/.../build-2`), #136 comment (under_investigation
mixes role disagreement with failed transformations and unmeasured runs), #160 comment (no name
misfits in Cathrine's parts).

**OWASP tool:** checkout at the pinned commit in `~cshalby/vexds-work/ext/owasp-sbomvex-983933e6`
(read-only). Its VEX Writer already emits the CISA justification names (mapping in Jawed's
`resources/other_tools_cisa_mapping.json` on vex-ds-v4-c7/other-vex-tools), plus its own
`vulnerable_code_in_execute_path`. Code audit of 983933e6 (2026-11-24; key lines re-checked by hand),
paths under `SbomVexAgent/`, MAP = `Zone3/MultiAgentVexPipeline.cs`, CRT = `Zone3/Tools/CodebaseAndRagTools.cs`:
- Blocks verdicts on our samples:
  1. search terms come from the purl with only `pkg:maven/`/`pkg:npm/` stripped (MAP:378-400): PyPI
     terms are `pkg:pypi`, `pyyaml`; `import yaml` never matches (no import-name mapping);
  2. validator regex takes the first fence of ANY language (MAP:672, used at MAP:546), else first `{`
     to last `}`; whether `response.Text` holds all three agents' text is unconfirmed (Agent Framework);
  3. agent error/timeout (90 s per agent) or any exception skips the retry and goes to the rules
     (MAP:454-481); the 32k guardrail token budget is shared across attempts (Zone2 middleware:76-81);
  4. output caps 700 (VEX_Writer, MAP:324) / 500 tokens: OSV lists every vuln of the version, the JSON
     truncates, validation fails, rules take over;
  5. a missing workspace path counts as a code hit (CRT:47-50, MAP:406/616) -> everything affected;
  6. VEX `id` is the GHSA/PYSEC id, CVE only in parentheses (CveIntelligenceTools:89-143): match aliases.
- Biases verdicts: grep only, no taint/call graph (CRT:52-73, case-insensitive substring, 20 hits per
  term, comments count); prompt capped at 3500 chars (MAP:30-33); Rule 3 sends every no-hit case to
  `vulnerable_code_not_in_execute_path` (MAP:283), nothing leads to VCNP/CNP, and the writer prompt omits
  VCCA (MAP:316); justification never validated (only state, MAP:577-583); "plugin" in a name ->
  not_affected (MAP:617); OSV/NVD/EPSS called live every run, a failed call drops the component.
- Its own benchmark answers are hard-coded (fake OSV hits and CVSS/EPSS for aalto-xml, spotless,
  fast-xml-parser; seeded signed RAG rulings; prompt rules name XmlEventDecoder.java). No PyPI effect.
- Fallback rule (MAP:601-670): any code hit -> affected/`vulnerable_code_in_execute_path`; else
  not_affected/`vulnerable_code_not_in_execute_path`.
- vs NVIDIA: both are sequential LLM chains (intel -> reachability -> VEX step) on OSV/NVD/EPSS and text
  search. Differences: OWASP's agents have no tools (evidence collected beforehand, tool calling off,
  MAP:227/433), source + SBOM instead of a container image, no precondition/config analysis, the last
  LLM writes CycloneDX directly (NVIDIA: separate categorizer to its own labels), CISA names already
  (no requires_configuration / false_positive equivalents), deterministic fallback.
- CISA mapping: already 1:1 in Jawed's mapping file; only `vulnerable_code_in_execute_path` needs a row.

## Next steps

1. Open the PR for
   claude/vspec-attr-chain (both fixes; add Copilot as reviewer). Show Cathrine the draft first.
2. #150: upload the featurebyte build (`fb-direct-2026-11-24-v2`) to a draft release and tell Jawed
   it was built on his 87cf4071 + the two fixes, not 87cf4071 alone. Show the draft first.
3. OWASP: decide the model (Claude Opus 4.6 on Foundry = tool test only, confounded with the
   synthesis model; or Gemma on vLLM = same model as the NVIDIA paper run, needs a GPU host), then
   run on a COPY of synthetic-direct only (no real-world parts on cloud models). Count the bugs from
   the audit, propose the minimal fixes (the first-fenced-JSON validator is the blocker: 7/10 runs
   fell back to rules in Jawed's smoke test).
4. Ask Jawed which `--retry-poc` his 6-consumer rebuild used (impl.tex says three, eval_v2.tex
   eight); paper snippets for Cathrine are in the session log (Realism, Scale, conclusion,
   harvester table option a).

## Gotchas / do not repeat

- `pkill -f "<text>"` inside `ssh '...'` matches its own command line and kills the shell: use
  the `[f]oo` form.
- srv025 cannot ssh to 10.4.64.27 and its root disk is full; Cathrine starts .27 runs from her
  laptop. .27 shares the home directory.
- Only one code version on .27's Docker at a time (shared harness image tag).
- `python -I` ignores PYTHONPATH: it loads the installed vexds, not the worktree's.
- featurebyte's launcher carries no comments (clean glue); its request shape is in GLUE.md, which
  SYNTH does not read, so SYNTH had to find `feature_list_id` and the catalog header itself.

## Relevant wiki pages and files

- `wiki/decisions/2026-11-05-poc-native-lib.md`, `wiki/decisions/2026-11-24-paper-terminology.md`
  (branch vex-ds-v4-3f/paper-terminology)
- `src/vexds/verify/spec.py` (`_call_matches_symbol`), `src/vexds/build/feedback.py`
  (`poc_acted_itself`), `src/vexds/build/run.py` (`blame`)
- Run scripts: `~cshalby/vexds-work/fb-direct-27.sh`, `fb-direct-v2-27.sh`
