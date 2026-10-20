---
topic: finding real one-hop transitive cases (app -> M -> vulnerable L) with dependency trees, deps.dev and Syft SBOMs (#23)
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-12
branch: claude/transitive-discovery
---

## Goal
Issue #23 (and the transitive side of #5): a systematic way to find real applications that reach
a vulnerable library L through exactly one intermediate package M. Jawed's discovery for #5
(`wiki/raw/py-reach/s3a-2026-09-30/` on `claude/real-app-poc`: bump-first commit search, clone,
grep, py-reach) found 5 apps, all with L as a DIRECT dependency; bump-first cannot see transitive
cases because the app's manifest never names L.

## Proposed method (now `wiki/suggestions/transitive-discovery.md`)
1. L: eligible CVEs with sink and affected range (the harvester).
2. M: packages depending on a vulnerable L version (deps.dev: `:dependents` gives counts only;
   `:dependencies` gives the resolved tree with DIRECT/INDIRECT per node) whose OWN code calls
   L's sink (GitHub code search for the sink, then read the call).
3. P: projects depending on M that do not import L (GitHub code search in requirements /
   pyproject; deps.dev for apps on PyPI).
4. The vulnerable moment: the commit where P's lock resolves L to a vulnerable version.
5. SBOM with Syft on an INSTALLED environment (not the manifest), cross-checked with deps.dev;
   Grype or OSV to match the CVE.
6. Reachability through M: py-reach.
7. Record each case; it becomes a v2 seed (`consumer: provided`, `transitive: true`, `reach_via`).

## Current state, 2026-10-14
- Worktree `../VEXDS-transitive`; `main` merged in (clean); pushed.
- **Route confirmed by a runtime trace** (not py-reach: no lab here):
  `wiki/raw/2026-10-14-transitive-pilot-ply-reach/`. `GET /api/set/image/?q=` -> `abjad.Voice(q)` ->
  `LilyPondParser` -> `yacc(picklefile=)` -> `read_pickle` -> `pickle.load`, once per process, on
  `~/.abjad/parsers/parse_tables_*.pkl`; both requests HTTP 200; tracked `.py` hashes unchanged.
  Label stays VCCA.
- **CVE checked** (`.../advisory/`): GHSA unreviewed (no range, no fix); range 3.2-3.11 from OSV, Red
  Hat and ply's CHANGES; no fixed release (removed in unreleased `1fac9fed`, repo archived); disputed
  on oss-security. Red Hat's VEX: 420 products not affected, 47 affected.
- Wiki: `sources/2026-10-14-transitive-pilot-ply.md`, `suggestions/transitive-discovery.md`, index, log.
- #23 comment posted (asks Jawed to run py-reach in his lab):
  https://github.com/qcri/vex-ds/issues/23#issuecomment-6169762988

## Current state: pilot on ply (CVE-2025-56005), 2026-10-12
- deps.dev dependents of the vulnerable versions: ply 3.11: 2054 (519 direct, 1556 indirect);
  PyYAML 5.3.1: 798 (650/149); torch 2.3.0: 115 (105/12); gitpython 3.1.24: 30 (25/5).
- Step 2: GitHub code search `picklefile yacc` -> 110 repos; ~half are vendored copies of ply's
  `yacc.py` or Firefox's WebIDL parser; 8 real packages call `yacc.yacc(picklefile=...)`
  (`candidates_M.json`). On deps.dev: **abjad 3.31.0 -> DIRECT ply 3.11**, 7 direct + 1 indirect
  dependents; prancer-basic -> ply 3.10 (0 dependents); ieml, tm, mappa have no ply; babybib and
  prancer's HCL parser vendor ply. In every case `picklefile` is the package's own cache file.
- Step 3: 83 GitHub projects declare abjad (`abjad_dependents.json`). Cloned 7; none imports ply.
- **Case found: `mmilunicmobile/peddie-hacks-2024` @ 1a99e9f** (FastAPI backend):
  `requirements.txt` (a pip freeze) pins abjad==3.19 and ply==3.11; `GET /api/set/image/?q=`
  builds a rhythm string and calls `abjad.Voice(rhythmString)` (backend/app.py:185); abjad 3.19's
  parser calls `ply.yacc.yacc(..., picklefile=self.pickle_path)` (abjad/parsers/base.py:71),
  a `.pkl` in abjad's configuration directory. The app imports ply nowhere.
- Syft (anchore/syft:latest, Docker): on the installed packages it records `ply -> dependency-of
  -> abjad`, and only abjad depends on ply (`sbom-peddie-hacks-installed.summary.json`). On the
  source (the freeze file) it cannot tell that ply is transitive.
- Likely label: `vulnerable_code_cannot_be_controlled_by_adversary` (the request controls the
  music string, not the pickle file); `affected` only for a local attacker who can write the
  user's abjad config directory.
- **Not done:** py-reach, running the app or an exploit; the other 82 abjad dependents; a second
  library (PyYAML 5.3.1: 149 indirect dependents); the wiki page and the #23 comment (Cathrine:
  "wait, work on it tomorrow").

## PyYAML pilot, 2026-10-15
No `affected` case. whispers 1.3.3-1.4.3 pins PyYAML ==5.3.1 and only calls `safe_load`: a real
VCNIEP M, but no P in its 2020-21 window (code search sees default branches now). Wiki:
`sources/2026-10-15-transitive-pilot-pyyaml.md`; raw: `wiki/raw/2026-10-15-transitive-pilot-pyyaml/`.

## torch pilot, 2026-10-15: an `affected` case (disclosure pending)
- L: torch < 2.6.0, CVE-2025-32434 (GHSA-53q9-r3pm-6pq6, reviewed): `torch.load(weights_only=True)`
  bypassed through the legacy .tar format (fix 8d4b8a92 refuses legacy tar under weights_only).
- M: transformers 4.37/4.38-4.51 call `torch.load(.bin, weights_only=True)` with no guard; 4.52+
  call `check_torch_load_is_safe()` first (raises on torch < 2.6: a real IMAE variant).
- P: **RWS/Hugging-Face-Transformers-Service** (HEAD, `requirements.txt`: torch==2.4.1,
  transformers==4.48.0). `0.0.0.0:8001`, no auth; the download endpoint (`src/api.py:315/342`)
  fetches every file of any HF repo id; mount (`:772/816`) -> `from_pretrained(model_path)`. The app
  never calls torch.load. Dependabot security PRs (#5 torch, #9 transformers) open since 2025, unmerged.
- Read from code only; no runtime check yet. Other hits: LocalAI forks (`from_pretrained(request.Model)`,
  torch==2.4.1, transformers unpinned), drussell23/JARVIS.
- **Disclosure: do NOT send the RWS report, publish, or put this case in the paper/dataset until
  Mohannad approves** (asked on #23, 2026-10-15:
  https://github.com/qcri/vex-ds/issues/23#issuecomment-6192516500). The repo has GitHub private
  vulnerability reporting enabled. Open: whether the report names QCRI.

- More cases (2026-10-15, code read only; same disclosure rule as RWS for live ones):
  - **affected, live:** alexphuyal/resume-analysis `apps/ai-service` (0.0.0.0, no auth): `POST /start`
    `req.base_model` -> `AutoModelForSequenceClassification.from_pretrained` (`routers/finetune.py:120`),
    transformers==4.38.2, torch==2.2.1.
  - weaker: willhatfield/truth-lens `ml/modal_app.py:654` `from_pretrained(req.nli_model)`,
    transformers 4.47.1, torch 2.5.1, behind bearer-token auth (likely its own backend's call).
  - **not_affected, IMAE:** mudler/LocalAI transformers backend pinned torch==2.4.1 (2025-05-20 to
    2026-02) with transformers unpinned / ==4.52.1, which refuses torch.load on torch < 2.6
    (`check_torch_load_is_safe`). Its model name and `trust_remote_code` come from the same config,
    so controlling it is RCE by design anyway.
  - Screen: 688 apps with request- or UI-driven `from_pretrained`; 126 pin torch < 2.6, 59 also
    transformers 4.37-4.51, most with a hard-coded model name.
- fontTools via WeasyPrint (CVE-2023-45139, XXE/SSRF, fonttools >=4.28.2,<4.43.0; needs lxml):
  WeasyPrint 54.0-54.3 subsets with the SVG table kept (reachable); 55+ drops 'SVG' (matched on
  `tag.strip()`), so VCNIEP. No app hands user HTML to 54.x (262 request-fed apps screened).
  not_affected cases: SAP-samples/btp-cap-dox-invoice-validation `snapshot-service` (WeasyPrint 60.2,
  fonttools 4.40.0: SVG dropped, autoescaped fixed template, no lxml); Foodstah (WeasyPrint 54.1,
  fonttools 4.32.0, lxml 4.8.0, but autoescaped fields and a fixed font: VCCA). 38 more 54.x apps
  have fonttools in range but no lxml (the SVG parse needs it).

<details><summary>Draft private report to RWS (send only after Mohannad's OK)</summary>

Title: Unauthenticated model download + mount allows remote code execution (torch 2.4.1 / transformers 4.48.0, CVE-2025-32434)

Hi, we're researchers at QCRI working on vulnerability reachability. While studying real applications that reach a vulnerable library through another package, we found that this service is exploitable through CVE-2025-32434 in its pinned torch version.

The issue:
- By default the service listens on `0.0.0.0:8001` (`src/config.py`), and the routes in `src/api.py` have no authentication.
- The download endpoint fetches all files of any Hugging Face repo id given in the request into `HUGGINGFACE_MODELS_DIR`.
- `POST` mount builds the path from the request's `model_name` and calls `from_pretrained(model_path)`.
- With `transformers==4.48.0`, a repo that ships only `pytorch_model.bin` is loaded with `torch.load(..., weights_only=True)`. With `torch==2.4.1`, `weights_only=True` can be bypassed (CVE-2025-32434, GHSA-53q9-r3pm-6pq6; fixed in torch 2.6.0).
- So anyone who can reach the port can have the service download a crafted checkpoint and execute code when mounting it.

Affected: the current `main` (`requirements.txt`: `torch==2.4.1`, `transformers==4.48.0`).

Fix:
- Upgrade torch to >= 2.6.0 (your open Dependabot PR #5). transformers >= 4.52 also refuses to `torch.load` on older torch.
- Consider binding to `127.0.0.1` by default and adding authentication to the download and mount routes.
- Optionally load only safetensors (`use_safetensors=True`).

We haven't published this. We'd like to mention the case (anonymised if you prefer) in a research paper once it's fixed. Please let us know a timeline that works for you.

Severity: High (network-reachable RCE without auth; lower if it's only ever deployed on localhost).
</details>

## Next steps
- **Systematic crawl (agreed with Cathrine 2026-10-20):** design in `wiki/suggestions/transitive-crawl.md`
  (advisories -> lockfile/resolved dependency graphs -> CodeQL taint from user input -> confirm),
  step 1 done (`wiki/raw/2026-10-20-advisory-crawl/`). Proposed on #23
  (https://github.com/qcri/vex-ds/issues/23#issuecomment-6292313734); the pilot (20 most-downloaded
  libraries, a `vexds` subcommand) starts after Mohannad's and Jawed's feedback.
- Mohannad on #23 covers both live `affected` cases (RWS, and resume-analysis added 2026-10-15:
  https://github.com/qcri/vex-ds/issues/23#issuecomment-6193752859). Nothing sent to either.
- Mohannad (Teams, 2026-10-18): findings are static only; anything that cannot go through vex-ds with
  a working PoC is dropped. Cathrine told him she starts running them through vex-ds this week and
  checks with him before telling the owners or using them publicly. Open: do real `not_affected`
  cases count without a firing PoC?
- Harmless runtime checks of the not_affected cases (LocalAI IMAE, SAP WeasyPrint 60.2) need no
  disclosure.
- torch: wait for Mohannad on disclosure (#23); then a harmless runtime trace of the RWS mount route
  (benign local `.bin`, no network, no exploit) and the write-up.
- Wait for Jawed's py-reach run on the ply case (#23); fold it into the ply source page.
- For an `affected` case: an L whose sink processes data by nature (GitPython `clone_from` behind a
  wrapper library, Jinja2 templates behind a templating library), or a historical source for P
  (old lockfiles / commits in the vulnerable window).
- Optional: the other 76 abjad dependents.
- ply CVE-2025-56005 is tagged disputed on CVE.org and NVD; keep-or-drop asked on #46; PR #47 makes
  the harvester exclude it.

## Gotchas / do not repeat
- deps.dev `:dependents` counts PyPI packages only; GitHub apps need code search.
- LilyPond in Docker here needs `--security-opt seccomp=unconfined`: the default profile refuses
  `close_range`, Ghostscript cannot spawn, and the route 500s at `app.py:188` (after the sink).
- An unreviewed GHSA has no package, range or fix; use OSV, the vendor (Red Hat CSAF) and upstream.
- GitHub code search is rate limited (about 10 queries a minute): sleep between queries.
- deps.dev `:dependents` returns counts, not names; the list needs another source.
- Install untrusted apps only in a container (`--no-deps -r requirements.txt --target`).

## Relevant wiki pages and files
- `wiki/raw/2026-10-12-transitive-pilot-ply/` (this branch); issue #23, #5
- Jawed: `handoff/2026-10-01-real-app-poc-step.md`, `wiki/raw/py-reach/s3a-2026-09-30/` on `claude/real-app-poc`
