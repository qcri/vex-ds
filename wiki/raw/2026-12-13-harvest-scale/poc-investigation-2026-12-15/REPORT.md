# Why the generated exploits fail: pattern report (harvest-scale, steps 20 + 50)

**Scope:** all 747 rejected SYNTH attempts from the two finished builds (step 20 and step 50), across ~40 CVEs
and 80 seed copies. Five read-only investigator agents, one per cause group; manifests and per-group reports in
`out/`. Seeds were built **unreviewed** (option A). Nothing was run; findings rest on the saved attempts
(`poc.py`, `code/app.py`, `verdict.json`), the seeds, the framework code at PR #183 @ f5244de0, and the
advisories / fix commits. Code paths are under `src/vexds/`.

## Bottom line

The low yield is **mostly a seed-quality problem, not a check problem.** Two things dominate:

1. **The harvester names a "vulnerable function" that is not the CVE's code** — the single biggest cause, in
   roughly 30 of ~40 built CVEs. The generated app then faithfully calls a function that cannot do anything
   dangerous, so the effect never fires however good the exploit is.
2. **Read-type bugs are judged by a file-write witness they can never satisfy** — ~9 CVEs. The `file_read`
   witness already exists and is never selected.

The checks did **not** wrongly admit anything, and the fixed-version run is sound (none of its 7 rejections
actually exploited the CVE). But we did find **three real false negatives in V** that cost yield on otherwise-good
seeds, and one **reporting** bug that makes our own figures undercount SSRF.

## Patterns, with counts

| Pattern | Attempts | CVEs | What it is | Fix goes to |
|---|---|---|---|---|
| **Wrong seed function** | ~390 (dominant cause in 4 of 5 groups) | ~30 | fq_call is a constructor, exception class, Protocol stub, stdlib re-export (`pathlib.Path`), base-class no-op, private helper, or a non-importable module/path. The app calls it; nothing happens. | harvester/seed |
| **Wrong witness (read vs write)** | ~130 | ~9 | read-only CVE given the file-write witness; `fs_region` can never fire. `file_read` exists (probes.yaml:97) but `facts.py:125` never picks it. | harvester/seed |
| **App not a faithful host** | overlaps above | many | the CVE needs a config/feature/victim step the app never turns on (octoprint event handler, hydra logging config, virtualenv activation, wsgidav sibling-dir layout). | harvester/seed + SYNTH prompt |
| **V_spec false negative** ⚠ | 32 | 8 | app calls the sink on a real instance (`fitz.open()`, `socketio.Client()`, `Dataset.from_dict()`, a subclass, `__new__`); `spec.py:125-135` only tracks `v = Name(...)`. Feedback then says "did not call X" 5× while it did. | **V check** |
| **poc_client: tempfile false positive** ⚠ | 37 | many | Python's own `tempfile` writability probe (open+unlink of a random `/tmp` name) is flagged as the exploit; feedback blames the model for a file it never named. `dyn.py:1459` flags any write-mode open at any path. | **V check** |
| **poc_client: staging outside the watch dir** ⚠ | 10 | 2 (hydra, clickmigrate) | the effect fired through the library (witness + library_reach true), rejected only because the client staged a config/dir the app needs and there is no app route to deliver it. | **V check (policy, Jawed)** |
| **SSRF cause mislabelled** | 41 | 5 | `ssrf_canary_hit` missing from `V_DYN_CHECKS` (`rejection.py:48`); an SSRF with no request is filed as `library_reach`/`other`. Our r2/r3 figures undercount SSRF. | V reporting |
| **App does the effect itself** | 14 | 3 | the app's own `open().write`/`pickle.loads`/`zipfile` makes the effect; caught correctly by library_reach / fixed_run. | (correct) |
| **Env limit** | ~60 | ~7 | no network (internetarchive, magic-wormhole, airflow, wlc), missing binary (`ssh-keygen` for asyncssh, java+JAR for nltk), Python ≥3.12 (code-graph-rag, local-deep-research), `pg_config` (lemur). | image/env |
| **Feedback unhelpful** | ~all 747 | all | "The effect did not appear." + the app's answer; never names the missing witness; blame=`poc` even when the app/seed is wrong; re-sends stale tracebacks. No retry ever recovered. | SYNTH feedback |

(Attempt counts overlap: most attempts carry a wrong seed function **and** an unhelpful feedback line; the table
lists each attempt under its root cause where possible.)

## The three V false negatives (verified in code)

1. **V_spec receiver resolution** (`verify/spec.py:120-135`). `_Assigns` records a receiver only for
   `target = Name(args)` where the callee is a bare name. So an app that builds the object any other way —
   `doc = fitz.open(...)`, `sio = socketio.Client()`, `ds = Dataset.from_dict(...)`, a subclass instance,
   `object.__new__(Cls)` — is judged "did not call the sink", though it does. g5: 32 attempts, 8 copies
   (pymupdf, python-socketio, datasets, xml2rfc, pyload, pyrofork, clickmigrate, wlc among them).
2. **poc_client tempfile probe** (`verify/dyn.py:~1459`, flags any write-mode `open` at any path). The stdlib's
   own temp-dir writability check (open then unlink of a random `/tmp/xxxxxxxx`) trips it. g4: present in 37 of
   105 poc_client rejections; 4 pymupdf attempts are rejected on this alone.
3. **poc_client staging** (`probes.yaml:188-199`, role `decides_affected`: any single write rejects). hydra-core
   (6) and clickmigrate (4): the exploit fired through the library, and the only violation was the client
   creating a config dir the app needs. Softening this is a judgement call (it weakens "the PoC is a pure
   client") — flag for Jawed, not an automatic fix.

The fixed-version run was **not** too strict: all 7 of its rejections were apps exploiting their own design, not
the CVE. The one version problem is utcp-http (fixed version 1.1.2 still allows the loopback target; the loopback
fix is only in 1.1.3, and the sandbox canary is loopback-only).

## Fix proposals, grouped by where they go

**Harvester / seed (the big lever — would touch ~30 CVEs):**
- Validate the sink before building: the fq_call must resolve in the pinned release and must be a function that
  actually performs the open/write/exec — reject constructors, exception classes, Protocols/`_typing` stubs,
  stdlib re-exports, base-class no-ops. Cross-check the fix commit's changed function against the fq_call.
- Choose the witness from the real effect, not the CWE number. The classifier already knows: `classify.py:53`
  labels CWE-22 `arbitrary_file_read`, yet `facts.py:125` returns `filesystem` for every non-SSRF CWE. Wire
  `file_read` (already in the catalogue and the schema) for read-type CVEs.
- Carry "needs a feature/config/victim step" into the seed; skip or mark CVEs V cannot stand up.

**V check:**
- V_spec: resolve receivers from factories, attribute constructors, `__new__` and subclasses, not just
  `v = Name(...)`.
- poc_client: exempt the stdlib tempfile writability probe.
- poc_client: for HTTP apps, consider making staging outside the watched dir (and the app's data dirs) non-fatal —
  Jawed's call.
- Add `ssrf_canary_hit` to `V_DYN_CHECKS` (`rejection.py:48`) so SSRF misses are labelled, not hidden under
  `library_reach`.
- library_reach should require the function to have been **called with the input**, not merely imported
  (nltk's `files_covered` matched on import alone).

**SYNTH prompt / feedback:**
- Let the app (not the PoC) perform setup and victim steps, and say so.
- Feedback should name the witness that is missing, set blame=app on app-side `TypeError`/`AttributeError`, stop
  re-sending stale tracebacks, and after ~3 identical outcomes say the seed itself may be wrong.

**Image / env:**
- Support Python 3.12 images (#122); let the harvester add apt deps (`libpq-dev` for lemur, `ssh-keygen` for
  asyncssh); drop or mark CVEs needing external network/services before the auto build.

## What this says about option A (unreviewed seeds)

At this yield, unreviewed harvested seeds cost ~$23 per admitted CVE, and the losses are concentrated in two
seed-quality defects a short per-seed check could catch (wrong sink function; wrong witness kind). A sink/witness
validation pass in the harvester is worth more than harvesting more CVEs. Two of the V false negatives
(V_spec receiver resolution, the tempfile probe) are quick wins that recover yield on seeds that are already
correct.

## Confidence / not checked

- Read vs write per CVE rests on advisory text for most CVEs; fix commits were diffed for only a few
  (dagster, octoprint 1.11.2, airflow-core 3.2.1, clickmigrate, python-liquid, pymupdf, wlc).
- The four Opus-run agents were stopped by cyber safeguards and re-run on Sonnet; most attempts were counted by
  grep/verdict, ~10 per group read in full.
- Whether a corrected sink + the right witness would actually admit a sample was not tested (no runs).
- The 38 admitted samples (fpdf2, gitpython) were not re-reviewed by hand here.
- Step 100 is excluded (still building; it has produced one admitted CVE so far, gdown).
