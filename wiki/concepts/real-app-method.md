---
title: Real apps - the method from discovery to an admitted sample, and what we learned
type: concept
status: draft
sources: [../sources/2026-09-28-real-app-triage.md, ../sources/2026-10-01-s3a-reachability-real-apps.md, ../sources/2026-10-04-real-app-pipeline-run.md, ../suggestions/real-app-order.md, ../raw/py-reach/s3a-2026-09-30/README.md, ../raw/py-reach/s3a-2026-09-30/SUMMARY.md, ../raw/py-reach/s3a-2026-09-30/LAB-GOTCHA-docker-in-guest.md, ../../datasets/real-app/findings/README.md]
updated: 2026-10-13
updated_by: claude
---

One entry point for issue #5 (real apps) and #23 (transitive real apps): the steps we used to take
a real GitHub application from "it depends on a vulnerable library" to an admitted sample, the
traps at each step, and what they mean for labels. Detail lives in the pages linked per step; this
page does not repeat their tables. Built from our work of 2026-09-28 to 2026-10-04 on
`claude/real-app-poc` (direct dependencies only).

## The pipeline in five steps

| Step | What | Output | Detail |
|---|---|---|---|
| 1 Discover | Find apps that bumped the library past a vulnerable version | (app, CVE, pre-bump ref) pairs | below; scripts in `raw/py-reach/s3a-2026-09-30/discovery/` |
| 2 Screen | Clone at the pre-bump ref, grep for the sink, read how the input reaches it | a short list per CVE | `raw/.../cases/case-08-screened-out.md` |
| 3 Reach | py-reach on a live process of the app, then read every unresolved hop | REACHABLE / NOT REACHED with the chain | [[2026-10-01-s3a-reachability-real-apps]] |
| 4 Stage | The app (or only the modules on the route) plus its own pinned closure, as an `app:` block | a seed in app-mode | [[2026-10-04-real-app-pipeline-run]] |
| 5 Build | `vexds build`: PoC written and verified against the provided app, then mutations and obfuscations | admitted samples | same page; `datasets/real-app/findings/` |

Issue #5's four selection criteria map onto steps 1-3: CWE maps to a profile, the project uses the
library, there is fix evidence (the bump), py-reach finds the vulnerable function.

## Step 1: discovery by dependency bumps
- `bumpscan.py` / `find_bumps.sh`: search GitHub commits for "bump <lib> from X to Y", keep the hit
  when X is in the vulnerable range and Y is not. The **first parent of the bump commit** is the exact
  ref where the app still carries the vulnerable version.
- `clone_at.sh <owner/repo> <sha> <case>`: blobless clone at that ref, writes a provenance file
  (repo, commit, date, subject, tree sha). `verify_cve.sh <CVE>`: package, CWE, vulnerable range and
  first patched version from the GitHub Advisory Database. `screen.sh <lib> <pin-re> <sink-re>`: clones
  every hit at its pre-bump ref and prints the pin and the sink call sites outside tests.
- Scale: 24 CVEs, 85 app/CVE pairs passed criteria 1-3, 5 candidates passed screening
  (`raw/.../SUMMARY.md`).
- **Limit:** a bump only shows up when the app's own manifest names the library, so this finds
  **direct** dependencies only. Transitive cases need another search (Cathrine's #23 pilot:
  deps.dev dependents + code search in the intermediate package).

## Step 2: screening - a bump proves a vulnerable version, not an exploitable app
The finding that shaped the search: four real apps (PostHog, GeoNode, Nautobot, geetest-crack) bumped
Pillow past CVE-2023-50447, and **none of them calls `ImageMath`**. Criterion 3 (fix evidence) is
cheap and plentiful; criterion 4 (reachability) is what selects, and rejects most pairs. Same lesson
again later (finding F06): lean modern GitPython consumers either hardcode the URL or never call the
sink.

## Step 3: reachability with py-reach, on a live process
Method (cases 04, 06, 07): the app at the exact ref, sha256 of every tracked `.py` before and after
(must be identical); the dependencies from the app's own lock; the **real entry point driven with
harmless inputs** (local git repos, the vendor's own checkpoint); runtime evidence that the sink ran;
a memory dump of the process; `pyreach analyze`, `check`, `verify`; then **every unresolved hop on the
route read against the source**. Per-case verdicts: `raw/.../case-0N-*/S3a-VERDICT.md`.

Traps:
- **`--app` must be the module the code runs as.** An app launched with `python -m pkg.mod` runs as
  `__main__`; a wrong `--app` silently prints NOT REACHED (it hid kubectl's real result).
- **Printed chains can be infeasible** (context-insensitive): nautobot's printed route for `sync`
  cannot execute. Read the chain, do not quote it.
- **Celery tasks and other processes are invisible** (no edges out of a `shared_task`; `ipc` edges
  orphaned). A route through a worker is under-reported.
- **py-reach can crash** on a dump (a non-string `callee_func` in `prune_unconstructed`); our local
  guard is `raw/.../case-07-megatts3/pyreach-local-patch.diff` (it only removes edges).
- **Lab:** installing Docker inside the QEMU guest takes 172.17.0.0/16 and breaks host SSH; set
  Docker's `bip` and address pools first (`raw/.../LAB-GOTCHA-docker-in-guest.md`).
- Dumps are 4.3 GB each and stay in the lab; only verdicts, drivers and hashes are committed.

## Step 4: staging the app for `vexds build`
- **Stage only what the route needs.** MegaTTS3's sink path imports only torch, so the app dir vendors
  one module (`ckpt_utils`) and a torch-only closure (torch 2.3.0+cpu), not the 256 MB model or the
  full stack. Keep the app's own code on the route unchanged; say in the write-up what the launcher
  does.
- **The app's Python is the harness's Python** today (vexds needs >= 3.11). A 3.10-era app with a
  frozen closure does not build (F03, F05: kapitan). Options: relock for 3.11 (less faithful) or
  decouple the app interpreter from the harness (framework change, undecided).
- **Coverage stays in the app process** (F02): a sink that runs in a pool worker or a Celery task
  reads as "library not reached". kapitan needed `require_library_reach: false`.
- **Transports:** http, stdin, argv, file, env. MCP over stdio has none (F04, kubectl); a `stdin`
  builder that prints the whole JSON-RPC exchange is the untested idea.
- **The PoC must not import the library under test** (F07): the audit rejects it. MegaTTS3's PoC
  builds the pickle with the stdlib instead of `torch.save`.

## Step 5: what the build gave (MegaTTS3, 2026-10-04)
`affected=True`, benign baseline clean, 9 samples (1 affected, 2 not_affected mutants, 6
obfuscations). The RCE fired in-process through MegaTTS3's own loader, and `library_reach=True`
showed it went through torch's code, not a re-implemented sink.

## Lessons for labels
- **Reachable is not exploitable.** nautobot validates `remote_url` to http/https, so the URL form the
  CVE needs is refused: a candidate `not_affected` sample (a check before the call: IMAE), not an `affected` one.
- **One app can give two labels.** kubectl-mcp: the `minimal_wrapper` entry point is affected, the
  `mcp_server` one probably not attacker-controllable.
- **The exploit can fire through something other than the CVE.** MegaTTS3 never passes
  `weights_only`, so on torch 2.3.0 it fires through the old unsafe default, not CVE-2025-32434's
  `weights_only` bypass. Admitted on the general unsafe-deserialization claim; the mechanism caveat is
  recorded on the sample. Check this before trusting any real-app `affected` (same problem as the
  paper parents in #34).
- **Who controls the input** decides between `affected` and VCCA: a file the library writes to its own
  config directory (ply's `picklefile` in abjad) is not request data.

## Open (decisions not taken)
Interpreter decoupling (F03/F05) · subprocess-aware coverage (F02) · an MCP/stdin transport (F04) ·
the MegaTTS3 mechanism caveat (re-anchor or another app) · app source from `repo + ref` instead of a
copied directory · the v2 `consumer: provided` loader for `vexds build` (nobody owns it yet).

## See also
- [[2026-09-28-real-app-triage]] - which py-reach apps fit a no-synthesis build
- [[2026-10-01-s3a-reachability-real-apps]] - the reachability evidence and py-reach defects
- [[2026-10-04-real-app-pipeline-run]] - MegaTTS3 admitted, the 8 findings
- [[real-app-order]] - candidate ranking and outcomes
- [[vdyn-flow]] - how V_dyn launches an app and runs the probes
