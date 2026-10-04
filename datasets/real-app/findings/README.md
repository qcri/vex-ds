# Real-app pipeline run — findings index (issue #5, branch claude/real-app-poc)

Goal: take the S3a-reachable candidates through `vexds build` in **app:-mode** (staged real app,
no app synthesis; PoC written/verified separately) and record every break as a finding.
Candidate ranking: [[real-app-order]] → kapitan first, then kubectl, then MegaTTS3; supervisor dropped.

## Seeds (current schema — no prompt_template / sink_recipe)
- `spec/seeds/megatts3_cve_2025_32434.yaml` — **active** (chosen 2026-10-03: the only S3a-verified
  3.11-friendly, in-process candidate). App staged under `apps/megatts3/`; PoC is a file builder
  that emits a malicious torch.save checkpoint. Lean closure: just torch 2.3.0+cpu + its deps
  (the vulnerable path imports only torch, not the full MegaTTS3 stack).
- `spec/seeds/kapitan_cve_2022_24439.yaml` — **parked** on the py-version blocker (F03/F05), app
  staged under `apps/kapitan/`.
- `spec/seeds/kubectl_mcp_cve_2025_65719.yaml` — **draft**, blocked on MCP-stdio transport (F04).

## Findings
| # | Title | Candidate | Impact |
|---|---|---|---|
| F01 | reclass submodule empty in the S3a clone | kapitan | resolved (submodule init) |
| F02 | clone_from runs in a spawned pool worker, invisible to V_dyn coverage | kapitan | forces `require_library_reach: false`; real faithfulness gap |
| F03 | app needing py3.10 can't build a harness base (vexds requires >=3.11) | kapitan | blocker; retried on 3.11 (run2) |
| F04 | MCP-over-stdio has no PocSpec transport | kubectl | blocker; stdin-exchange proposal untried |
| F05 | kapitan's frozen 2021 closure won't build on py3.11 (pyyaml 5.4.1 + Cython) | kapitan | blocker; needs a relock (A) or interpreter decoupling (B) — user decision |
| F06 | lean modern GitPython consumers (sqlfmt/scanapi/streaming) aren't exploitable | pool | the "easier candidate" route has no winner for CVE-2022-24439 |
| F07 | PoC audit rejects a builder that imports the library-under-test (torch dlopen) | megatts3 | fixed in PoC (stdlib pickle); probe allow-list flagged for owners |
| F08 | vcnp mutation can't model a safe-KWARG fix (torch.load weights_only=True) | megatts3 | informational; 2/3 justifications is the faithful outcome |

## MILESTONE — first real-world app through vexds end-to-end (run4, 2026-10-04)
MegaTTS3 (CVE-2025-32434) **ADMITTED** in app:-mode: `affected=True, baseline=clean`, and the
full pipeline produced **9 samples** (1 affected + 2 not_affected mutants + 6 obfuscations),
Y_synth=Y_mut=Y_obf=1.0. The real torch.load RCE fired in-process (app_audit saw
`pickle.find_class -> posix.system`, `os.system(touch ...)`); library_reach=True confirms it went
through torch's own code. Mechanism caveat recorded (pre-2.6 unsafe default, not the weights_only
bypass). This validates the app:-mode plumbing; the kapitan py-version blockers (F03/F05) and the
kubectl transport blocker (F04) remain for those candidates.

## Runs
- run1: `python_version: 3.10` → crashed (F03: vexds needs >=3.11).
- run2: `python_version: 3.11` → crashed (F05: frozen closure not 3.11-buildable).

## Open decision (blocks kapitan admission)
F03+F05: the app's faithful closure is 3.10-era but the harness couples the app interpreter to
vexds (>=3.11). Path A = relock the closure for 3.11 (no src change, less faithful, iterative).
Path B = decouple app vs harness interpreter (src/vexds/sandbox/docker.py change, most faithful,
needs a decision page + go-ahead). Awaiting the user's choice.

Not committed (git-ignored `datasets/`): the vendored kapitan/reclass source and any built output.
