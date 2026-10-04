---
title: First real-world app through vexds (issue #5) — MegaTTS3 admitted, 8 findings
type: source
status: draft
sources: [../../datasets/real-app/findings/README.md, ../../datasets/real-app/spec/seeds/megatts3_cve_2025_32434.yaml, ../../datasets/real-app/spec/seeds/kapitan_cve_2022_24439.yaml, ../../datasets/real-app/spec/seeds/kubectl_mcp_cve_2025_65719.yaml, ../../src/vexds/verify/dyn.py, ../../src/vexds/verify/gate.py, ../../src/vexds/sandbox/docker.py, ../../src/vexds/spec/models.py]
updated: 2026-10-04
updated_by: claude
---

Issue #5 asks for S3a-reachable real apps to go through `vexds build` in **app:-mode** (stage the
real app, no app synthesis; the PoC is written/verified separately). On branch
`claude/real-app-poc` (built on the merged synth-targets work), **MegaTTS3 (CVE-2025-32434,
unsafe `torch.load`) was admitted end-to-end** and produced a full 9-sample lineage. kapitan and
kubectl hit blockers (below). The seeds use the current schema — no `prompt_template` /
`sink_recipe`. Full per-finding detail: `datasets/real-app/findings/`.

## Milestone: MegaTTS3 admitted (run4)
`affected=True, baseline=clean`; `Y_synth=Y_mut=Y_obf=1.0`; **9 samples** = 1 affected +
2 not_affected mutants (`vcniep_dead_guard`, `vccnbca_constant_arg`) + 6 obfuscations.
The real `torch.load` RCE fired **in-process** through MegaTTS3's own loader
(`tts.utils.commons.ckpt_utils.torch_load_dist`): `app_audit` recorded
`pickle.find_class -> posix.system` then `os.system('touch …')`, and `library_reach=True`
confirms execution went through torch, not a re-implemented sink.

How it was staged leanly: `dist_load` short-circuits to a plain `torch.load` in single-process
mode, and `ckpt_utils` imports only torch, so the app dir vendors just that one module and a
torch-only closure (torch 2.3.0+cpu + deps) — no 256 MB model, no full MegaTTS3 stack. The PoC is
a `file`-transport **builder** emitting a stdlib `pickle.dumps(Evil())`; torch.load's legacy path
runs the reduce before any validation.

**Mechanism caveat** (recorded on the sample): MegaTTS3 never passes `weights_only`, so the
exploit fires through the pre-2.6 unsafe *default*, not CVE-2025-32434's own weights_only-bypass.
Admitted on the general unsafe-deserialization claim; the CVE id is the occasion. See
[[2026-10-01-s3a-reachability-real-apps]].

## Findings (datasets/real-app/findings/)
| # | finding | candidate | impact |
|---|---|---|---|
| F01 | kapitan reclass submodule empty in the clone | kapitan | resolved (submodule init) |
| F02 | kapitan `clone_from` runs in a spawn Pool worker, invisible to V_dyn coverage | kapitan | forces `require_library_reach:false`; a real anti-mirror-guard gap |
| F03 | an app needing py3.10 can't build a harness base (vexds requires >=3.11) | kapitan | blocker — the app interpreter is coupled to vexds's |
| F05 | kapitan's frozen 2021 closure won't build on py3.11 (pyyaml 5.4.1 + Cython) | kapitan | blocker — F03+F05 leave kapitan needing a relock or interpreter decoupling |
| F04 | MCP-over-stdio has no PocSpec transport | kubectl | blocker — stdin-exchange proposal untried |
| F06 | lean modern GitPython consumers aren't genuinely exploitable (sqlfmt hardcodes URLs; scanapi/streaming never call the sink) | pool | the "easier GitPython app" route has no winner; re-validates criterion 4 |
| F07 | the PoC audit rejects a builder that imports the library-under-test (torch dlopen) | megatts3 | fixed with a stdlib-pickle PoC; a `poc_client` library allow-list flagged for owners |
| F08 | the `vcnp` mutation can't model a safe-KWARG fix (`weights_only=True`) | megatts3 | informational; 2/3 justifications is the faithful outcome |

## Three framework improvements these surface (none acted on — each needs a decision + go-ahead)
1. **Subprocess-aware V_dyn coverage** (F02): `concurrency=["multiprocessing"]` + child bootstrap,
   so pool-based apps (kapitan, nautobot) can keep `require_library_reach: true`.
   Touches `src/vexds/verify/dyn.py`.
2. **Decouple the app interpreter from the harness interpreter** (F03/F05): vexds/tools on 3.11,
   the app closure in its own venv on its own python. The clean fix for 3.10-era real apps.
   Touches `src/vexds/sandbox/docker.py`.
3. **Kwarg-aware `vulnerable_code_not_present` mutator** (F08): add/flip a safe kwarg
   (`weights_only=True`, `Loader=SafeLoader`) instead of only swapping to a safe function.
   Touches `src/vexds/build/mutate.py`.

## State of the candidates
- **MegaTTS3** — done (admitted, 9 samples). Caveat recorded.
- **kapitan** — parked on F03/F05; app dir staged (`datasets/real-app/apps/kapitan/`). Revive via
  framework improvement #2 (faithful) or a 3.11 relock.
- **kubectl** — draft seed; blocked on F04. Try a `stdin` JSON-RPC-exchange builder before adding
  an MCP transport.
- supervisor, nautobot — not attempted here (dropped / heavy service stack).

## See also
- [[2026-10-01-s3a-reachability-real-apps]] — the S3a reachability evidence these seeds build on
- [[real-app-order]] — the candidate ranking (now annotated with these outcomes)
- [[vdyn-flow]] — how V_dyn launches the app and runs the probes
