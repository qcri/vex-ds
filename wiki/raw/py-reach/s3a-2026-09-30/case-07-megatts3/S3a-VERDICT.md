# Case 07 — bytedance/MegaTTS3 + torch 2.3.0 (CVE-2025-32434) — S3a result

**py-reach verdict: REACHABLE** (5 application functions reach `torch.serialization.load`),
run **with a local guard** for a py-reach crash (below). Effect gate: **EFFECTIVE**.
**Manual verification: REACHABLE confirmed**; the route is short, all hops are direct calls.
**Status: S3a DONE.** (Step 3 / PoC not started, by instruction.)

**Read first: CVE-mechanism caveat.** This result says the app *reaches `torch.load`*. It does
not say the app is exploitable by the mechanism CVE-2025-32434 describes (`weights_only=True`
bypass). See "Caveat" below and `cases/case-07-megatts3-torch.md`.

## What was run

| Item | Value |
|---|---|
| App | bytedance/MegaTTS3 @ `8d4831e65a199ca8586fc01d5d3364496db90f0e` (no setup.py; runs from the checkout with `PYTHONPATH=.`) |
| Install | `requirements.txt` → **torch 2.3.0** (+ torchaudio 2.3.0), CPU wheels instead of the default CUDA wheels (deviation: `torch.serialization.load` is the same pure Python in both). Closure in `evidence/pip-freeze.txt`. |
| Integrity | 30 tracked .py files, sha256 identical before/after; `git status` shows only untracked `__pycache__/` (`evidence/integrity-note.txt`) |
| Interpreter | CPython 3.10.14 (`/opt/py310`), lab guest `memsbom-vm2` |
| Drive | `evidence/drv_megatts3.py`: `MegaTTS3DiTInfer()` exactly as `tts/infer_cli.py:267` does, from a directory whose `./checkpoints` holds only the three official vendor files needed to reach the first load (`evidence/checkpoints.txt`). **The checkpoint is the vendor's own file, not a crafted one; no exploit payload.** |
| Runtime proof | `evidence/run-driver.txt`: `loaded 'dur_model' from './checkpoints/duration_lm/model_only_last.ckpt'`, `Missing keys: 0` — the first `torch.load` ran. The constructor then stopped at the next, deliberately absent, 1.84 GB DiT checkpoint (`AssertionError`, expected). |
| Dump | `manual_sbom_mem/lab/dumps/vexds_c07_megatts3.elf` (4.3 GB), PID **2100**, 2026-09-30T13:31:55Z |
| py-reach | v0.2.0 (`doctor` healthy), app `tts`, target `torch.serialization.load`, modules `tts,torch,__main__`, `--no-instances` |
| Preflight | 1882 modules in `sys.modules`, 29 belonging to `tts` — warm dump |
| Audits | T1–T6 **PASS** (overall `RESULT: PASS`); line numbers: 17035 / 17059 plausible, **0 real errors**, 0 callee-not-near-line; 24 edges' source files not fetched |

T1 per kind: dynamic 87 %, ipc 100 %, static 76 % resolvable. T6: app present in the graph
(207 functions; the verdict printout counts 214).

## The full chain (entry → sink)

| # | Caller → callee | Where | Established by |
|---|---|---|---|
| 1 | `MegaTTS3DiTInfer.__init__` → `build_model` | `infer_cli.py:90` `self.build_model(self.device)` | py-reach **dynamic** edge; source: a plain method call on `self`, same class — **manual ✔** |
| 2 | `build_model` → `load_ckpt` | `infer_cli.py:118` `load_ckpt(self.dur_model, f'{self.dur_exp_name}', 'dur_model')` | py-reach static edge; **manual ✔** (also `:125`, the DiT load) |
| 3 | `load_ckpt` → `torch_load_dist` | `ckpt_utils.py:79` `torch_load_dist(ckpt_base_dir, map_location='cpu')` | py-reach static edge; **manual ✔** |
| 4 | `torch_load_dist` → `torch.serialization.load` | `ckpt_utils.py:50` `torch.load(tmp_path, map_location=map_location)` | py-reach static edge — the sink; **manual ✔** |

Runtime corroboration for the whole chain: the `loaded 'dur_model' …` line printed by `load_ckpt`.
Entry: the CLI `tts/infer_cli.py:267` `infer_ins = MegaTTS3DiTInfer()`, which the driver mirrors.
A second route exists (`get_last_checkpoint` → `torch_load_dist`, `ckpt_utils.py:60`); not exercised.

`grep -rn weights_only` over the clone returns nothing: every `torch.load` here uses the
pre-2.6 default `weights_only=False`.

Taint source: the **checkpoint file itself** (`./checkpoints/**.ckpt`), chosen by a path the
CLI hard-codes (`ckpt_root`). Not a request parameter; the adversary has to replace a model file.

## py-reach crash and the local guard (read before trusting the result)

The first run (2026-09-30 17:09) **crashed** in G4 `prune_unconstructed` with
`AttributeError: 'dict' object has no attribute 'endswith'`
(`results/failed-run-1/`): some resolved edges carry a non-string `callee_func`.
A scratch copy of py-reach was patched (`pyreach-local-patch.diff`): such edges are downgraded
to `unresolved` and printed. The guard can only **remove** resolved edges, never add reach, so
it cannot inflate the verdict. In the re-run it downgraded **15 edges**, all with callers inside
`torch` internals (`torch._sources`, `torch.jit.*`, `torch.distributed.rpc.internal`,
`torch.profiler`, `torch._subclasses`); none is on the route above, and every hop of the route
was re-checked from source anyway. py-reach was **not** modified in the repository.

## Other py-reach observations

- 595 `co_lnotab` reconstruction warnings were suppressed (`StructType has no attribute:
  python3101!PyCodeObject.co_lnotab`): the 3.10 layout has no such field. Some code objects of
  the torch closure were not reconstructed; none on the route.
- G3: 0 framework callbacks, 10 orphans — the entry is a plain constructor call, not a framework hook.
- Effect gate (G6): `EFFECTIVE` — 28 non-logging calls in the sink, no configuration-level
  neutralisation found.

## Caveat — what this verdict does not establish

CVE-2025-32434 is the finding that `torch.load(..., weights_only=True)` can still execute code.
MegaTTS3 never passes `weights_only`, so on 2.3.0 it takes the documented-unsafe default.
S3a settles *reachability of the vulnerable function in a vulnerable version*. A PoC would fire
through the older unsafe-by-design path, so the sample would be admitted for a reason other than
the CVE's own mechanism. Resolution still open (user decision): re-anchor the seed to the
general unsafe-deserialization claim, or use an app that passes `weights_only=True`.

## Files

    evidence/  install_megatts3.sh, drv_megatts3.py, run-driver.txt, checkpoints.txt,
               integrity-note.txt, sha256-before/after, pip-freeze, pid.txt, dump-time.txt
    results/   megatts3.json (graph, 40 MB), megatts3.html, megatts3.txt, megatts3.run.log,
               failed-run-1/   (kept in the scratchpad; not committed — see the wiki raw README)
    pyreach-local-patch.diff
