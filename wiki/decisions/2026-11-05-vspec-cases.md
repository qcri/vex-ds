---
title: V_spec checks an affected parent by case (who wrote the app, direct or through M)
type: decision
status: draft
sources: [../../src/vexds/verify/gate.py, ../../src/vexds/verify/spec.py, ../../src/vexds/spec/models.py, ../../src/vexds/spec/v2.py, ../../tests/unit/test_staged_app_verify.py, ../../tests/unit/test_transitive.py]
updated: 2026-11-05
updated_by: claude
---

V_spec's check of an affected parent depends on two facts: who wrote the app (SYNTH, or a real
project staged as is) and whether the library L is reached through a wrapper M. Asked for by Jawed
in the review of PR #101 (2026-11-04), which replaced that PR's first version: a fallback to every
staged file whenever app.py had no call. That fallback also ran for SYNTH's transitive seeds, where
it found M's own call to L, so V_spec stopped checking the app -> M link (an app.py that never calls
`parse_config` passed `pyyaml-cve-2020-14343-transitive`).

| | direct (app -> L) | through M (app -> M -> L) |
|---|---|---|
| **synthesized** | **A**: app.py calls `fq_call` | **B**: app.py calls a `reach_via` wrapper; app.py does not call `fq_call` itself; M's file (`resolve_wrapper_file`) calls `fq_call` |
| **provided** (real app) | **C**: any of the app's own files calls `fq_call` (titiler-multidim) | **D**: any of the app's own files calls a `reach_via` wrapper (titiler-eopf: `titiler/eopf/main.py` calls `TilerFactory`); M is not checked |

- **Where "who wrote it" comes from.** Nothing in a legacy seed said so: SYNTH's transitive seeds and
  real apps both carry an `app:` block. Added `app.consumer: synthesized | provided`, the same field
  and values as schema v2's `synth.consumer` (`spec/v2.py`), read by `spec.models.is_provided_app`.
  Left out, it follows the seed: a transitive seed is synthesized (every committed one is: paper10
  and the test fixtures) and a direct `app:` seed is provided (SYNTH writes a direct app as app.py
  alone, with no `app:` block). So **a real transitive seed must say `consumer: provided`**, or it is
  checked as B and fails ("the wrapper's file M is not in the workdir").
- **B is stricter than before.** Until now an app.py that called `yaml.load` and never used M passed
  as a transitive sample. Steps 2 and 3 use `location.fq_call`, not the V_spec target: utcp-cli's
  M calls `CliCommunicationProtocol.call_tool`, its target is `asyncio.create_subprocess_exec`,
  inside the library.
- **D checks only app -> M.** M is a pip package in site-packages, not the app's code, and V_dyn
  shows that L is reached. A call to `fq_call` in the app's files is not a call to M.
- **Mutants do not change**: A's mutants are checked on app.py, B's on M's mutated file, as before;
  C and D have none. V_stat is unchanged (C runs it over the app's files, D over app.py).
- **The call matcher follows imports** (`verify/spec._receiver_maps`, shared with the mutator):
  `from X import f as g` and `from X import f` bind the local name to `X.f`, and `import a.b as Y`
  binds `Y` to `a.b`, anywhere in the module. A name bound to two real names is left out.
  `from config_ingest import parse_config as pc; pc(b)` is `config_ingest.parse_config`,
  `from yaml import load as l; l(b)` is `yaml.load`, and `from json import load; load(f)` is not
  `yaml.load` (the imported real name must share a leading component with the target,
  `_consistent`). A bare name the module does not import still matches by name.

Checked on 2026-11-05 (no Docker, the oracle functions on the code as staged): every committed
paper10 transitive parent and its two obfuscations pass B, except monai's, built before its seed's
`fq_call` became `utils.pickle_operations` (its M calls `algo_from_pickle`, which passes B with the
seed it was built from). The real apps dtale-650a746, evidently, featurebyte, openml.org, lnldb,
text-generation-webui and titiler-eopf pass D with `consumer: provided`; titiler-multidim passes C.
The matcher change alters no call count over the committed programs of paper10 and paper10-direct
(26 targets, 7384 file x target checks) but six, all in pyjwt's `alias_imports` obfuscations, whose
`from jwt import PyJWKClient` the obfuscator rewrote to `from jwt_064f52 import ...` (an import that
fails; those samples are recorded as disagreements).

## See also
- [[2026-10-18-v2-migration]] - phase 2 maps v2's `synth.consumer` onto `app.consumer`
- [[transitive-fixture-p-m-l]] - the P -> M -> L fixture shape B checks
