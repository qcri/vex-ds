---
title: V_spec checks an affected parent by case (who wrote the app, direct or through M)
type: decision
status: draft
sources: [../../src/vexds/verify/gate.py, ../../src/vexds/verify/spec.py, ../../src/vexds/spec/models.py, ../../src/vexds/spec/v2.py, ../../tests/unit/test_staged_app_verify.py, ../../tests/unit/test_transitive.py, ../../handoff/2026-11-05-transitive-m-as-dependency.md]
updated: 2026-11-07
updated_by: claude
---

V_spec's check of an affected parent depends on whether the library L is reached through a
wrapper M and, for a direct seed, on who wrote the app (SYNTH, or a real project staged as is).
Asked for by Jawed in the review of PR #101 (2026-11-04), which replaced that PR's first version: a
fallback to every staged file whenever app.py had no call. That fallback also ran for SYNTH's
transitive seeds, where it found M's own call to L, so V_spec stopped checking the app -> M link (an
app.py that never calls `parse_config` passed `pyyaml-cve-2020-14343-transitive`).

| | direct (app -> L) | through M (app -> M -> L) |
|---|---|---|
| **synthesized** | **A**: app.py calls `fq_call` | **T**: the app's own files, M left out, call a `reach_via` wrapper and never `fq_call` |
| **provided** (real app) | **C**: any of the app's own files calls `fq_call` (titiler-multidim) | **T**, the same check (titiler-eopf: `titiler/eopf/main.py` calls `TilerFactory`) |

- **One transitive check (2026-11-07).** The first version of this page had two: B for SYNTH's apps
  (app.py calls the wrapper and not `fq_call`, and M's file calls `fq_call`) and D for real apps
  (any app file calls the wrapper). They are merged because M is a dependency, not the product,
  whoever wrote the app: the plan in `handoff/2026-11-05-transitive-m-as-dependency.md` packages
  SYNTH's M and installs it in site-packages, as a real app's M already is. So:
  - **M is not checked.** V_dyn shows that L is reached. B's check on M's file failed when M
    called L from a second file (`__init__` imports `loader.parse_config`, `loader.py` calls
    `yaml.load`), and failed monai's committed parent, built before its seed's `fq_call` changed.
  - **M's files are not the app's.** `verify/spec.wrapper_package` finds M in the workdir: the
    deepest folder or module on the first wrapper's dotted path that defines its last part
    (`config_ingest/` for `config_ingest.parse_config`). A real app's M is in site-packages, so
    there is none: titiler-eopf's `titiler/` holds the app's own `titiler/eopf/` and no
    `TilerFactory`, and stays the app's. A copy of M next to a real app is M.
  - **"Never `fq_call`" now holds for real apps too**, as Jawed's review asked for D. An app that
    calls L itself is direct, or half direct, not transitive.
- **Where "who wrote it" comes from.** Nothing in a legacy seed said so: SYNTH's transitive seeds and
  real apps both carry an `app:` block. Added `app.consumer: synthesized | provided`, the same field
  and values as schema v2's `synth.consumer` (`spec/v2.py`), read by `spec.models.is_provided_app`.
  Left out, it follows the seed: a transitive seed is synthesized and a direct `app:` seed is
  provided. With one transitive check, V_spec reads it only to tell A from C. The build still
  routes on `--synthesize`; reading `consumer` there too is a follow-up.
- `fq_call` is the seed's `location.fq_call`, not the V_spec target: utcp-cli's M calls
  `CliCommunicationProtocol.call_tool`, its target is `asyncio.create_subprocess_exec`, inside the
  library.
- **Mutants do not change**: A's mutants are checked on app.py, a SYNTH transitive seed's on M's
  mutated file (until the plan moves the mutation to the app's call to M); C and real transitive
  apps have none. V_stat is unchanged (C runs it over the app's files, T over app.py).
- **The call matcher follows imports** (`verify/spec._receiver_maps`, shared with the mutator):
  `from X import f as g` and `from X import f` bind the local name to `X.f`, and `import a.b as Y`
  binds `Y` to `a.b`, anywhere in the module. A name bound to two real names is left out.
  `from config_ingest import parse_config as pc; pc(b)` is `config_ingest.parse_config`,
  `from yaml import load as l; l(b)` is `yaml.load`, and `from json import load; load(f)` is not
  `yaml.load` (the imported real name must share a leading component with the target,
  `_consistent`). A function or class the module defines itself (not a method) binds its name to
  `<local>.<name>`, so an app's own `def load(path)` is not `yaml.load` (2026-11-07: it made T, and
  B before it, reject such an app as calling L itself). A bare name the module neither imports nor
  defines (a star import) still matches by name.

Checked on 2026-11-05 (no Docker, the oracle functions on the code as staged): the real apps
dtale-650a746, evidently, featurebyte, openml.org, lnldb, text-generation-webui and titiler-eopf
passed D with `consumer: provided`; titiler-multidim passes C. The matcher's import following
alters no call count over the committed programs of paper10 and paper10-direct (26 targets, 7384
file x target checks) but six, all in pyjwt's `alias_imports` obfuscations, whose
`from jwt import PyJWKClient` the obfuscator rewrote to `from jwt_064f52 import ...` (an import that
fails; those samples are recorded as disagreements).

Checked on 2026-11-07, same way: all 24 committed paper10 transitive parents and obfuscations (8
seeds) pass T, monai's included. The local-definition rule alters no call count over the committed
programs (6440 file x target checks, every seed's targets over every file). The real apps were not
re-run against T's "never `fq_call`".

## See also
- [[2026-10-18-v2-migration]] - phase 2 maps v2's `synth.consumer` onto `app.consumer`
- [[transitive-fixture-p-m-l]] - the P -> M -> L fixture shape T checks
