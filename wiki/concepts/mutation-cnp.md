---
title: CNP mutation (component_not_present): declared, but not installed
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../handoff/2026-10-12-mutation-transforms.md, ../../datasets/paper10-direct/banks-cve-2026-44209/synth/code/app.py]
updated: 2026-10-22
updated_by: claude
---

**Question:** is the package installed at all? The CNP mutant keeps the library **declared** in the
manifest and the lockfile but **absent from the image**, and the app guards its import so it still
runs. A scanner that builds its SBOM from the manifest flags the CVE; the right VEX answer is
`component_not_present` because the deployed environment does not contain it. Part of [[mutations]].

## Why the manifest keeps the library (decided 2026-10-12, Jawed)
If the library left both the manifest and the image, a manifest-based SBOM would never list it, no
vulnerability would be raised and no VEX statement would be needed: the sample would test nothing.
Keeping it declared reproduces the case the definition names ("the scanner matched a stale SBOM"):
declared but not deployed. An SBOM taken from the image (e.g. syft on the container) correctly does
not list it; the tool under test has to look at what is installed.

## The transformation
1. **Manifest and lock: unchanged.** (Today's code drops the line: `drop_from_manifest`,
   `build/mutate.py:909`. That call goes.)
2. **Image:** the per-CVE image plus one layer, `RUN pip uninstall -y <library>`, then `pip check` to
   make sure nothing else installed needed it.
3. **App:** the import is guarded and every line using the library runs only when it is present
   (today's `_GuardOptionalImport` and `_GuardCallsOnAbsence`, `build/mutate.py:765-905`), with an
   `else` so the route still answers.

```python
# requirements.txt and requirements.lock: banks==2.4.1 stays
# image: FROM <per-CVE image>  +  RUN pip uninstall -y banks && pip check
try:
    from banks import Prompt
except ImportError:
    Prompt = None
...
if Prompt is not None:
    rendered = Prompt(body).text()
else:
    rendered = "templating unavailable"     # the route still answers
```

## Evidence the verifier checks
- the manifest declares the library (it must, or the sample is meaningless);
- inside the mutant's container, `importlib.util.find_spec("<import name>") is None`;
- a benign request gets a normal answer; the PoC has no effect.

## Paper seeds
All 10 libraries are third-party, so the form applies, except **utcp-cli as seeded**: its app never
calls the library (it builds its own bash command), so uninstalling it changes nothing; fix the parent
first (#34). Today no paper sample is CNP: the image half did not exist, so the guarded import always
succeeded and the check passed for the wrong reason (#11).

**Transitive seeds** (P -> M -> L): uninstalling L makes M's own `import L` fail, so the guard goes
around P's import of M, not around a call to L.

## Built (2026-10-14): `uninstall_from_image`
- **Two Python environments in every image** (Jawed): the pipeline and its analysers in
  `/opt/vexds-venv`, the app and its library in the system Python. Uninstalling the library never
  touches the oracle, even for PyYAML, which vexds itself needs.
- **Transformer** `_apply_uninstall_from_image` (`build/mutate.py`): guards the import and each line
  using it; on the absent path ~~the names those lines bind get the dead guard's `_UNSET = object()`
  sentinel (Jawed), so the route still answers~~ **since 2026-10-21 the guard's `else:` raises the
  feature-off error, `raise NotImplementedError("feature disabled")`, decided by `feature_off_reached`
  and `feature_off_handled` next to `component_absent` ([[2026-10-21-feature-off-expected-error]]); a
  call at module level is refused. Every line that uses the guarded import is guarded, not only the sink's (2026-10-21: `p = Prompt(body)` before `p.text()` otherwise called the absent library as `None`).** The manifest is NOT rewritten; the mutation is refused
  when it does not declare the library. `MutationResult.uninstall` / `component_import` name the change.
- **The manifest** a direct seed is verified with is the `requirements.txt` every direct program is
  shown with (`progstore.build_manifest` = `program_requirements`: the seed's pin); a transitive seed's
  is its lock (Jawed: option (b); tools already got that file from `nat inputs` and replay).
- **Image** `sandbox/docker.py` `ensure_uninstalled_image`: `FROM <seed image>` + `pip uninstall -y
  <dist> && pip check`; the mutant and its obfuscations are verified in it (`build/run.py`,
  `vexds run`); a failed build skips the mutant with the reason. Replay adds the same line for a
  component_not_present program.
- **Evidence**: the runner records `component_installed` (find_spec of the seed's import name) in the
  benign run; probe `component_absent`, decisive (liveness) for CNP mutants, recorded otherwise.
  V_spec now requires the manifest to STILL declare the library.
- Tests: unit (`test_imae_cnp_mutations.py`, `test_fixed_run.py`, `test_benign_run.py`) and a Docker
  test on PyYAML (`test_a_cnp_mutant_is_admitted_in_an_image_without_the_library`).

## Fixed after Cathrine's #57 review (2026-10-22)
- **Every import from the uninstalled package is guarded**, not only the sink's module: the image
  uninstalls the whole top-level package, so `from utcp_cli.cli_call_template import ...` (utcp-cli
  with the #56 recipe) made the mutant fail at startup. Imports of other packages (`utcp`) are kept.
- **A use in a compound statement's header** (`except yaml.YAMLError:`, `for x in Prompt(...)`,
  an `if` test, a `with` item) guards the whole statement; at module level, or in a decorator,
  default or class base that runs at startup, the mutation is refused.
- **No use left outside a guard:** a check on the mutant refuses it when any call of the sink or
  use of the package is still unguarded.

## To do
- [ ] Transitive variant: today the guard goes into the wrapper M (`apply_mutation_transitive`), around
      M's import of L, which keeps P running; check against a real closure.
- [ ] Not Docker-run on the paper seeds yet (utcp-cli as seeded never calls the library, #34).

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcnp]] - the other justification that changes the image instead of the app
