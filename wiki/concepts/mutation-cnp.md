---
title: CNP mutation (component_not_present): declared, but not installed
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../handoff/2026-10-12-mutation-transforms.md, ../../datasets/paper10-direct/banks-cve-2026-44209/synth/code/app.py]
updated: 2026-10-12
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

## To do
- [ ] Per-mutant image: a layer on the per-CVE image (`sandbox/docker.py`, `ensure_cve_image`), cached
      by base image + layer; V_dyn runs the CNP mutant in it (`build/run.py`).
- [ ] Stop calling `drop_from_manifest` for CNP; keep the lock unchanged too.
- [ ] Evidence probe: `find_spec` inside the container; record it in the verdict.
- [ ] The `else` branch in `_GuardCallsOnAbsence` so the route answers (check what it does today).
- [ ] Transitive variant: guard P's import of M.
- [ ] The import name vs the distribution name (`pyyaml` -> `yaml`, `giskard-agents` -> `giskard.agents`):
      take it from the seed (`location.module`) or v2's `library.import_name`.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcnp]] - the other justification that changes the image instead of the app
