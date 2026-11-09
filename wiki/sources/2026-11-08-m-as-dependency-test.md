---
title: One-seed test, pyyaml with the wrapper M installed as a dependency
type: source
status: draft
sources: [../raw/2026-11-08-m-as-dependency-test/README.md, ../raw/2026-11-08-m-as-dependency-test/programs.json, ../raw/2026-11-08-m-as-dependency-test/metrics.json, ../raw/2026-11-08-m-as-dependency-test/sbom/, ../../handoff/2026-11-05-transitive-m-as-dependency.md]
updated: 2026-11-08
updated_by: claude
---

The plan of `handoff/2026-11-05-transitive-m-as-dependency.md` (issue #106) works on the pyyaml
seed. M (`config-ingest` 1.0, requiring pyyaml 5.3.1) is installed in site-packages, not next to
app.py. The parent and every mutant but CNP are admitted with all three verifiers agreeing, each
mutant changes app.py only, and M is byte-identical in every image. The SBOM tools now see
`app → config-ingest → pyyaml`. Branch `claude/transitive-m-dependency`, final run at f1f4cb8.

| program | label | verdict | changed | M in image |
|---|---|---|---|---|
| synth (+ obf rename_locals) | affected | admitted (V_dyn, V_stat, V_spec) | - | = deps/ |
| mut-cnp_uninstall_pyyaml | (component_not_present) | disagreement: V_stat | app.py guards `from config_ingest import parse_config`; image without pyyaml | = deps/ |
| mut-vcnp_remove_yaml_load (+ obf) | not_affected | admitted | none in app.py; `yaml.load` in the image only raises | = deps/ |
| mut-vcniep_dead_guard (+ obf) | not_affected | admitted | `if False:` around `parse_config(raw_body)` | = deps/ |
| mut-vccnbca_constant_arg (+ obf) | not_affected | admitted | `parse_config('name: demo\nitems: [1, 2]\n')`, the wrapper's benign value | = deps/ |

- **CNP** fails V_stat only because this branch predates #103. CodeQL follows the label, and a CNP
  mutant's code path is intact (L is missing from the image, not from the code), so CodeQL alerts.
  #103's V_stat expects the alert for CNP (`verify/stat.py` on `claude/vstat-codeql-pysa`). The control
  run with M next to app.py disagrees the same way.
- **V_dyn** records library reach in `site-packages/yaml/__init__.py:load`, never in
  `site-packages/config_ingest/`.
- **Found and fixed during the test** (each confirmed by a rerun):
  - V_stat: CodeQL lost the path through a symlinked M. Fixed in ff461e5: an installed-from-folder
    package is copied into the source root.
  - The VCNP mutator counted only app.py's calls to `fq_call`. Fixed in f1f4cb8.
  - In code before the run: the VCNP check (708d074) and VCCA's values (ee81a9c, now the wrapper's
    benign argument, provenance `"call": "parse_config"`).
- **SBOM** (Syft 1.54.1, cyclonedx-py 7.5.0):
  - Syft from the source tree (app.py + requirements.txt, pyproject.toml, uv.lock, deps/):
    `pyyaml dependency-of config-ingest dependency-of app`.
  - Syft on the image: `pyyaml 5.3.1 dependency-of config-ingest 1.0`.
  - cyclonedx-py in the image: `config-ingest dependsOn pyyaml`.
  - On 11-05 every tool listed PyYAML at the top level ([[2026-11-05-sbom-transitive-view]]).
  - `requirements.txt` = `config-ingest==1.0`, `Flask==2.2.5`, read from the app's imports.
- **For the VEX-input decision:** the verification image is built on the harness base, so an image
  SBOM also lists our tooling, including a second pyyaml (6.0.3, the pipeline venv's, needed by
  bandit, libcst and vexds), CodeQL and semgrep (`sbom/img.syft.edges.txt`). Replay images use the
  same base. An image given to a VEX tool would need to be built without it.
- Not run: Pysa (#103) on the installed M; the other 9 transitive seeds; Trivy.

## See also
- [[2026-11-05-sbom-transitive-view]] - the SBOM finding this answers
- [[transitive-fixture-p-m-l]] - the P -> M -> L shape
- [[2026-11-05-vspec-cases]] - V_spec's transitive check (#101)
