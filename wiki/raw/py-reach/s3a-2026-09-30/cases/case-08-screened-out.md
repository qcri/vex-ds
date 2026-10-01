# Case 08 — cohorts screened out, and why

Each of these passed criteria 1–3 (CWE maps, app uses the library, a bump commit exists)
and failed criterion 4. They are recorded because the *failure* is the useful result: it is
what distinguishes a real `affected` sample from a Dependabot pin.

## aiohttp CVE-2024-23334 (CWE-22) — path traversal in static routes

| App | Pin at pre-bump ref | `add_static`? |
|---|---|---|
| `neondatabase/neon` (23158★) | `aiohttp = "3.9.0"` ✔ vulnerable | none outside tests |
| `nteract/papermill` (6488★) | `aiohttp==3.9.0` ✔ vulnerable | none outside tests |
| `intel/ipex-llm`, `intel/BigDL`, `rgbkrk/genai` | no pin found | none |

All use aiohttp as an HTTP **client**; the CVE is in the **server's** static-file route
(`add_static(..., follow_symlinks=True)`). Clean `vulnerable_code_not_present`.

Separately, CWE-22 has no V_dyn witness: a traversal *read* creates no file and trips no
SSRF canary, so `VDynSpec.witness` has no fitting value even if an app did reach it.

## transformers CVE-2024-11392 (CWE-502)

Seven apps bumped to 4.48.0. The vulnerability is deserialization in the **MobileViTV2**
config path; the apps call `from_pretrained` on Whisper, AutoencoderTiny, etc. Generic
`from_pretrained` is not the sink. Not reachable.

## setuptools CVE-2024-6345 (CWE-94)

`python/mypy` (20652★), `element-hq/synapse`, `unfoldadmin/django-unfold`, `XKNX/xknx`.
The sink is `setuptools.package_index` downloading from an untrusted index URL — a *build*
path, not an application path. None of these run `easy_install` against attacker-chosen
indexes at runtime.

## jinja2 CVE-2024-22195 (CWE-79) — 11 apps

`mozilla-firefox/firefox`, `mozilla/gecko-dev`, `open-quantum-safe/liboqs`, `kayak/pypika`,
`PiSCSI/piscsi`, `pydicom/pynetdicom` and others. Same shape as Case 02: the sink is the
`xmlattr` filter and nobody calls it. Also witness-less (XSS).

## PyYAML CVE-2020-14343 (CWE-20/502)

| App | Pin | `yaml.full_load` / `yaml.load` |
|---|---|---|
| `josharsh/100LinesOfCode` (845★) | none | `yaml.load(open(...), Loader=yaml.FullLoader)` — but the repo is a code-sample collection, not an application |
| `sysprog21/rv32emu` (593★) | none | none outside tests |
| `diogo-fernan/malsub` (366★) | `PyYAML==5.1` ✔ | none outside tests |

No repo combines a vulnerable pin *and* a live `full_load` call.

## ray CVE-2023-6019 (CWE-78)

`AI4Finance-Foundation/FinRL` (16499★) pins `ray[default]`/`ray[tune]` unversioned;
`borgwang/tinynn` calls `ray.init()` only in `examples/`. The CVE is in the **dashboard
agent's** `/log_proxy` endpoint — reachable only with the dashboard running and exposed.
Not established for either.

## keras CVE-2025-49655 (CWE-502) — marginal, not rejected outright

`Trusted-AI/adversarial-robustness-toolbox` (6249★) pins `keras==3.11.2`, which **is**
inside the vulnerable range `>=3.11.0,<3.11.3`. But `load_model` appears only under
`examples/`; ART's own `art/` package reaches `load_model` through *deepspeech_pytorch*
and TensorFlow paths, not the Keras one. ART is also a library rather than an application.

Worth a second look if a sixth case is needed — it is the only near-miss with an exact
in-range pin.

## langchain CVE-2023-34540 / langchain-community CVE-2024-46946

Zero qualifying bumps for the former. For the latter, the advisory names
**`langchain-experimental`**, not `langchain-community`, so the three hits
(`microsoft/WhatTheHack` and two AWS/academic samples) were matched against the wrong
package name and are discarded.

## GitPython CVE-2023-40267 (CWE-78) — the cohort that is *not* Cases 04–06

The same library, a different CVE (argument injection via `--upload-pack`), and a
different set of apps. None of them reaches the sink:

| App | ★ | GitPython role | `clone_from`? |
|---|---:|---|---|
| `matrix-org/synapse` / `element-hq/synapse` | 12099 / 4665 | dev tooling (`GitPython = ">=3.1.20"`) | none outside tests |
| `aws-powertools/powertools-lambda-python` | 3289 | docs tooling (`GitPython = ">=1.0.1"`, via mkdocs git plugins) | none |
| `mosaicml/streaming` | 1563 | `GitPython==3.1.31` in `setup.py` | none outside tests |
| `facebookresearch/Mephisto` | 310 | transitive (`GitPython-3.1.30` in `poetry.lock`) | none |
| `awslabs/aws-config-rdk`, `mozilla/bigquery-etl` | 480 / 340 | no direct pin found | none |

Worth stating plainly, because it is the same library as the three best candidates:
**GitPython being present says nothing.** kapitan, supervisor and nautobot qualify because
they call `clone_from` on a URL a user supplies; these seven merely have GitPython installed.

## joblib CVE-2022-21797 (CWE-94) — `Parallel(pre_dispatch=…)` eval

| App | ★ | Where the bump lands | `pre_dispatch`? |
|---|---:|---|---|
| `microsoft/semantic-kernel` | 28614 | `/samples/apps/hugging-face-http-server/requirements.txt` | none |
| `josharsh/100LinesOfCode` | 845 | `/OCR_To_Google_Question_Papers/requirements.txt` | none |

Both bumps are inside a **sample sub-project**, not the application's own dependency set,
and neither repository passes `pre_dispatch` to `joblib.Parallel` anywhere. A bump landing in
`samples/` is a useful negative signal in its own right: the scanner sees a repo-level commit,
but the vulnerable pin belongs to a demo that is not the application under test.

## PyYAML CVE-2017-18342 (CWE-502) — `yaml.load` with the default Loader

One qualifying app, `alteryx/predict-customer-churn` (427★) — a tutorial/notebook repository
rather than a deployed application. Not pursued.

## cookiecutter CVE-2022-24065 (CWE-78) — fails on the *mechanism*, not just the sink

This one looked like the ideal shape (the sink is why the library exists) and still failed —
worth recording because the reason is precise.

The advisory: *"When calling the cookiecutter function from Python code with the **checkout**
parameter, it is passed to the **hg** checkout command in a way that additional flags can be
set."* So the vulnerable path needs **(a)** a call that passes `checkout=`, and **(b)** a
**Mercurial** repo URL.

| App | ★ | Pin | Call site | Why it fails |
|---|---:|---|---|---|
| `kivy/kivy-ios` | 856 | `cookiecutter==1.7.2` ✔ | `toolchain.py:1462` `cookiecutter(template_dir, no_input=True, extra_context=context)` | `template_dir = join(curdir, "tools", "templates")` — a **local path**, so `vcs.clone` is never entered; no `checkout=` |
| `fastapi-mvc/fastapi-mvc` | 803 | `cookiecutter = "~1.7.3"` ✔ | `generators/project/project.py:185` | `self.template = os.path.abspath(...)` — local path again; no `checkout=` |
| `lacion/cookiecutter-golang` | 736 | `cookiecutter==1.5.0` ✔ | none | it *is* a template, not a caller |

All three carry a vulnerable pin. None can reach the vulnerable branch. This is the
sharpest example in the set of why criterion 4 has to be checked against the CVE's actual
mechanism and not merely against "does the app call this library".

## jinja2 CVE-2025-27516 — fails criterion 1

Nine apps qualified on criteria 2–3 (`luau-lang/luau`, `pytorch/rl`, `stackql/stackql`,
`cryptoadvance/specter-desktop`, `UDST/urbansim`, `ROCm/rocm-systems`, `ROCm/rocm-libraries`,
`AntonKueltz/fastecdsa`, `terrapower/armi`), but the advisory's CWE is **CWE-1336**
(template-engine injection), which is **not in `cwe_categories.yaml`**.

Mechanically it is the same family as CWE-94 (sandbox escape via `|attr` → arbitrary code
execution, so a `filesystem` witness would work), and the exploit needs the app to render
*attacker-supplied* templates through a `SandboxedEnvironment`. If the category map is ever
extended with CWE-1336, this cohort is worth re-screening — `specter-desktop` first.
Not pursued here, because extending the map is a decision for `wiki/decisions/`, not for a
discovery pass.

## mlflow CVE-2023-6974 (CWE-918) / CVE-2023-6018 (CWE-78) — vulnerable code is mlflow's *server*

`Azure-Samples/azure-search-power-skills` (327★), `microsoft/rag-experiment-accelerator`
(312★), `opendp/smartnoise-sdk` (302★).

CWE-918 is one of the two CWEs with a working V_dyn witness (`ssrf_canary`), so this cohort
was checked carefully. It fails on *shape*: the vulnerability lives in the mlflow **tracking
server's** artifact handler, and all three apps use mlflow as a **client** library
(`mlflow.log_metric`, autologging). They never run the vulnerable request handler as part of
their own process, so there is no in-process route for a PoC.

An app that runs `mlflow server` as its own service would qualify — none of these do.
