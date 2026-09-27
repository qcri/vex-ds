# Handoff — full-closure sandbox: install a real app's dependency tree, not one purl

## Why this task exists (this is the prerequisite for everything transitive)
Today a sandbox installs **exactly one** pinned library. Host backend
[sandbox.py:212-213](../pipeline/vexds/sandbox.py#L212):

```python
pinned = f"{pkg}=={version}"
reqs = [pinned, "coverage>=7.4", *(extra_reqs or [])]
```

Docker backend, identical shape,
[dockersandbox.py:137-144](../pipeline/vexds/dockersandbox.py#L137):

```python
reqs = [f"{pkg}=={version}", "coverage>=7.4", *(extra_reqs or [])]
dockerfile = f"FROM {base}\nWORKDIR /app\nRUN pip install ... {req_str}\n"
```

That is fine for a seed's single-file `app.py` that imports `L` **directly**, but a
real transitive app (`P → M → L`) enters through `M`, and `M` is not installed. It
crashes on line 1 (proved in
[FINDINGS-transitive-real-apps.md](FINDINGS-transitive-real-apps.md)):

```
$ uv pip install "banks==2.4.1" "coverage>=7.4"        # what the sandbox builds
$ ./python apps/llamaindex/app.py
ModuleNotFoundError: No module named 'llama_index'      # dies before binding its port
```

So **no transitive sample can run at all** until the sandbox installs `P`'s whole
closure. This handoff is the blocker under the other transitive work: the
transitive V_stat/V_spec ([HANDOFF-vstat-vspec-transitive.md](HANDOFF-vstat-vspec-transitive.md)),
the transitive CLI tests ([HANDOFF-vdyn-cli-entrypoints.md](HANDOFF-vdyn-cli-entrypoints.md)),
the version-bump `fixed` mutation, and the inline-mitigation justification
([HANDOFF-inline-mitigation-transitive.md](HANDOFF-inline-mitigation-transitive.md))
all depend on it. Build this first.

## Scope
Extend the sandbox builder (both backends) to stand up a **pinned dependency
closure** for a real app, plus any **native system tools** it needs, while keeping:
- the existing single-purl path **byte-identical** for the 7 faithful 1=2 seeds, and
- the per-CVE image/venv **caching** model (keyed so the same closure is reused
  across a seed's candidates).

Out of scope (name, don't build): resolving the lockfile yourself (take it
pre-resolved); network-isolated builds; multi-arch images.

## How the sandbox works today (what you're extending)
- [sandbox.py:185 `ensure_venv`](../pipeline/vexds/sandbox.py#L185) — builds/caches a
  venv, keyed by `_venv_dir_for(purl, version, pyver)`
  ([sandbox.py:118](../pipeline/vexds/sandbox.py#L118)); installs `reqs`; writes a
  `.ready` sentinel.
- [sandbox.py:222 `open_sandbox`](../pipeline/vexds/sandbox.py#L222) → `Sandbox`
  ([sandbox.py](../pipeline/vexds/sandbox.py#L34)) with `venv_dir` (persistent) +
  `workdir` (ephemeral); `popen_python` runs `sandbox.python app`.
- [dockersandbox.py:116 `ensure_cve_image`](../pipeline/vexds/dockersandbox.py#L116)
  — the container analog: `FROM <base-pyX.Y>` + one `RUN pip install`. Base image
  is `vexds-harness:base-py3.11`
  ([docker/harness.Dockerfile](../docker/harness.Dockerfile)).
- Seed provides the library via [`models.Library`](../pipeline/vexds/models.py#L56)
  (`purl`, `version`, `python_version`, `extra_reqs`). `extra_reqs` is the *only*
  existing hook for extra packages — it's a stopgap, not a lockfile.

Key property to preserve: V_dyn's `library_function_reached` is measured over
**whole-process coverage** ([verify.py:759](../pipeline/vexds/verify.py#L759)), so
once the closure is installed and the app runs, `L` executing via `M` already
registers — no verifier change needed for reach. The sandbox is the only missing
piece for *running*.

## What to add (design)

### 1. An app-closure descriptor on the seed/app
Add a way to declare a real app instead of (or alongside) a single purl. Suggested
additive shape:

```yaml
app:                             # NEW: present => transitive/real-app mode
  source: "apps/llamaindex/"     # the app's files (app.py + any package)
  entrypoint: "python app.py"    # reuse SynthSpec.expected_entrypoint semantics
  lockfile: "apps/llamaindex/requirements.lock"   # FULLY pinned P closure
  library_pin: "banks==2.4.1"    # override L within M's allowed range (the CVE'd pin)
  system_deps: ["iverilog"]      # NEW: native, non-pip tools (apt/dnf names)
```

- `lockfile` is **pre-resolved and fully pinned** (every package == a version) — the
  builder installs it verbatim; it does not run a resolver. This makes builds
  reproducible and is the honest analog of a real deployment's lockfile.
- `library_pin` forces `L` to the vulnerable version **inside `M`'s declared range**
  (banks 2.4.1 ∈ llama-index's `<3,>=2.3.0`). For the **version-bump mutation** this
  is simply flipped to the patched pin (`banks==2.4.5`) — same machinery, second
  cache entry. So this field is also what makes the `fixed` mutation buildable.
- `system_deps` drives an apt/dnf layer (Docker) / a documented host prereq check
  (host backend) — App 3 (`veriloggen`) dies without `iverilog`.

Single-purl seeds set none of this and hit the **unchanged** path.

### 2. Install the closure (both backends)
- **Docker (preferred, do this one well):** extend the per-CVE Dockerfile:
  `FROM <base>` → `apt-get install -y <system_deps>` → `COPY lockfile` →
  `RUN pip install --no-cache-dir -r lockfile` (which includes the `library_pin`)
  → `COPY app.source`. Keep coverage in the install set.
- **Host:** `ensure_venv` installs `-r lockfile` + coverage instead of the single
  pinned purl; `system_deps` become a documented preflight (fail loudly with the
  missing-tool name, as the `iverilog` crash already does).

### 3. Caching key must include the closure identity
`_venv_dir_for` / `cve_image_tag` currently key on `(purl, version, pyver)`. For a
real app, key on `(app.source, lockfile-hash, library_pin, pyver)` so: (a) the
vulnerable-pin and patched-pin builds are **distinct cache entries** (needed for the
version-bump mutation), and (b) editing the lockfile busts the cache. Do not reuse a
single-purl tag for a closure image.

### 4. Confirm `L` is vulnerable in the *resolved* tree, at build time
After install, assert `library_pin` actually won (a lockfile could pin `M` to a
version whose own constraint excludes it). Emit the resolved version of `L` into the
build log / a `resolved.json`, so the report can show "banks==2.4.1 present in the
built tree," not just "requested." This is acceptance criterion evidence, not a
nicety.

## Acceptance criteria
1. The 3 FINDINGS apps **install and run** in the sandbox: `app.py` imports `M`
   successfully and (for the servers) binds its port; `resolved.json` shows `L` at
   the vulnerable pin (banks 2.4.1; ply 3.11).
2. App 3 (`veriloggen`) parses to completion — i.e. `iverilog` is provisioned via
   `system_deps` (no `FileNotFoundError: 'iverilog'`).
3. V_dyn on the banks app reproduces the FINDINGS result **inside the built
   sandbox** (not a hand-assembled venv): `side_effect=True`,
   `library_function_reached=True`, `runnable=True`.
4. The **version-bump** build works: flipping `library_pin` to `banks==2.4.5`
   produces a distinct cached image; V_dyn there shows `side_effect=False`,
   `library_function_reached=True` (the `fixed` mutant, proven end-to-end).
5. **Golden parity:** all 7 faithful 1=2 seeds build byte-identical single-purl
   sandboxes and produce identical verdicts (no `app:` block ⇒ old path).

## Deliverables
1. `models.py` `AppSpec` (`source`, `entrypoint`, `lockfile`, `library_pin`,
   `system_deps`), defaulted/optional so existing seeds validate unchanged.
2. `ensure_venv` + `ensure_cve_image` closure-install paths, with the caching key
   change and the `resolved.json`/build-log emission.
3. Pinned lockfiles for the 3 FINDINGS apps (checked in next to each `app.py`).
4. A `docs/` note showing: the built tree's `resolved.json`, the banks app running
   in-sandbox (vulnerable and patched pins), and the golden-parity diff for the
   1=2 seeds.

## Rules
- Single-purl seeds must be byte-identical; gate all new behaviour on the `app:`
  block and prove parity with a golden diff.
- Lockfiles are pre-resolved and fully pinned — the builder installs, it does not
  resolve. Do not fabricate a lockfile that doesn't actually resolve; generate it
  with a real resolver and commit it.
- Native tools are declared, provisioned in the image, and asserted present — a
  missing `system_dep` must fail loudly with the tool name, never silently.
- Every claim (closure installs, `L` resolved to the vulnerable pin, app runs,
  iverilog present) needs a shown command/output.
