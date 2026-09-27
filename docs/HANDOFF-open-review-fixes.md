# HANDOFF — open code fixes from the PR #7 review

**Baseline:** branch `jkhelif/vstat-cloc-boundary-templates`, HEAD `59d5a93`.
**Already fixed (in code):** A1 (`4026c71`), A2 (same), A3 + A4 (`59d5a93`).
**This doc:** everything still open, with file:line, the fix, and how to verify.
Verified against HEAD on 2026-07-18. Related: `docs/NOTE-sink-shape-taxonomy-limitation.md`.

Priority order (do top-down): **0 → D → CR-1/CR-2 → B2 → B4 → B3 → B1 → sink-shape**.
Items 0 and D are the highest value-per-effort; B1/B3 are partly claim-scoping and
can instead be handled with a limitations sentence if code time runs out.

---

## 0. META-GATE — regenerate the dataset + recompute kappa (unblocks A1/A2)

A1/A2 are fixed in code but the committed `datasets/rq1_llm_synth_final/` was built
pre-A1 (07-12): its `not_affected` samples still mutate `app.py`'s wrapper alias, so
the shipped numbers do **not** reflect the fixes, and `ply`'s VCNP is still skipped.
Nothing else in the paper's RQ1/RQ2/RQ3 story is trustworthy until this is rerun.

- **Do:** regenerate the 10-seed cohort end-to-end under the Docker+CodeQL oracle
  (`make rq1 …` against the transitive seeds), then rerun the re-labeler and
  `compute_metrics` so `pysa_relabel_metrics.json` (kappa, `kappa_binary_taint_scope`,
  `justification_confusion`) is recomputed. `MODEL_STRATEGY_VERSION` was already
  bumped in `59d5a93`, so stale cached justifications will not be reused.
- **Expect after regen:** `ply` VCNP becomes applicable (mutation now targets M's
  `yacc.yacc(picklefile=...)`), so RQ1 should be a clean 30/30 base mutations
  (10 seeds × 3 justifications) and N rises accordingly. Update the RQ1 prose/table
  and the `eval.tex` skipped-mutation caveat (see paper note) to match.
- **Verify:** `d = 0` (zero oracle disagreements); the archived pyyaml VCNP `app.py`
  no longer contains an un-imported `yaml.safe_load` (A2 gone); ply now has a VCNP row.
- **Blocker to watch:** needs a working Docker + CodeQL environment. In a box without
  the CVE base images the docker-backed tests error on image build — that is
  environment, not code.

---

## D. Reproducibility off the author's machine  (small, do early)

### D-1  Hardcoded absolute path — `experiments/run_rq2.py:51`
`BENCH_POC = Path("/home/user/Documents/VEX/Benchmark-POC")` — no override; blocks
`make rq2/rq3` (live regeneration) on any other machine.
- **Fix:** `BENCH_POC = Path(os.environ.get("VEXDS_BENCH_POC", "…default…"))` and, if
  invoked as a script, accept `--bench-poc`. Fail with a clear message if the path
  is missing rather than deep in an import.
- **Verify:** `VEXDS_BENCH_POC=/tmp/x make rq2` picks up the override; unset falls back.

### D-2  Makefile defaults point at gitignored dirs — `Makefile:37,121,136`
`RQ1_OUT ?= datasets/rq1_run1`, `RELABEL_DATASET ?= datasets/rq1_run2`,
`RQ2_DATASET ?= datasets/rq1_run2` — all `.gitignore`d; bare `make` targets fail.
- **Fix:** repoint the defaults at the canonical `datasets/rq1_llm_synth_final`
  (README already declares it canonical). Keep `?=` so overrides still work.
- **Verify:** a fresh clone runs `make rq2-table` / `make rq1-table` with no overrides.

---

## CR-1. Archive `poc.py` in the program dir  —  `pipeline/vexds/progstore.py:189,245`

`materialize()` writes `app.py`, `poc.txt`, wrapper packages (dirs with
`__init__.py`), `requirements.txt`, seed/harness/Dockerfile — but **not** the
fixture-owned `poc.py`. Many transitive exploits build the payload at runtime, and
the V_dyn path fires `seed.app`'s `poc.py` when present ([verify.py:1254](../pipeline/vexds/verify.py#L1254)).
Generation keeps it (open_sandbox stages the whole app source); `materialize()`
drops it, so `vexds replay` loses the exact exploit script used for admission.
- **Fix:** in `materialize()` (or `_copy_wrapper_packages`), copy the first-party
  non-package runtime files from `seed.app.source` — at minimum `poc.py` — into the
  program dir, excluding lock/build inputs (`requirements.lock`, `requirements.txt`,
  `pyproject.toml`, `gen_payload.py` if not needed). `seed.app.source` is on the
  `AppSpec` ([models.py:114](../pipeline/vexds/models.py#L114)); resolve it the same
  way `_copy_wrapper_packages` resolves the app root.
- **Verify:** materialize a transitive sample; assert `poc.py` is present in the
  program dir and `vexds replay <dir>` reproduces admission byte-for-byte.

## CR-2. Replay installs the full app closure, not one pinned pkg  —  `progstore.py:167`

`build_harness_spec` emits `"requirements": [f"{pkg}=={seed.library.version}"]`, and
the replay `DOCKERFILE` (`progstore.py:114`) installs only that. Correct for a direct
single-library seed; wrong for `seed.app` transitive fixtures, whose runtime is the
full pinned closure in `app.lockfile` plus an optional `library_pin`. Generation uses
`ensure_app_image()` ([dockersandbox.py:213](../pipeline/vexds/dockersandbox.py#L213))
which installs the lockfile; replay builds from `progstore.DOCKERFILE` and misses the
wrapper/app deps → import failure or a different environment than admission ran in.
- **Fix (pick one):**
  (a) when `seed.app is not None`, persist the resolved `app.lockfile` into the program
      dir and have the Dockerfile install it (plus `library_pin` override), mirroring
      `ensure_app_image`'s layer order; or
  (b) make replay reuse `ensure_app_image` directly for transitive programs instead of
      the standalone `DOCKERFILE`.
  (a) keeps programs self-contained (matches the docs claim); (b) is less duplication.
- **Verify:** replay a transitive sample in a clean container; the wrapper imports L,
  the app closure resolves, and the verdict matches the archived one.
- **Note:** if neither is done before submission, soften the "stored programs are
  self-contained replay contexts" claim in `docs/PIPELINE.md` to scope it to direct seeds.

---

## B2. V_stat timeout is fail-crash, not fail-closed  —  `pipeline/vexds/verify.py:732` (also `:582`)

`_v_stat_codeql` / `_v_stat_semgrep` handle a nonzero `returncode` (`ok=False`) but let
`subprocess.TimeoutExpired` from `subprocess.run(..., timeout=600/120)` propagate → out
of `verify()`. Docker-only (`4026c71`) contains this to a single sample's container
instead of aborting the host batch, but within a sample a timeout still crashes rather
than returning a clean negative.
- **Fix:** wrap the `subprocess.run` calls (or the function body) in
  `except subprocess.TimeoutExpired: return VStatResult(ok=False, rule=rule_label,
  issues_for_rule=0, raw={}, detail="codeql/semgrep timed out")`. Mirror the existing
  `ok=False` returns at `:736/:768/:781`.
- **Verify:** a unit test with a tiny timeout (or a monkeypatched `subprocess.run`
  raising `TimeoutExpired`) asserts `verify()` returns a not-ok V_stat, no exception.

## B4. Any `SystemExit` counts as "runnable"  —  `verify.py:1068`

`except SystemExit: _completed[0] = True` accepts **any** exit code, so a `not_affected`
CLI mutant whose mutation breaks argparse and dies via `sys.exit(2)` *after* import is
judged runnable and admitted — defeating the runnability gate for the CLI transport.
- **Fix:** treat only a clean exit as completed:
  `except SystemExit as e: _completed[0] = (e.code in (0, None))`. Decide explicitly
  whether a legitimate non-zero CLI exit should count (document the choice); if some
  seeds exit non-zero on the happy path, gate on "import succeeded + reached main"
  rather than exit code.
- **Verify:** the existing `tests/test_cli_transport.py::test_crashing_cli_mutant_is_non_runnable_and_rejected`
  should now actually exercise this — confirm it fails before the fix and passes after
  (it is currently docker-gated; add a pure-Python unit around the `_completed` logic).

## B3. `library_function_reached` is substring/name matching — and it GATES  —  `verify.py:1030-1042`, gate at `:1395`

For transitive seeds (`require_library_reach: true`) admission is
`ok = side_effect and library_function_reached` ([verify.py:1395](../pipeline/vexds/verify.py#L1395)),
so this is **not** measurement-only on this cohort. `library_function_reached` is decided
by `LIBREACH_FILE_SUB not in fname` (bare substring — `"yaml"` matches `pyyaml`,
`ruamel/yaml`, a local `myyaml.py`) plus a function-name check.
- **Fix:** anchor the file match to a package boundary rather than a bare substring —
  e.g. require `/site-packages/<pkg>/` or match the installed dist's real top-level
  path, not `<sub> in fname`. Keep the app-file exclusion (already excludes `app.py`;
  make sure it also excludes the staged wrapper M so M can't stand in for L).
- **Verify:** a seed whose app has a local `myyaml.py` does not get credited as
  reaching the real `yaml` package; the genuine pyyaml sample still passes.

## B1. Boundary sink matches by method name only  —  `pipeline/vexds/vstat_boundary.py:58`

The query fires on `m.getMethodName() = "{last}"` with taint into **any** positional or
keyword arg, so `yaml.load` also matches `json.load`/`obj.load`, and a benign
`requests.get(safe_url, timeout=user_int)` counts as a path. It was deliberately
broadened to catch a deserialization class the resolved-API query missed. It does not
by itself admit a bogus *affected* (V_dyn backstops), but it inflates the V_stat pass
rate and weakens the reachability claim.
- **Fix (choose):**
  (a) resolve the real `module.member` API node for the sink (as `VstatTaint.ql` does)
      and keep the loose name-only disjunct **only** for the specific deser classes that
      need it, guarded by receiver/module; or
  (b) leave the query as-is and **scope the claim** in the paper: state that V_stat is a
      necessary-not-sufficient boundary check whose precision is intentionally traded for
      recall, backstopped by V_dyn.
- **Verify (if code-fixing):** a fixture with an unrelated `json.load(data)` does not
  trip the boundary sink for a `yaml.load` seed.

---

## Sink-shape robustness  (from `docs/NOTE-sink-shape-taxonomy-limitation.md`)

Optional, low-risk, do-now guard (full refactor is deferred — see the note):

- **Fail-fast on a no-op VCNP swap** — `pipeline/vexds/mutate.py`, end of `_apply_remove`.
  Today a callable-swap whose safe alternative resolves to the sink itself (the `ply`
  shape) reports `rewrites=1` yet changes nothing and is only caught later by V_spec.
  Make it explicit:
  ```python
  new_tree = tree.visit(t)
  if t.rewrites and new_tree.code == source:
      raise ValueError(
          f"vcnp callable-swap is a no-op for {location.fq_call}: the declared safe "
          f"alternative resolves to the same call; this sink is argument-gated and needs "
          f"a shell/keyword-gated shape, not safe_alternatives.")
  return new_tree.code, t.rewrites
  ```
- **Verify:** a synthetic seed with `safe_alternatives == [fq_call]` raises at mutation
  time with this message instead of being silently rejected downstream.

---

## Not code — tracked elsewhere (do not lose)

- **Paper wording:** the `ply` "manifest-removal" sentence in
  `VEX_DS (3)/eval.tex:157-161` and `eval_v2.tex:212-214` (corrected text drafted in
  chat / the sink-shape note); plus the Table 1 φ softening for VCNP and the new
  Limitations paragraph on sink-shape coverage.
- **Paper (reviewer's priority list):** single-shot LLM baseline (n=1 → n=2), RQ2
  overt-construction forward-reference, empirical pre/post-cutoff contamination
  sentence, verify every CVE id / package version / model name.
