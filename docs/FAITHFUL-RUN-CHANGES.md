# faithful-verifiers run — component fixes (systematic-error changes)

Branch `jkhelif/faithful-1eq2`. Changes made to run RQ1 faithfully on 10 new 1=2
CVEs **in the Docker sandbox** (`VEXDS_SANDBOX=docker`). Each was a *systematic*
component problem foreseen before the run, fixed rather than aborted (per the
run directive). All are additive / regression-checked.

## 1. V_spec matcher — instance-method support (`verify.py::_all_location_calls`)

**Problem.** The matcher previously matched only `module.func(...)`, bare
`func(...)`, and `Class.method(...)` **on the class name** (classmethod form). It
did NOT match an INSTANCE-method call on a constructed object — e.g.
`Prompt(body).text()` or `SevenZipFile(f).extractall(d)`. Half the new seeds
(banks, giskard-agents, ai-prompter, semantic-kernel, py7zr) call a public
instance API, so V_spec would have dissented on every affected sample.

**Change.** For a two-part `Head.attr` target, also match:
- `Head(...).attr(...)` — instance method on a fresh object (receiver is a Call
  to `Name(Head)`);
- `v.attr(...)` where a prior `v = Head(...)` assignment exists (a tree-wide
  constructor-var pre-scan maps `v -> Head`, analogous to the existing
  import-alias pre-scan).

Gated on the receiver resolving to `Head`, so a plain `foo.attr(...)` on an
unrelated receiver is still NOT matched (verified: `response.text()` → 0 for
target `Prompt.text`). Module-fn / classmethod / aliased / bare-builtin matching
is byte-unchanged (regression self-test: `yaml.load`, `y.load`,
`LabelModel.load`, `exec` all still match).

## 2. V_stat semgrep matcher — instance pattern (`verify.py::_sink_pattern_block`)

**Problem.** Same gap for the semgrep V_stat engine: `Prompt.text(...)` and bare
`text(...)` do not match `Prompt(body).text()`.

**Change.** When the sink head is a class (capitalized `Head.attr`), also emit
the pattern `$X.<attr>(...)`, so an instance-method call is detected. NOT added
for module sinks (`yaml.load` head is lowercase), so their patterns are
unchanged (`yaml.load(...)`, `load(...)`).

## 3. Docker base image — semgrep in the 3.14 base

**Problem.** `vexds-harness:base-py3.11` already carries `semgrep==1.161.0`, but
`vexds-harness:base-py3.14` was built BEFORE semgrep was added to
`harness.Dockerfile`, so it was MISSING semgrep. Any 3.14 seed run under
`VEXDS_SANDBOX=docker` with `v_stat.engine=semgrep` would fail V_stat in-container.

**Change.** Rebuilt `vexds-harness:base-py3.14` from the current
`harness.Dockerfile` (which pins `semgrep==1.161.0`). Both bases now carry it.

## 4. Confirmed (no change) — library_reach passes into the container

`run_harness.py` reconstructs the seed via `Seed.model_validate_json(seed.json)`
and `db.py` writes `seed.model_dump_json()`, a FULL dump — so the new
`v_dyn.library_reach_file/library_reach_function/require_library_reach` fields
are carried into the container and honored by the in-container `v_dyn`. No change
needed.

## Escalation path (if semgrep still fails too much)
If the semgrep presence V_stat proves insufficient across seeds, the fallback is
the CodeQL reachability engine (`v_stat.engine=codeql`, `_v_stat_codeql`). CodeQL
is NOT installed on the host or in the harness image yet; enabling it means
adding the CodeQL CLI + `RelabelTaint.ql`'s `Class.method` resolution to the base
image. Deferred until the semgrep run shows it is needed.

## 5. V_dyn trace was lost for server apps — `require_library_reach` was broken

**Problem (found during the run).** The coverage runner wrote its trace (which
carries `location_reached` + `library_file_reached` + `library_function_reached`)
only *after* `runpy.run_path(app)` returned. A synthesized app that calls
`serve_forever()` never returns; V_dyn kills it — so the trace was **never
written**, and `library_function_reached` defaulted to False even when the
exploit fired and the CVE'd library function genuinely ran. Net effect:
`require_library_reach` **false-rejected genuinely faithful samples** (banks; and
terminal-controller on the host path).

**Change.** The runner now writes the trace from an idempotent `_emit()` called
BOTH from the normal `finally` AND from a `SIGTERM` handler (`_on_sigterm ->
_emit(); os._exit(0)`). V_dyn's teardown sends SIGTERM (with a grace window)
before SIGKILL, so a killed `serve_forever` app still emits its coverage trace.
Verified: after the fix, a faithful terminal-controller app gives
`library_function_reached=True` and admits; a mirror gives False and is rejected.

## 6. Discrimination result — is the new machinery actually helping? (sincere)

Host experiment (current code), terminal-controller, faithful vs a hand-written
mirror (re-implements `subprocess` in app.py, never calls the library):

| app | V_spec | V_stat(semgrep) | side_effect | lib_reached | NEW verdict | OLD (side_effect-only) |
|-----|--------|-----------------|-------------|-------------|-------------|------------------------|
| faithful | ✅ | ✅ | ✅ | ✅ | **ADMIT** | ADMIT |
| mirror   | ❌0 | ❌0 | ✅ | ❌ | **REJECT** | **ADMIT** |

Conclusions:
- **Old verifier (side_effect only) is insufficient** — it ADMITS the mirror. (All
  10 original seeds were such mirrors, admitted by the old verifier.)
- **Faithful `c.loc` -> V_spec presence is the decisive, reliable win** — one call
  vs zero flips the mirror ADMIT->REJECT. The workhorse.
- **`require_library_reach` is a real but overlapping dynamic backstop** (now that
  the trace bug is fixed); its unique value is catching a *statically-present but
  never-executed* (dead-code) library call, which V_spec cannot.
- **semgrep V_stat is near-redundant with V_spec** — same presence signal; its
  only justification is that Bandit cannot see library-API sinks. True independent
  reachability would need CodeQL.

## 7. LESSON: docker images bake `pipeline/` — rebuild after any pipeline change

The harness base images `COPY pipeline` + `pip install -e .`, so a docker run uses
the pipeline SNAPSHOT baked at image-build time, NOT the working tree. Early docker
runs here tested a 10-hour-old `base-py3.11` (pre-dating all faithful-verifiers
work), so they did not exercise the new verifier at all. **After editing anything
under `pipeline/`, rebuild both bases and purge `vexds-cve:*` (they are FROM the
base) before a docker run.**
