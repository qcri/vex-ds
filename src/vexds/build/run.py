#!/usr/bin/env python3
"""RQ1 dataset generator + instrumentation.

Runs the real LLM Synth -> Mut -> Obf pipeline (V-gated) over the seed set,
with the instrumentation the paper's RQ1 needs:

  * Synth RETRY loop (budget B_s), counting retries to the first admitted
    affected sample (paper Algorithm 1 / "Yield and cost" box, p9).
  * per-stage wall-clock timing (Synth call, each V, Mut, Obf).
  * per-call token usage -> $ cost (rate configurable / recorded).
  * admission yields Y_Synth / Y_Mut / Y_Obf and the disagreement stream.

Outputs, under --out (the layout is documented in store/progstore.py):
  <out>/<seed_id>/<store>/<lineage>/  one folder per program, in its store (D, D_obf,
                                   D_rej, refused): synth, mut-<id>, <parent>.obf-<id>,
                                   each with code/ + sample.json; rejected SYNTH
                                   attempts are D_rej/synth.attempt-<n>/
  <out>/<seed_id>/shared/          what the seed's programs share (PoC, lock file)
  <out>/<seed_id>/metrics.json     per-seed instrumentation
  <out>/rq1_metrics.json           aggregate (the numbers that fill Table 5 /
                                   the yield-cost box / abstract N,j,d)
  <out>/vexds.db                   the index over all of the above

This is the LLM-Synth analogue of notebooks/vexds_lab.py (which uses
handcrafted programs). It reuses the same verify/mutate/obfuscate/writer
primitives so the on-disk sample schema is identical.

Usage:
    vexds build --out datasets/rq1_run1
    vexds build --out /tmp/rq1_smoke --limit 1
    vexds build --out d --seeds smolagents-cve-2025-14931,llm-cve-2026-31236
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import statistics
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.store import db as dbmod  # noqa: E402
from vexds.store import progstore  # noqa: E402
from vexds.store import rejection as rejmod  # noqa: E402
from vexds.spec.models import (VexJustification, VexStatus, is_provided_app, is_transitive,  # noqa: E402
                               load_seed, seed_paths)
from vexds.build.mutate import apply_mutation, apply_mutation_files, apply_mutation_transitive  # noqa: E402
from vexds.build.obfuscate import ObfuscationRefused, apply_obfuscator, supported_obfuscators  # noqa: E402
from vexds.build.strip_comments import CommentStripRefused, strip_comments  # noqa: E402
from vexds.sandbox import SEED_LOCK_FILE, open_sandbox  # noqa: E402
from vexds.build.prompt import TARGET_APP, TARGET_POC  # noqa: E402
#: blame() of a verdict whose cause is the seed's own fault (`rejection.seed_cause`): neither
#: target can fix it, so the seed's SYNTH stops (rej_blamed `seed`).
TARGET_SEED = "seed"
from vexds.build import feedback as fb  # noqa: E402
from vexds.build.synth import (SynthResult, TargetProvenance, choose_wrapper_name,  # noqa: E402
                               safe_relpath, synthesize)
from vexds.verify import resolve_wrapper_file, verify  # noqa: E402
from vexds.verify.spec import app_sink_sites, staged_app_files  # noqa: E402
from vexds.verify.dyn import knows_benign_source  # noqa: E402
from vexds.verify.gate import fixed_run, fixed_run_summary, record_fixed_reading  # noqa: E402
from vexds.verify.chain.record import RUN_HARMLESS  # noqa: E402
from vexds.verify.chain.seedchain import CONSUMER_CTOR, chain_problem, seed_chain  # noqa: E402
from vexds.build.writer import fresh_sample_id, make_sample, write_sample  # noqa: E402

log = logging.getLogger("rq1")

# The 10-CVE seed set (Table 4), in run_all.py order.
#
# UPDATED 2026-07-02 (seed_audit/CORRECTIONS.md): the three untemplatable
# outliers were retired to seeds/_retired/ and replaced with same-CWE-class
# single-sink CVEs; the three Tier-2 shell/subprocess seeds were sink-corrected.
#   fastmcp (path traversal)      -> bentoml-cve-2025-54381        (SSRF, CWE-918)
#   apscheduler (__setstate__)    -> docling-core-cve-2026-24009   (yaml.load, CWE-502)
#   guardrails (install-time RCE) -> pandasai-cve-2024-12366       (exec, CWE-94)
# kubectl/mlflow/utcp sinks corrected in place (see each seed's header comment).
# run-4 seed set: the 7 verified-clean seeds. Three run-3 seeds were excluded
# after root-cause analysis (see PAPER_STATUS.md / seed_audit):
#   - utcp-cli   (CWE-78 asyncio.create_subprocess_exec): Bandit fires 0 rules
#                 on the sink -> V_stat can never alert -> affected inadmissible.
#   - bentoml    (CWE-918 httpx client.get / SSRF): same -- no Bandit rule.
#   - pandasai   (CWE-94): does not install (pandasai 2.3.2 build backend needs
#                 pkg_resources, removed in setuptools>=81 on the Py3.14 sandbox).
# docling was RETAINED: fixed to synth Loader=yaml.UnsafeLoader (FullLoader is
# not exploitable on PyYAML 6.x). llm was RETAINED: its run-3 failure was the
# TCPServer TIME_WAIT port race (now fixed in verify.py/sandbox.py), not the
# exec mutation.
def discover_seeds(seeds_dir: Path) -> list[str]:
    """Every seed in a seed directory, by file stem or v2 directory name (the dataset's seed set).

    The framework ships no seeds; a seed set belongs to a dataset spec.
    """
    # a v2 folder by its whole name: `p.stem` would cut `ruamel.yaml-cve-...` at the dot (#81 review)
    return sorted({p.name if p.is_dir() else p.stem for p in seed_paths(seeds_dir)})

# $ per million tokens. Recorded in the output so the rate is transparent and
# the $ figures can be recomputed under a different price. Override with
# --cost-in/--cost-out. Defaults are the list price of claude-opus-4-6, the
# default synth model (Microsoft Foundry bills at the same rate).
DEFAULT_COST_IN = 5.0
DEFAULT_COST_OUT = 25.0


# Where seed YAMLs are looked up by id. A seed set belongs to a dataset spec,
# not to the framework, so this is set per run (--seeds-dir / VEXDS_SEEDS_DIR).
# No default: the framework ships no seeds, so there is no directory to fall back to.
SEEDS_DIR: Path | None = (Path(os.environ["VEXDS_SEEDS_DIR"])
                          if os.environ.get("VEXDS_SEEDS_DIR") else None)


def _seed_path(seed_id: str) -> Path:
    """Resolve a seed id, or a direct path to a seed .yaml or a schema v2 seed
    directory, to what `load_seed` reads (#58 follow-up)."""
    direct = Path(seed_id)
    if direct.suffix in (".yaml", ".yml") and direct.exists():
        return direct
    if direct.is_dir() and (direct / "seed.yaml").is_file():
        return direct
    if SEEDS_DIR is None:
        raise FileNotFoundError(
            f"seed {seed_id!r}: no seeds directory (pass --seeds-dir or set VEXDS_SEEDS_DIR)")
    for name in (seed_id.replace("-", "_"), seed_id):
        if (SEEDS_DIR / f"{name}.yaml").exists():
            return SEEDS_DIR / f"{name}.yaml"
        if (SEEDS_DIR / name / "seed.yaml").is_file():
            return SEEDS_DIR / name
    return SEEDS_DIR / f"{seed_id.replace('-', '_')}.yaml"


def _cost(prompt_tokens, completion_tokens, cost_in, cost_out) -> float | None:
    if prompt_tokens is None and completion_tokens is None:
        return None
    pt = prompt_tokens or 0
    ct = completion_tokens or 0
    return pt / 1e6 * cost_in + ct / 1e6 * cost_out


def _archive_program(recorder, run_id, step, program_dir: Path, *, seed, source,
                     poc_py, expect_affected, justification=None,
                     parent_program_id=None, transform=None,
                     extra_file_overrides=None, store=progstore.STORE_D,
                     rejection=None, detail=None) -> str | None:
    """Write a program's code into its lineage folder (inside `store`) and, with a
    DB, index it. A D_rej program also gets its `rejection` record (store/rejection.py)
    in rejection.json, with `detail` when given, and in its row. Returns the
    program_id (None without a DB)."""
    if rejection is not None:
        rejmod.write(program_dir, rejection, detail)
    if recorder is not None:
        return recorder.record_program(
            run_id, step, seed=seed, source=source, program_dir=program_dir,
            poc_py=poc_py, expect_affected=expect_affected,
            justification=justification, parent_program_id=parent_program_id,
            transform=transform, extra_file_overrides=extra_file_overrides, store=store,
            rejection=rejection)
    progstore.materialize(program_dir, source=source, seed=seed,
                          extra_file_overrides=extra_file_overrides)
    return None


def _refuse_variant(recorder, run_id, out_dir: Path, *, seed, obf_id: str, parent_name: str,
                    source: str | None, reason: str, detail: str | None = None, verdict=None,
                    poc_py, expect_affected: bool, justification=None,
                    parent_program_id=None, extra_file_overrides=None) -> str | None:
    """Record a rewrite refused as faulty (P11, paper §3.3.3) in D_rej, as kind
    `obf_refused` (Jawed, 2026-11-26): its code, rejection.json (cause
    `reversal_failed` or `not_runnable`, the reason as `detail`), and with a DB a
    program row and the verdict when one ran. It is not a sample: no sample.json, no
    samples row. A refusal that made no code (no `source`) produced no program and is
    not recorded: metrics.json keeps it. Returns the program_id (None without a DB)."""
    if source is None:
        return None
    pdir = progstore.store_path(out_dir, progstore.STORE_REJ,
                                progstore.lineage_name("obfuscate", obf_id, parent=parent_name))
    pid = _archive_program(recorder, run_id, "obfuscate", pdir, seed=seed, source=source,
                           poc_py=poc_py, extra_file_overrides=extra_file_overrides,
                           store=progstore.STORE_REJ, rejection=rejmod.refused(reason),
                           detail=reason + (f": {detail}" if detail else ""),
                           expect_affected=expect_affected,
                           justification=None if expect_affected else justification,
                           parent_program_id=parent_program_id, transform=obf_id)
    if pid is not None and verdict is not None:
        recorder.record_verdict(pid, expect_affected=expect_affected, breakdown=verdict)
    return pid


def _record_rejected_attempts(recorder, run_id, seed, out_dir: Path, m: dict) -> None:
    """Index the seed's rejected SYNTH attempts (D_rej/synth.attempt-<n>/) in the DB
    once the seed is done. A seed SYNTH never admitted has no run yet: it gets one
    here, closed as `rejected`."""
    if recorder is None or not any((out_dir / progstore.STORE_REJ).glob("synth.attempt-*")):
        return
    if run_id is None:
        synth = m.get("synth") or {}
        run_id = recorder.start_run(seed, synth_model=synth.get("model"),
                                    synth_backend=synth.get("backend"))
        recorder.finish_run(run_id, "rejected")
    recorder.record_attempts(run_id, seed, out_dir)


def stage_affected(seed, sandbox, seed_dir: Path | None = None, retry_poc: int = 0,
                   reuse_root: Path | None = None) -> dict:
    """A seed with an `app:` block, direct or transitive: the affected sample is the
    STAGED app (a faithful P->M->L fixture, or a real app); no app Synth. Returns the
    same shape as synth_with_retry with a staged 'synth' stand-in.

    The PoC is the script the fixture ships (staged into the workdir with the app),
    run and verified once. An app that ships none gets its PoC from SYNTH, with
    `retry_poc` attempts that each learn why the last was rejected (#80) and see the
    installed code around the sink (`staged_poc_loop`). With `retry_poc` 0 it has no
    PoC (`canonical_payload` is no longer read, decision 2 of
    wiki/decisions/2026-09-30-synth-targets.md).

    With --reuse-app (`reuse_root`), the PoC is the one a previous build admitted
    (<reuse_root>/<seed_id>/shared/poc.py), recorded with that build's record of it
    (`_reused`; its path and sha256 go to the attempt record), and no model is called, even when the gate rejects it;
    the app is still staged from the seed, as it was in that build."""
    app_py = (sandbox.workdir / "app.py").read_text()
    script = sandbox.workdir / "poc.py"
    poc_prov = TargetProvenance.staged()
    reused_from = reused_sha = None
    if reuse_root is not None:
        src_poc_py = Path(reuse_root) / seed.seed_id / progstore.SHARED_DIR / "poc.py"
        if not src_poc_py.is_file():
            raise FileNotFoundError(f"--reuse-app: no admitted PoC at {src_poc_py}")
        if script.is_file():
            log.info("  --reuse-app: the reused PoC replaces the poc.py the staged app ships")
        reused_text = src_poc_py.read_text()
        script.write_text(reused_text)
        reused_sha = hashlib.sha256(reused_text.encode()).hexdigest()
        poc_prov = _reused(Path(reuse_root), seed.seed_id, TARGET_POC)
        reused_from = _recorded_path(src_poc_py, reuse_root)
    poc_py = script.read_text() if script.is_file() else None
    if poc_py is None and retry_poc > 0:
        return staged_poc_loop(seed, sandbox, retry_poc, seed_dir=seed_dir)
    if poc_py is None:
        log.warning("  staged app ships no poc.py and --retry-poc is 0: nothing will exploit it")
    synth = SynthResult(
        app_files={"app.py": app_py}, poc_py=poc_py,
        per_target={TARGET_APP: TargetProvenance.staged(),
                    TARGET_POC: poc_prov})
    t = time.monotonic()
    v = verify(sandbox, seed, app_py, expect_affected=True)
    rec = {"attempt": 0, "ok_synth": True, "admitted": v.admitted, "synth_s": 0.0,
           "verify_s": round(time.monotonic() - t, 3), "prompt_tokens": 0,
           "completion_tokens": 0, "error": None, "poc_kind": synth.poc_kind,
           "baseline": baseline_state(v),
           **({"reused_from": reused_from, "reused_sha256": reused_sha}
              if reused_from is not None else {})}
    if not v.admitted:
        rec["blame"] = blame(v)
        if seed_dir is not None:
            # A rejected staged (or reused) parent: the check that failed and its blame,
            # as in a fresh run, and rej_reused (Jawed, 2026-11-26).
            progstore.write_rejected(seed_dir, 0, files={"app.py": app_py},
                                     poc_py=poc_py, verdict=dbmod.verdict_summary(v),
                                     blamed=rejmod.blamed(rec["blame"]),
                                     reused=reuse_root is not None)
    log.info("  staged affected: admitted=%s baseline=%s (V %.1fs)",
             v.admitted, rec["baseline"], rec["verify_s"])
    return {"attempts": [rec], "synth": synth if v.admitted else None,
            "aff_verdict": v if v.admitted else None}


def staged_poc_loop(seed, sandbox, retry_poc: int, seed_dir: Path | None = None) -> dict:
    """A staged app without a PoC: SYNTH writes one, up to `retry_poc` times, each
    attempt told why the last was rejected (two_call_loop with the staged app as
    `given_app`). The prompt shows the app's files and the installed code around the
    sink, both read from this sandbox (build/context.py)."""
    from vexds.build.context import gather
    from vexds.verify.spec import staged_app_files
    files = staged_app_files(sandbox.workdir)
    app = SynthResult(app_files=files, per_target={TARGET_APP: TargetProvenance.staged()})

    @contextmanager
    def candidate(app):
        def attempt(pair):
            (sandbox.workdir / "poc.py").write_text(pair.poc_py)
            return verify(sandbox, seed, app.app_py, expect_affected=True)
        yield attempt, None

    out = two_call_loop(seed, 1, retry_poc, candidate=candidate, seed_dir=seed_dir,
                        given_app=app, poc_context=lambda: gather(seed, sandbox, app_files=files))
    out.pop("state", None)
    return out


def blame(v) -> str:
    """Which target to regenerate after a rejected affected verdict: the app when V_spec or
    V_stat (when required) refused it, or when it never started; otherwise whoever
    `rejection.blamed_by` blames for V_dyn's deciding cause (`rejection.deciding_cause`, the
    attempt's rej_cause) and the attack run's effect: the consumer -> the app, the PoC ->
    the PoC. The table (`rejection.BLAMED_BY_CAUSE`) holds the decisions (12-22, 12-23): a
    missing effect, an acting PoC, the chain stopping inside a sound P with no effect
    blame the PoC; an effect before the sink, the chain stopping inside P with an effect, P
    not calling api_c on the harmless input or failing it, the app. No
    deciding cause: the PoC. A cause that is the seed's own fault (`rejection.seed_cause`: a
    refusal before any run, `chain_incomplete` or `no_row`, or api_c, F_c or H_c with no point
    in Lib) blames the seed, `TARGET_SEED`, before anything else: it is the attempt's cause
    (`rejection.synth_cause`), not V_spec, and not an app that never started."""
    if rejmod.seed_cause(v.v_dyn.causes) is not None:
        return TARGET_SEED
    if not v.v_spec.ok:
        return TARGET_APP
    if v.v_stat_required and not v.v_stat.ok:
        return TARGET_APP
    if not v.v_dyn.runnable:        # the APP never started (delivery is not part of it)
        return TARGET_APP
    effect = v.v_dyn.side_effect_observed
    cause = rejmod.deciding_cause(v.v_dyn.causes, effect)
    return TARGET_APP if rejmod.blamed_by(cause, effect) == rejmod.BLAMED[TARGET_APP] else TARGET_POC


def reject_by_fixed_run(out_dir: Path, attempt: int, synth, verdict: dict | None, *,
                        cause: str | None, blamed: str | None, detail: str | None = None,
                        reused: bool = False) -> None:
    """Archive a parent rejected after SYNTH admitted it under D_rej/, with EVERY file
    of its app (a transitive app's wrapper M too, as the synth loop's own rejections
    do), and only then drop its promoted closure, which held the only other copy
    of M (#42 review, second round, point 4): a parent the comment strip refuses
    (P12), and a --reuse-app closure the current gate rejects. (Named for the fixed
    run, which used it until #186 made that run recorded only.)

    A transitive closure is archived whole from where it was promoted, not only
    from `synth`: a --reuse-app parent's `app_files` holds app.py alone
    (`_stage_frozen_closure`), its helper modules are only in synth/code/ and its
    packaged M only in shared/deps/. So code/ gets SYNTH's own `app_files` and,
    copied as bytes, every other file of the promoted code dir (a real app's
    closure, reused, has databases, PDFs, images), and deps/ a copy of shared/deps/
    (PR #140 review). A direct seed has neither: code/ is its `app_files`, as before.
    `cause` (comment_strip; None: the first failed check of `verdict`, for a reused
    closure the gate rejects), `blamed` (rej_blamed: `consumer` for the comment strip, the verdict's `blame` for a reused closure),
    `reused` (the parent came from --reuse-app) and `detail` go to rejection.json."""
    archive = progstore.write_rejected(out_dir, attempt,
                                       files=dict(synth.app_files or {"app.py": synth.app_py}),
                                       poc_py=synth.poc_py, verdict=verdict, cause=cause,
                                       blamed=blamed, detail=detail, reused=reused)
    _copy_missing(progstore.store_path(out_dir, progstore.STORE_D, "synth") / progstore.CODE_DIR,
                  archive / progstore.CODE_DIR)
    deps = out_dir / progstore.SHARED_DIR / progstore.DEPS_DIR
    if deps.is_dir():
        shutil.copytree(deps, archive / progstore.DEPS_DIR,
                        ignore=shutil.ignore_patterns("__pycache__"))
    drop_promoted_closure(out_dir)


def _copy_missing(src: Path, dst: Path) -> None:
    """Copy every file of `src` (byte for byte, `__pycache__` left out) that `dst`
    does not already have, so the files written there first win. No-op when `src`
    does not exist (a direct seed)."""
    if not src.is_dir():
        return
    for p in sorted(src.rglob("*")):
        target = dst / p.relative_to(src)
        if p.is_file() and "__pycache__" not in p.parts and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)


def parent_c_p_calls(v, seed) -> list[dict]:
    """The calls of the consumer call c_P the admitted parent's harmless run made while P
    handled it (Args(P, x_h, c_P), the chain trace's record; decision page 12-22): api_c for
    a direct seed, the `reach_via` wrapper M.f for a transitive one. The values VCCA's
    constants come from, each `{"qualname", "args": [{"name", "repr", "literal"} (+ "file",
    "entry_files")]}`: `qualname` is the name VCCA's mutator looks the call up by (the
    seed's `Head.name` for api_c, the wrapper's dotted path for M.f); `literal` when the
    recorded repr is whole (the tracer did not shorten it) and reads back as a Python
    literal; `file` / `entry_files` the copies the tracer saved of a file or loopback-URL
    argument (D6/P8, `parent_c_p_files`). Also the calls of the constructor of the class
    c_P is a method of (`consumer_ctor`), under `<Head>.__init__`: the receiver built on
    another line (`d = Head(...)`, then `d.name(x)`) takes them. [] when it recorded none,
    so VCCA refuses rather than guesses."""
    import ast
    chain = seed_chain(seed)
    direct = chain.consumer_role == "entry"
    harmless = v.v_dyn.run(RUN_HARMLESS) or {}
    out = []
    for fn, slot in (harmless.get("args") or {}).items():
        if slot.get("role") == chain.consumer_role and fn in chain.c_p:
            qualname = seed.cve.location.fq_call if direct else fn
        elif slot.get("role") == CONSUMER_CTOR and fn in chain.c_p_heads:
            head = seed.cve.location.fq_call.rpartition(".")[0] if direct else fn
            qualname = f"{head}.__init__"
        else:
            continue
        for call in slot.get("calls") or []:
            args = []
            short = set(call.get("short") or ())
            files, entry_files = call.get("files") or {}, call.get("entry_files") or {}
            for name, text in (call.get("args") or {}).items():
                # A shortened repr (`'aaa...'`, a list ending in `...`) may still read back
                # as a literal, of another value: it is never one (#188's rule).
                try:
                    ast.literal_eval(text)
                    literal = name not in short
                except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
                    literal = False
                arg = {"name": name, "repr": text, "literal": literal}
                if name in files:
                    arg["file"] = files[name]
                if name in entry_files:
                    arg["entry_files"] = entry_files[name]
                args.append(arg)
            out.append({"qualname": qualname, "args": args})
    return out


def parent_c_p_files(calls: list[dict], workdir: Path) -> dict[str, bytes]:
    """D6/P8: the bytes of the files and loopback URLs the parent's harmless-run c_P calls
    took, which the tracer saved beside its trace under a name made from their hash
    (`file`, and a dict argument's `entry_files`). Read once, right after the parent is
    admitted; a missing copy is simply absent (VCCA then refuses a path sink)."""
    out: dict[str, bytes] = {}
    for call in calls:
        for arg in call.get("args") or []:
            for f in [arg.get("file") or {}, *(arg.get("entry_files") or {}).values()]:
                name = f.get("saved_as") if isinstance(f, dict) else None
                if name and "/" not in name and (workdir / name).is_file():
                    out[name] = (workdir / name).read_bytes()
    return out


def vcnp_installed(sandbox, seed) -> dict:
    """The seed's installed library, read from its image, for VCNP's
    `dummy_function` (`sandbox.docker.read_installed`). Raises ValueError (the
    mutation is skipped with the reason) without a Docker image or when fq_call
    cannot be resolved there."""
    from vexds.sandbox import docker as dockersandbox
    if getattr(sandbox, "backend", "host") != "docker" or not sandbox.docker_image:
        raise ValueError("vulnerable_code_not_present needs the docker backend (an image to read)")
    loc = seed.cve.location
    try:
        return dockersandbox.read_installed(sandbox.docker_image, loc.module or "", loc.fq_call)
    except Exception as exc:  # noqa: BLE001 - skipped with the reason
        raise ValueError(f"vulnerable_code_not_present: {exc}") from None


def patched_sandbox(sandbox, seed, files: dict[str, str], site: str):
    """The sandbox a VCNP mutant is verified in: the same workdir, the image with
    the rewritten library files (`sandbox.docker.ensure_patched_image`). Raises
    ValueError (skipped with the reason) when the image does not build, e.g. the
    rewrite broke the library's import."""
    import dataclasses
    from vexds.sandbox import docker as dockersandbox
    from vexds.build.vcnp_dummy import _module_of
    top = (seed.cve.location.module or "").split(".")[0] or _module_of(next(iter(files))).split(".")[0]
    smoke = [top, *sorted({_module_of(rel) for rel in files} - {top})]
    try:
        tag = dockersandbox.ensure_patched_image(sandbox.docker_image, files, site, smoke)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"vulnerable_code_not_present: {exc}") from None
    return dataclasses.replace(sandbox, docker_image=tag)


def uninstalled_sandbox(sandbox, dist: str, allow: tuple[str, ...] = ()):
    """The sandbox a component_not_present mutant is verified in: the same workdir,
    the image without `dist`. `allow`: the app's packaged dependencies (M), whose
    need of `dist` `pip check` accepts. Raises ValueError (the mutation is skipped
    with the reason) when there is no Docker image to start from or it does not build."""
    import dataclasses
    from vexds.sandbox import docker as dockersandbox
    if getattr(sandbox, "backend", "host") != "docker" or not sandbox.docker_image:
        raise ValueError("component_not_present needs the docker backend (an image to uninstall from)")
    try:
        tag = dockersandbox.ensure_uninstalled_image(sandbox.docker_image, dist, allow=allow)
    except Exception as exc:  # noqa: BLE001 - a failed build skips the mutant, with the reason
        raise ValueError(f"component_not_present: {exc}") from None
    return dataclasses.replace(sandbox, docker_image=tag)


def real_app_files(workdir: Path, app_py: str) -> dict[str, str]:
    """A real app's files as its admitted parent has them (#109): the staged files, with
    the parent's app.py. The workdir's app.py is the last program verified there, the
    parent's last obfuscation by the time the mutants are made."""
    files = staged_app_files(workdir)
    if "app.py" in files:
        files["app.py"] = app_py
    return files


def cnp_calls_only(sandbox, seed) -> bool:
    """CNP of a real transitive app (#109): whether M imports in the image without L
    (pandas without pyarrow), so the mutant guards only the app's calls to M and
    leaves its imports as they are. False for a direct app (its import of L is
    guarded). Raises ValueError (the mutant is skipped with the reason) when the
    image without L does not build."""
    if not is_transitive(seed):
        return False
    from vexds.sandbox import docker as dockersandbox
    from vexds.verify.spec import _purl_project, cnp_import_module
    vs = uninstalled_sandbox(sandbox, _purl_project(seed.library.purl) or "", app_deps_names(seed))
    module = cnp_import_module(seed.cve.location)
    ok, err = dockersandbox.imports_ok(vs.docker_image, module)
    log.info("  CNP: `import %s` without %s: %s", module, seed.library.purl,
             "works, guarding the calls only" if ok else f"fails ({err}), guarding the imports")
    return ok


def app_deps_names(seed) -> tuple[str, ...]:
    """The app's packaged first-party dependencies (SYNTH's M), by distribution name."""
    from vexds.sandbox import docker as dockersandbox, resolve_repo_path
    deps = seed.app.deps if seed.app is not None else None
    return dockersandbox.deps_names(resolve_repo_path(deps) if deps else None)


def drop_promoted_closure(out_dir: Path) -> None:
    """A transitive parent's closure is promoted into the dataset when it is
    admitted (`_promote_closure`); one rejected after that (the comment strip) must not stay
    there as if it had made samples (#42 review). The attempt itself is kept under
    D_rej/ by `write_rejected`. No-op for a direct seed."""
    shutil.rmtree(progstore.store_path(out_dir, progstore.STORE_D, "synth"), ignore_errors=True)
    try:
        (out_dir / progstore.STORE_D).rmdir()       # nothing else is in D yet
    except OSError:
        pass
    (out_dir / progstore.SHARED_DIR / progstore.LOCK_FILE).unlink(missing_ok=True)
    shutil.rmtree(out_dir / progstore.SHARED_DIR / progstore.DEPS_DIR, ignore_errors=True)
    _drop_manifests(out_dir)


def _drop_manifests(out_dir: Path) -> None:
    from vexds.build.manifests import MANIFEST_FILES
    for name in MANIFEST_FILES:
        (out_dir / progstore.SHARED_DIR / name).unlink(missing_ok=True)


#: How `strip_synthetic_parent` keys a file of the packaged M in what it returns.
M_STRIP_KEY = f"{progstore.SHARED_DIR}/{progstore.DEPS_DIR}/"


@dataclass(frozen=True)
class ParentStrip:
    """What `strip_synthetic_parent` did: the synth with the stripped files,
    {file: comments removed} and {file: docstrings removed} for the files that lost
    any, and the bytes each rewritten file on disk had before (`restore`)."""
    synth: SynthResult
    comments: dict[str, int]
    docstrings: dict[str, int]
    originals: dict[Path, bytes]

    @property
    def changed(self) -> set[str]:
        """The files the strip rewrote (keyed as in `comments`)."""
        return set(self.comments) | set(self.docstrings)

    def restore(self) -> None:
        """Put back every rewritten file as it was before the strip, byte for byte."""
        for path, data in self.originals.items():
            path.write_bytes(data)


def strip_synthetic_parent(seed, synth, workdir: Path) -> ParentStrip:
    """P12 (Jawed, 2026-11-17): the admitted synthetic parent without SYNTH's
    comments and docstrings (Mohannad's #140 review), before it is archived,
    mutated and obfuscated (build/strip_comments.py).
    The app's own Python files are stripped: a closure's promoted code dir, else
    SYNTH's `app_files`; never the PoC. So is a closure's wrapper M packaged under
    shared/deps/ (keyed `shared/deps/<dist>/...`): it is SYNTH's code too, NAT's
    image installs it and NAT reads installed packages (#140 review). Each changed
    app file is rewritten in the code dir and in the sandbox workdir, so the mutants
    are verified over the stripped app too; M's in shared/deps/, the only copy on
    disk (the workdir has none). Raises `CommentStripRefused` (the tree check)
    before any file is written."""
    import dataclasses
    from vexds.sandbox import resolve_repo_path
    code = progstore._app_source_dir(seed)        # a closure's synth/code/; None for a direct seed
    deps = resolve_repo_path(seed.app.deps) if code is not None and seed.app.deps else None
    m_key = M_STRIP_KEY
    if code is not None:
        files = {p.relative_to(code).as_posix(): p.read_text() for p in sorted(code.rglob("*.py"))
                 if "__pycache__" not in p.parts and p.name not in progstore.POC_SCRIPTS}
    else:
        files = {rel: text for rel, text in (synth.app_files or {}).items()
                 if rel.endswith(".py") and Path(rel).name not in progstore.POC_SCRIPTS}
    if deps is not None and deps.is_dir():
        files.update({m_key + p.relative_to(deps).as_posix(): p.read_text()
                      for p in sorted(deps.rglob("*.py")) if "__pycache__" not in p.parts})
    stripped = {}
    for rel, text in files.items():
        try:
            stripped[rel] = strip_comments(text)
        except CommentStripRefused as exc:
            raise CommentStripRefused(f"{rel}: {exc}") from exc
    comments = {rel: s.removed for rel, s in stripped.items() if s.removed}
    docstrings = {rel: s.docstrings for rel, s in stripped.items() if s.docstrings}
    writes = {}
    for rel in sorted(set(comments) | set(docstrings)):
        if rel.startswith(m_key):
            writes[deps / rel.removeprefix(m_key)] = stripped[rel].source
            continue
        for root in (code, workdir):
            if root is not None and (root / rel).is_file():
                writes[root / rel] = stripped[rel].source
    originals = {path: path.read_bytes() for path in writes}
    for path, text in writes.items():
        path.write_text(text)
    # SYNTH's `app_files` hold M under its package path (`_package_wrapper`), the
    # path below shared/deps/<dist>/.
    m_of = {rel.removeprefix(m_key).partition("/")[2]: rel for rel in stripped if rel.startswith(m_key)}
    app_files = {}
    for rel, text in (synth.app_files or {}).items():
        key = rel if rel in stripped else m_of.get(rel)
        app_files[rel] = stripped[key].source if key else text
    return ParentStrip(dataclasses.replace(synth, app_files=app_files),
                       comments, docstrings, originals)


def install_stripped_m(sandbox, seed, changed) -> None:
    """When the strip changed M, point the sandbox at the app image over the stripped
    M (`ensure_app_image`; the one `_write_closure_manifests` builds anyway): the
    parent was verified in an image with M as SYNTH wrote it. So the parent's
    re-verification, the mutants, the twins and the CNP/VCNP images made from
    `sandbox.docker_image` run the bytes of the archived M, which NAT's and replay's
    images install (#140 review). `changed`: the files the strip rewrote. No image
    call otherwise (a direct seed has no M)."""
    if not any(rel.startswith(M_STRIP_KEY) for rel in changed):
        return
    from vexds.sandbox import docker as dockersandbox
    sandbox.docker_image = dockersandbox.ensure_app_image(
        seed.app, python_version=seed.library.python_version)


def reverify_stripped_parent(sandbox, seed, strip: ParentStrip, m: dict, fixed_run_on: bool = False):
    """P12, Mohannad's #140 review: a parent that lost a docstring is admitted again
    over the stripped program. A docstring is runtime data: ply's yacc builds its
    grammar from `p_*` docstrings, click shows a command's docstring as help, and
    neither the tree check nor a search for `__doc__` in the app sees such a read.
    (Comments alone need no re-verification: the tree is the same.) So the parent's
    admission is run again as the synth loop ran it, `verify` with the benign
    baseline (and, with `fixed_run_on`, the fixed run, recorded only: #186), in the
    sandbox the mutants use (its workdir
    holds the stripped app, its image the stripped M: `install_stripped_m` ran).
    Returns the new verdict, which becomes the parent's (its evidence, benign output
    and sink calls are the stored program's). A parent no longer admitted, or a
    re-verification that errors, restores the unstripped files and raises
    `CommentStripRefused`: the seed is refused, as when the tree check fails,
    rather than mutated over a program that changed. Recorded in
    `m["parent_reverify"]`."""
    try:
        v = verify(sandbox, seed, strip.synth.app_py, expect_affected=True)
        rec = {k: val for k, val in dbmod.verdict_summary(v).items() if k != "evidence"}
        if v.admitted and fixed_run_on:
            reading = fixed_run(sandbox, seed)
            rec["fixed_run"] = fixed_state(reading)
            record_fixed_reading(v, reading)
    except Exception as exc:  # noqa: BLE001 - refused and recorded, never a half-stripped seed
        m["parent_reverify"] = {"admitted": False,
                                "error": f"{type(exc).__name__}: {exc}"[:300]}
        strip.restore()
        raise CommentStripRefused(
            f"re-verifying the parent without its docstrings errored: {exc}") from exc
    m["parent_reverify"] = rec
    if not rec["admitted"]:
        strip.restore()
        failed = [name for name in ("v_spec_ok", "v_stat_ok", "v_dyn_ok") if not rec[name]]
        raise CommentStripRefused(
            "without its docstrings the parent is no longer admitted (re-verify, P12): "
            + (", ".join(failed) + " failed" if failed else "not admitted"))
    log.info("  parent re-verified without its docstrings (P12): admitted")
    return v


#: The fixed run's state of a sample it was not run on: a not_affected sample (a mutant,
#: or an obfuscation of one) shows no effect, so the fixed run has none to remove
#: (2026-11-25-full-runs-and-vstat-rule); an affected variant of a build without
#: `--fixed-run` (off by default since #186).
FIXED_NA = "n/a"


def fixed_state(reading: dict) -> str:
    """The fixed run's reading for the metrics: "clean" (no effect on the fixed
    version), "fires" (the effect appears there; recorded, never a rejection since
    #186), or "unavailable" (no reading). A sample with no fixed run records FIXED_NA."""
    return reading["state"]


def fixed_run_record(reading: dict) -> dict:
    """What metrics.json keeps of a fixed run, for a parent and for an obfuscated variant:
    `fixed_run` (fixed_state); when unavailable, `fixed_run_reason` (so the summary can
    count it); `fixed_run_installed`, the release or `git+<repo>@<hash>` the image
    installed; `fixed_run_harmless`, Ok on the harmless input on the fixed version
    (gate.fixed_reading)."""
    rec = {"fixed_run": fixed_state(reading)}
    if rec["fixed_run"] == "unavailable":
        rec["fixed_run_reason"] = reading.get("reason")
    if reading.get("fixed_version"):
        rec["fixed_run_installed"] = reading["fixed_version"]
    if "harmless_ok" in reading:
        rec["fixed_run_harmless"] = {"ok": reading["harmless_ok"]}
    return rec


def baseline_state(v) -> str | None:
    """The harmless run's effect reading, for the attempt record and the metrics: "clean"
    (no effect on x_h), "effect" (the effect appeared), "unmeasured" (no reading), or None
    when the harmless run's observations are not there (a verdict refused before any run)."""
    harmless = v.v_dyn.run(RUN_HARMLESS)
    if harmless is None:
        return None
    if harmless.get("eff") is None:
        return "unmeasured"
    return "effect" if harmless["eff"] else "clean"


def _new_rec(i: int, app_try: int, poc_try: int | None) -> dict:
    return {"attempt": i, "app_try": app_try, "poc_try": poc_try, "target": None,
            "ok_synth": False, "admitted": False, "synth_s": None, "verify_s": None,
            "prompt_tokens": 0, "completion_tokens": 0,
            "app_tokens": [0, 0], "poc_tokens": [0, 0], "app_synth_s": None,
            "poc_synth_s": None, "poc_kind": None, "blame": None, "baseline": None,
            "error": None, "feedback": {"app": [], "poc": []}}


def two_call_loop(seed, retry_app: int, retry_poc: int, *, candidate,
                  seed_dir: Path | None = None, given_app=None, poc_context=None,
                  synthesize_poc=None, precheck=None) -> dict:
    """Generate the app, then the PoC given that app, until a pair is admitted.

    `retry_app` bounds app generations and `retry_poc` bounds PoC generations
    PER APP. A rejection is blamed on one target (`blame`): a PoC-side failure
    regenerates only the PoC, which today's single call cannot do (it costs a
    full app regeneration). Each (app, PoC) pair that reaches the verifier is one
    attempt record; a model call that fails to produce a usable response is an
    attempt too. The counts (`n_attempts`, `retries_to_first_affected`) therefore
    count pairs plus failed calls, and are NOT comparable with the previous
    single-call runs (decision 21 of wiki/decisions/2026-09-30-synth-targets.md).

    A rejected attempt tells the next attempt at the blamed target why
    (`build/feedback.py`, #80): the app's prompt carries the last `fb.KEEP` app
    failures, the PoC's the last `fb.KEEP` PoC failures against the same app
    (a new app starts the PoC's with none), and a PoC prompt also shows the last
    rejected poc.py against that app under its feedback. Each record keeps the feedback its
    prompts carried (`feedback`). A PoC that does not handle `--benign` is
    rejected before it is verified, so no parent is admitted without the
    harmless check (#49 point 4).

    `candidate(app)` is a context manager yielding `(attempt, state)`:
    `attempt(result)` stages the PoC script and verifies the pair, returning a
    VerdictBreakdown; `state` is whatever the caller needs back for the winner.

    `given_app`: an app that is not generated (a staged real app, SynthResult):
    no app call is made, and a rejection blamed on the app ends the loop, since
    nothing can regenerate it. `poc_context`: what the PoC prompt is shown of the
    installed code (build/context.py): a PocContext, or a function returning one,
    called once the first candidate is staged (its sandbox is the one to read).

    `synthesize_poc`: what writes a PoC instead of SYNTH's PoC call, called as
    `synthesize_poc(seed, given=, feedback=, context=, previous_poc=)` and returning a
    SynthResult with `poc_py` (the coding-agent baseline, build/baseline.py). `precheck`:
    a check of each pair before V, `precheck(pair) -> str | None`; a sentence is a
    rejection that uses up the attempt without a V run, and becomes the next attempt's
    feedback (the baseline's post-session check). Both None for SYNTH.
    """
    attempts: list[dict] = []
    app_fb: list[str] = []
    ctx_box: list = []

    def context():
        if not callable(poc_context):
            return poc_context
        if not ctx_box:
            ctx_box.append(poc_context())
        return ctx_box[0]

    for a in range(1 if given_app is not None else retry_app):
        rec = _new_rec(len(attempts), a, None)
        rec["target"] = TARGET_APP
        rec["feedback"]["app"] = list(app_fb)
        given_app_fb = list(app_fb)
        poc_fb: list[str] = []
        last_poc: str | None = None     # the last rejected poc.py against this app
        t0 = time.monotonic()
        try:
            app = given_app or synthesize(seed, TARGET_APP, feedback=app_fb or None)
        except (ValueError, RuntimeError) as exc:
            rec["synth_s"] = rec["app_synth_s"] = round(time.monotonic() - t0, 3)
            rec["error"] = f"app: {type(exc).__name__}: {exc}"[:200]
            attempts.append(rec)
            log.warning("  app attempt %d failed: %s", a, rec["error"])
            continue
        app_s = round(time.monotonic() - t0, 3)
        app_tokens = list(app.tokens(TARGET_APP))
        app_charged = False
        stack = ExitStack()
        try:
            attempt, state = stack.enter_context(candidate(app))
        except Exception as exc:  # noqa: BLE001
            rec.update(synth_s=app_s, app_synth_s=app_s, ok_synth=True,
                       error=f"stage: {type(exc).__name__}: {exc}"[:200],
                       app_tokens=app_tokens, prompt_tokens=app_tokens[0],
                       completion_tokens=app_tokens[1])
            attempts.append(rec)
            log.warning("  app attempt %d could not be staged: %s", a, rec["error"])
            continue
        # `with`, so an exception raised in the loop (blame, write_rejected, ...)
        # reaches the candidate's context and its sandbox cleanup sees it.
        with stack:
            for b in range(retry_poc):
                rec = _new_rec(len(attempts), a, b)
                rec["target"] = TARGET_POC
                rec["feedback"] = {"app": given_app_fb, "poc": list(poc_fb)}
                if not app_charged:
                    rec["app_tokens"], rec["app_synth_s"] = app_tokens, app_s
                    app_charged = True
                t1 = time.monotonic()
                try:
                    if synthesize_poc is not None:
                        poc = synthesize_poc(seed, given=app, feedback=poc_fb or None,
                                             context=context(), previous_poc=last_poc)
                    else:
                        poc = synthesize(seed, TARGET_POC, given=app, feedback=poc_fb or None,
                                         context=context(), previous_poc=last_poc)
                except (ValueError, RuntimeError) as exc:
                    rec["poc_synth_s"] = round(time.monotonic() - t1, 3)
                    rec["error"] = f"poc: {type(exc).__name__}: {exc}"[:200]
                    rec["synth_s"] = round((rec["app_synth_s"] or 0) + rec["poc_synth_s"], 3)
                    rec["prompt_tokens"], rec["completion_tokens"] = rec["app_tokens"]
                    attempts.append(rec)
                    log.warning("  poc attempt %d.%d failed: %s", a, b, rec["error"])
                    continue
                rec["poc_synth_s"] = round(time.monotonic() - t1, 3)
                rec["synth_s"] = round((rec["app_synth_s"] or 0) + rec["poc_synth_s"], 3)
                rec["ok_synth"] = True
                rec["poc_tokens"] = list(poc.tokens(TARGET_POC))
                rec["prompt_tokens"] = rec["app_tokens"][0] + rec["poc_tokens"][0]
                rec["completion_tokens"] = rec["app_tokens"][1] + rec["poc_tokens"][1]
                pair = app.with_poc(poc)
                rec["poc_kind"] = pair.poc_kind
                problem = precheck(pair) if precheck is not None else None
                if problem:
                    # Caught before V (the baseline's post-session check): the try is used
                    # up, nothing is verified, and the next attempt is told what broke.
                    rec["error"], rec["blame"] = f"{rejmod.CHECK_ERROR}{problem}"[:300], TARGET_POC
                    attempts.append(rec)
                    if seed_dir is not None:
                        progstore.write_rejected(
                            seed_dir, rec["attempt"], files=app.app_files,
                            poc_py=pair.poc_py, verdict=None, error=rec["error"],
                            cause=rejmod.BASELINE_CHECK, blamed=rejmod.blamed(rec["blame"]))
                    poc_fb, last_poc = fb.keep(poc_fb, problem), pair.poc_py or None
                    log.warning("  poc attempt %d.%d failed the check: %s", a, b, problem)
                    continue
                if not knows_benign_source(pair.poc_py):
                    # Without `--benign` the harmless run cannot measure, and an
                    # unmeasured reading abstains: the pair would be admitted
                    # unchecked. Not worth a verify run (#49 point 4).
                    rec["error"], rec["blame"] = "poc: does not handle --benign", TARGET_POC
                    attempts.append(rec)
                    if seed_dir is not None:
                        progstore.write_rejected(
                            seed_dir, rec["attempt"], files=app.app_files,
                            poc_py=pair.poc_py, verdict=None, error=rec["error"],
                            blamed=rejmod.blamed(rec["blame"]))
                    poc_fb, last_poc = fb.keep(poc_fb, fb.POC_NO_BENIGN), pair.poc_py
                    log.warning("  poc attempt %d.%d does not handle --benign", a, b)
                    continue
                tv = time.monotonic()
                v, error = _verify_with_one_retry(attempt, pair, a, b)
                if v is None:
                    rec["verify_s"] = round(time.monotonic() - tv, 3)
                    rec["error"] = error
                    attempts.append(rec)
                    # An infrastructure error twice in a row says nothing about the
                    # app or the PoC, so regenerating either would be a paid call
                    # for nothing (PR #33 review): stop the seed. Nothing was
                    # rejected, so nothing goes to D_rej (rule 3 of 2026-11-26, as OBF
                    # does): metrics.json keeps the error.
                    log.error("  attempt %d.%d: verify errored twice, stopping the seed: %s",
                              a, b, rec["error"])
                    return {"attempts": attempts, "synth": None, "aff_verdict": None,
                            "state": None}
                rec["verify_s"] = round(time.monotonic() - tv, 3)
                rec["admitted"] = v.admitted
                rec["baseline"] = baseline_state(v)
                attempts.append(rec)
                log.info("  attempt %d.%d: admitted=%s baseline=%s (gen %.1fs, V %.1fs)",
                         a, b, v.admitted, rec["baseline"], rec["synth_s"], rec["verify_s"])
                if v.admitted:
                    return {"attempts": attempts, "synth": pair, "aff_verdict": v,
                            "state": state}
                rec["blame"] = blame(v)
                if seed_dir is not None:
                    progstore.write_rejected(
                        seed_dir, rec["attempt"], files=app.app_files,
                        poc_py=pair.poc_py, verdict=dbmod.verdict_summary(v),
                        blamed=rejmod.blamed(rec["blame"]))
                if rec["blame"] == TARGET_SEED:
                    # V_dyn refused the seed, or a chain point it names cannot be located in Lib: no app or
                    # PoC can change that, so no retry is paid for (recorded above with its
                    # cause).
                    log.warning("  attempt %d.%d: the seed is at fault (%s); it stops",
                                a, b, rejmod.seed_cause(v.v_dyn.causes))
                    return {"attempts": attempts, "synth": None, "aff_verdict": None,
                            "state": None}
                why = fb.retry_feedback(v, rec["blame"], seed)
                if rec["blame"] == TARGET_APP:
                    if given_app is not None:
                        log.warning("  attempt %d.%d: the staged app is at fault; it cannot be "
                                    "regenerated, so the seed stops", a, b)
                    app_fb = fb.keep(app_fb, why)
                    break   # the app is at fault: regenerate it, not the PoC
                poc_fb, last_poc = fb.keep(poc_fb, why), pair.poc_py
    return {"attempts": attempts, "synth": None, "aff_verdict": None, "state": None}


def _verify_with_one_retry(attempt, pair, a: int, b: int):
    """Verify a pair; on an infrastructure error, try the SAME pair once more.
    Returns (verdict, None) or (None, error text).

    An infrastructure error is an exception, or a verdict that carries
    `infra_error` (the Docker run timed out or printed no verdict: the container
    code returns that instead of raising)."""
    error = None
    for tries in range(2):
        try:
            v = attempt(pair)
        except Exception as exc:  # noqa: BLE001
            error = f"verify: {type(exc).__name__}: {exc}"[:200]
        else:
            infra = getattr(v, "infra_error", None)
            if not infra:
                return v, None
            error = f"verify: infrastructure: {infra}"[:200]
        log.warning("  attempt %d.%d verify errored (try %d): %s", a, b, tries + 1, error)
    return None, error


def verify_twin(run_verify, label: str):
    """Verify an obfuscated twin; on an infrastructure error, run it once more.

    `run_verify()` returns the verdict. A verdict with `infra_error` set (the
    Docker run failed or printed no verdict) also has `runnable` false, but it
    says nothing about the twin, so it gets a second run, as a synth pair does
    (`_verify_with_one_retry`). The returned verdict still carries `infra_error`
    when both runs failed: the caller records that apart from "not runnable"."""
    v = run_verify()
    infra = getattr(v, "infra_error", None)
    if infra:
        log.warning("  obf %s verify errored (try 1): %s", label, infra)
        v = run_verify()
    return v


def synth_with_retry(seed, sandbox, retry_app: int, retry_poc: int,
                     seed_dir: Path | None = None) -> dict:
    """Direct-import seeds: the two-call loop over the run's one sandbox.

    Returns a dict with the winning SynthResult (or None), the affected verdict,
    and per-attempt instrumentation. Each rejected pair is archived under
    <seed_dir>/D_rej/ when given."""
    @contextmanager
    def candidate(app):
        def attempt(pair):
            (sandbox.workdir / "poc.py").write_text(pair.poc_py)
            return verify(sandbox, seed, app.app_py, expect_affected=True)
        yield attempt, None

    from vexds.build.context import gather
    out = two_call_loop(seed, retry_app, retry_poc, candidate=candidate, seed_dir=seed_dir,
                        poc_context=lambda: gather(seed, sandbox))
    out.pop("state", None)
    return out


def _synth_block(attempts: list[dict], synth, cost_in, cost_out) -> dict:
    """The `synth` block of a seed's metrics: what the attempts cost, in total and
    split by target, which is what makes app-difficulty and exploit-difficulty
    separately measurable."""
    n = len(attempts)
    first_ok = next((a["attempt"] for a in attempts if a["admitted"]), None)
    by_target = {}
    for t, key, wall in ((TARGET_APP, "app_tokens", "app_synth_s"),
                         (TARGET_POC, "poc_tokens", "poc_synth_s")):
        calls = [a for a in attempts if a.get(key) and any(a[key])]
        by_target[t] = {
            "prompt_tokens": sum(a[key][0] for a in attempts if a.get(key)),
            "completion_tokens": sum(a[key][1] for a in attempts if a.get(key)),
            "synth_wall_s": round(sum(a.get(wall) or 0 for a in attempts), 3),
            "calls": len(calls),
        }
        by_target[t]["cost_usd"] = _cost(by_target[t]["prompt_tokens"],
                                         by_target[t]["completion_tokens"], cost_in, cost_out)
    block = {
        "attempts": attempts,
        "n_attempts": n,
        "retries_to_first_affected": first_ok,   # 0 = first try
        "admitted": synth is not None,
        "poc_kind": (synth.poc_kind if synth else None),
        "synth_wall_s": round(sum(a["synth_s"] or 0 for a in attempts), 3),
        "prompt_tokens": sum(a["prompt_tokens"] or 0 for a in attempts),
        "completion_tokens": sum(a["completion_tokens"] or 0 for a in attempts),
        "by_target": by_target,
        # How often the benign baseline came out clean / showed the effect / could not
        # be read, over the attempts that got that far (recorded only).
        "baseline": {k: sum(1 for a in attempts if a.get("baseline") == k)
                     for k in ("clean", "effect", "unmeasured")},
    }
    block["cost_usd"] = _cost(block["prompt_tokens"], block["completion_tokens"],
                              cost_in, cost_out)
    return block


def obf_app_files(seed, sandbox, source: str, overrides: dict | None) -> dict[str, str]:
    """A provided app's files an obfuscation rewrites besides app.py (C3 audit M3): each of
    its own files that calls the location (or, transitive, the wrapper), as the program to
    obfuscate has them (the staged files, a mutant's own over them). A real app's app.py is
    often only its launch glue, so obfuscating it alone left the code the label is about
    unchanged. Empty for a synthesized program: app.py is all of it."""
    if not is_provided_app(seed):
        return {}
    files = real_app_files(sandbox.workdir, source) if sandbox is not None else {}
    files.update({k: v for k, v in (overrides or {}).items() if isinstance(v, str) and k.endswith(".py")})
    files.pop("app.py", None)
    sites = app_sink_sites(files, seed.cve.location.fq_call, seed.cve.location.reach_via)
    return {rel: files[rel] for rel in sorted(sites)}


def _obfuscate_files(files: dict[str, str], obf_id: str, salt: str, preserve) -> dict[str, str]:
    """Each of `files` obfuscated with the rename-back check; the ones that changed. A
    refused file refuses the variant: ObfuscationRefused names it, with `files` set to the
    rewrites so far and the refused one."""
    out: dict[str, str] = {}
    for rel, text in files.items():
        try:
            r = apply_obfuscator(text, obf_id, salt=salt, preserve=preserve)
        except ObfuscationRefused as exc:
            refused = ObfuscationRefused(f"{rel}: {exc}")
            refused.files = {**out, **({rel: exc.new_source} if getattr(exc, "new_source", None) else {})}
            raise refused from exc
        if r.new_source != text:
            out[rel] = r.new_source
    return out


def _emit_obfs(seed, sandbox, parent_id, source, poc_py, status, justification,
               out_dir, synth, metrics_obfs, recorder=None, run_id=None,
               parent_program_id=None, wrapper_override=None,
               parent_name: str = "synth", extra_overrides=None,
               vcnp: dict | None = None, library=None,
               salt: str | None = None,
               fixed_run_on: bool = False) -> list[bool]:
    # Each obfuscation gets the runs of the sample it rewrites
    # (wiki/decisions/2026-11-25-full-runs-and-vstat-rule.md): the attack run and the
    # harmless run, checked against its parent class's row of Table 2 (decision
    # 2026-12-21-vdyn-chain-observations). With `fixed_run_on` (off by default), an affected one also gets
    # the fixed run, recorded only (#186). A not_affected one shows no effect, so it has
    # none to remove: `fixed_run: n/a`.
    # `salt`: the names the obfuscators make are hashed with it; the parent's id in
    # the build --reuse-app reuses (`_reused_sample_id`), else `parent_id`.
    # `parent_name` is the parent program's lineage folder; each obfuscation is
    # written to <out_dir>/<store>/<parent_name>.obf-<obfuscator id>/.
    # `wrapper_override` = (rel_path, content) of a transitive mutant's MUTATED
    # wrapper M. Obfuscation rewrites app.py and, for a provided app, its other files
    # that call the location (`others` below), never M, so M is unchanged across the
    # loop; we archive the same mutated M with each obfuscation program. The
    # mutated M is already staged in sandbox.workdir by the caller, so V_dyn/
    # V_stat/V_spec see it -- this only threads it into the on-disk archive.
    # `extra_overrides`: every other file the mutant rewrote or ships (CNP's
    # manifest, VCCA's benign file), archived with each obfuscation too.
    # `vcnp` / `library` = (files, site): a VCNP mutant's record and rewritten
    # library, verified and archived with each obfuscation as with the mutant.
    # app.py is never among them: it is the obfuscation's own source. A real app's
    # mutant lists app.py when it holds a call (#109), and archiving it would write
    # the mutant's app.py over the obfuscated one that was verified (#124 review).
    obf_overrides = {k: v for k, v in {
        **({wrapper_override[0]: wrapper_override[1]} if wrapper_override else {}),
        **(extra_overrides or {})}.items() if k != "app.py"} or None
    # A provided app: its other files that call the location are obfuscated with app.py
    # (C3 audit M3), staged in the workdir for V and restored after, archived with the variant.
    others = obf_app_files(seed, sandbox, source, extra_overrides)
    preserved = []
    expect_affected = status == VexStatus.affected
    # For a method-call sink (`receiver.method`, e.g. httpx `client.get`) keep the
    # receiver identifier out of rename_locals: it is part of the sink the
    # verifiers key on, so renaming it would defeat V_spec/V_stat on an otherwise
    # label-preserving variant. No-op for module-level sinks.
    # A transitive app is matched by its wrapper call (`reach_via`, e.g. `converter.convert`),
    # whose receiver can be a local variable too: keep it as well (#203 review).
    from vexds.build.obfuscate import sink_receiver
    loc = seed.cve.location
    preserve = {r for c in (loc.fq_call, *loc.reach_via) if (r := sink_receiver(c))} or None
    # A twin tests the label only if it is the parent with names changed (the
    # rename-back check, inside apply_obfuscator) and its app ran. One that fails
    # either is not a sample: it goes to D_rej as `obf_refused` (code, rejection.json,
    # a program row, no sample.json; Jawed, 2026-11-26), and metrics.json keeps a
    # `refused` entry with the reason, which the counts below skip (P11).
    refuse = dict(seed=seed, parent_name=parent_name, poc_py=poc_py,
                  expect_affected=expect_affected, justification=justification,
                  parent_program_id=parent_program_id, extra_file_overrides=obf_overrides)
    for obf_id in supported_obfuscators():
        obf = None
        try:
            obf = apply_obfuscator(source, obf_id, salt=salt or parent_id, preserve=preserve)
            rewritten = _obfuscate_files(others, obf_id, salt or parent_id, preserve)
        except ObfuscationRefused as exc:
            log.warning("  obf %s refused: %s", obf_id, exc)
            metrics_obfs.append({"parent": parent_id, "obfuscator": obf_id,
                                 "refused": str(exc)[:600]})
            files = getattr(exc, "files", None)
            _refuse_variant(recorder, run_id, out_dir, obf_id=obf_id,
                            source=obf.new_source if files is not None else exc.new_source,
                            reason=str(exc)[:600],
                            **{**refuse, "extra_file_overrides": {**(obf_overrides or {}), **files}
                               if files else obf_overrides})
            continue
        except Exception as exc:  # noqa: BLE001
            log.warning("  obf %s skipped: %s", obf_id, exc)
            continue
        if obf.new_source == source and not rewritten:
            continue
        var_overrides = {**(obf_overrides or {}), **rewritten} or None
        var_refuse = {**refuse, "extra_file_overrides": var_overrides}
        staged_old: dict[Path, bytes | None] = {}
        try:
            # staged inside the try: a write that fails puts back the files already written
            for rel, text in rewritten.items():
                dst = sandbox.workdir / rel
                staged_old[dst] = dst.read_bytes() if dst.exists() else None
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(text)
            tv = time.monotonic()
            v = verify_twin(lambda: verify(
                sandbox, seed, obf.new_source, expect_affected=expect_affected,
                justification=None if expect_affected else justification,
                vcnp=vcnp), obf_id)
            vs = round(time.monotonic() - tv, 3)
            fixed_reading = (fixed_run(sandbox, seed)
                             if expect_affected and fixed_run_on and v.admitted
                             and not getattr(v, "infra_error", None) and v.v_dyn.runnable else None)
        finally:
            for path, pristine in staged_old.items():     # the next variant, and the mutants,
                if pristine is None:                       # start from the program's own files
                    path.unlink(missing_ok=True)
                else:
                    path.write_bytes(pristine)
        # Docker failed twice: nothing is known about the twin, so it is not
        # recorded as a broken rewrite ("not runnable") but as what happened.
        if getattr(v, "infra_error", None):
            log.warning("  obf %s refused: verify errored twice (%s)", obf_id, v.infra_error)
            metrics_obfs.append({"parent": parent_id, "obfuscator": obf.obfuscator_id,
                                 "refused": "infrastructure error",
                                 "detail": v.infra_error[:600], "verify_s": vs})
            continue
        # The parent was admitted, so its app ran; a twin whose app did not start
        # is a broken rewrite, and its verdict says nothing about the label. It is
        # refused before anything is kept: verify() writes only into the sandbox (the
        # program under test, its trace), and _archive_program, write_library,
        # write_sample and the recorder all come after this test.
        if not v.v_dyn.runnable:
            log.warning("  obf %s refused: the app did not run (%s)", obf_id,
                        v.v_dyn.detail[:200])
            metrics_obfs.append({"parent": parent_id, "obfuscator": obf.obfuscator_id,
                                 "refused": "not runnable",
                                 "detail": v.v_dyn.detail[:600], "verify_s": vs})
            _refuse_variant(recorder, run_id, out_dir, obf_id=obf.obfuscator_id,
                            source=obf.new_source, reason="not runnable",
                            detail=v.v_dyn.detail[:600], verdict=v, **var_refuse)
            continue
        # The fixed run fired at the twin's program, staged above.
        fixed = FIXED_NA
        fixed_rec: dict = {}
        if fixed_reading is not None:
            fixed_rec = fixed_run_record(fixed_reading)
            fixed = fixed_rec.pop("fixed_run")
            record_fixed_reading(v, fixed_reading)
        vs = round(time.monotonic() - tv, 3)
        sid = fresh_sample_id()
        obf_status = status if v.admitted else VexStatus.under_investigation
        obf_just = justification if v.admitted else None
        obf_store = progstore.store_of(v.admitted, held_out=True)
        obf_dir = progstore.store_path(out_dir, obf_store, progstore.lineage_name(
            "obfuscate", obf.obfuscator_id, parent=parent_name))
        obf_pid = _archive_program(
            recorder, run_id, "obfuscate", obf_dir, seed=seed, source=obf.new_source,
            poc_py=poc_py, expect_affected=expect_affected,
            justification=None if expect_affected else justification,
            parent_program_id=parent_program_id, transform=obf.obfuscator_id,
            extra_file_overrides=var_overrides, store=obf_store,
            rejection=None if v.admitted else rejmod.verified("obfuscate", v))
        if library is not None:
            progstore.write_library(obf_dir, library[0], vcnp, library[1])
        path = write_sample(make_sample(
            seed=seed, sample_id=sid, program_source=obf.new_source,
            poc_py=synth.poc_py,
            status=obf_status,
            justification=obf_just, breakdown=v,
            synth=synth.provenance(),
            obfuscation={"parent_sample_id": parent_id, "obfuscator_id": obf.obfuscator_id,
                         "description": obf.description, "label_preserved": v.admitted,
                         "salt": salt or parent_id},
            held_out=True,
        ), obf_dir)
        if recorder is not None:
            vid = recorder.record_verdict(obf_pid, expect_affected=expect_affected, breakdown=v)
            recorder.record_sample(sid, program_id=obf_pid, verdict_id=vid,
                                   status=obf_status, justification=obf_just,
                                   held_out=True, json_path=path)
        preserved.append(v.admitted)
        metrics_obfs.append({"parent": parent_id, "obfuscator": obf.obfuscator_id,
                             "label_preserved": v.admitted, "verify_s": vs,
                             "baseline": baseline_state(v), "fixed_run": fixed, **fixed_rec,
                             **({"files": ["app.py", *sorted(rewritten)]
                                 if obf.new_source != source else sorted(rewritten)} if others else {})})
    return preserved


def _repo_rel(path: Path) -> Path:
    """`path` relative to the repo root when it lies inside it, else absolute.

    Seed app paths resolve against the repo root but may also be absolute
    (sandbox.resolve_repo_path), so an --out outside the checkout still works.
    """
    try:
        return path.relative_to(REPO_ROOT)
    except ValueError:
        return path


def _recorded_path(path: Path, anchor: Path | None = None) -> str:
    """A path as written into sample.json or a run record, with no host path (and
    no user name) in it (PR #33 review). Repo-relative when inside the checkout.
    Outside it, relative to `anchor`'s parent when `anchor` is given and contains
    the path (`<dataset>/<seed_id>/synth/code`), else only the last part."""
    rel = _repo_rel(path.resolve())
    if not rel.is_absolute():
        return str(rel)
    if anchor is not None:
        try:
            return str(Path(anchor.name) / path.resolve().relative_to(anchor.resolve()))
        except ValueError:
            pass
    return str(Path(rel.name))


def _reused(reuse_root: Path, seed_id: str, target: str) -> TargetProvenance:
    """--reuse-app: the provenance of `target`, copied from <reuse_root>/<seed_id>: the
    record that build's synth sample.json holds for it, unchanged, so the reused
    program's record is the generating build's (null fields when that build kept none;
    wiki/decisions/2026-12-03-carry-provenance.md). Where the code came from stays in
    the attempt's `reused_from` in metrics.json."""
    sample = progstore.find_program_dir(reuse_root / seed_id, "synth") / progstore.SAMPLE_FILE
    entry = None
    if sample.is_file():
        prov = json.loads(sample.read_text()).get("provenance") or {}
        entry = (prov.get("synth") or {}).get(target)
    return TargetProvenance.reused(entry)


#: The pyproject.toml the builder gives SYNTH's wrapper M: M declares L, so the
#: dependency graph reads app -> M -> L (handoff/2026-11-05-transitive-m-as-dependency).
#: Every M is version 1.0; which M an image runs is in its tag (sandbox.app_closure_key).
#: M declares L with a lower bound only (`_floor`).
M_PYPROJECT = """[build-system]
requires = ["setuptools>=61"]
build-backend = "setuptools.build_meta"

[project]
name = "{name}"
version = "1.0"
dependencies = ["{library}>={floor}"]
"""


def _floor(version: str) -> str:
    """The lower bound M declares on L: L's major.minor (`5.3` for 5.3.1), as a real
    library declares a range. The exact version is in the lock and the image, not in
    M's metadata (Mohannad's #108 review)."""
    return ".".join(version.split(".")[:2])


def _package_wrapper(seed, files: dict) -> tuple[dict, dict]:
    """Split a SYNTH closure into the app's files and its wrapper M packaged as a
    dependency: `(app files, {"<dist>/<path>": content})`, where M is every file
    under the first `reach_via` wrapper's top package (`config_ingest/` for
    `config_ingest.parse_config`, or a `config_ingest.py` module) and `<dist>` its
    distribution name (`config-ingest`), with `M_PYPROJECT`. No M found (or no
    `reach_via`): every file stays the app's."""
    via = seed.cve.location.reach_via
    if not via:
        return dict(files), {}
    pkg = via[0].split(".")[0]
    dist = pkg.replace("_", "-")
    app, m = {}, {}
    for rel, content in files.items():
        safe = safe_relpath(rel)
        (m if safe.split("/")[0] in (pkg, f"{pkg}.py") else app)[safe] = content
    if not m:
        return app, {}
    deps = {f"{dist}/{rel}": content for rel, content in m.items()}
    deps[f"{dist}/pyproject.toml"] = M_PYPROJECT.format(
        name=dist, library=progstore._purl_pkg_name(seed.library.purl),
        floor=_floor(seed.library.version))
    return app, deps


def _stage_closure(seed, stage: Path, files: dict, lock_src: Path) -> tuple[Path, Path, Path | None]:
    """Write a P->M->L closure to `<stage>`: the app's files to `code/`, its pinned
    lock file to `requirements.lock`, and the wrapper M packaged as a dependency to
    `deps/<dist>/` (`_package_wrapper`); returns the three paths (deps None when
    there is no M to package).

    The code dir is always named `code`: the app-image cache key is the source
    dir's name, the lock file hash and M's hash (sandbox.app_closure_key), so an
    attempt and the admitted closure at `<seed>/synth/code/` share one image only
    when they have the same M."""
    if stage.exists():
        shutil.rmtree(stage)
    app, packaged = _package_wrapper(seed, files)
    code = stage / progstore.CODE_DIR
    code.mkdir(parents=True)
    deps = stage / progstore.DEPS_DIR if packaged else None
    for root, part in ((code, app), (deps, packaged)):
        for rel, content in part.items():
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content)
    lock = stage / progstore.LOCK_FILE
    shutil.copy(lock_src, lock)
    return code, lock, deps


def _retarget(seed, code: Path, lock: Path, deps: Path | None = None):
    """A copy of `seed` whose app closure is `code` + `lock` (+ the packaged M in
    `deps`). (It used to also carry the generated payload in `canonical_payload`;
    that field is no longer read -- decision 2 -- and the PoC is a script stored
    beside the closure.)"""
    tseed = seed.model_copy(deep=True)
    tseed.app.source = str(_repo_rel(code)) + "/"
    tseed.app.lockfile = str(_repo_rel(lock))
    tseed.app.deps = str(_repo_rel(deps)) + "/" if deps is not None else None
    return tseed


def _synthetic_app(seed, lock: Path):
    """A copy of a synthetic transitive seed with the `app:` block its seed file
    leaves out (#111): `lock` as the closure's lock file and L pinned at the seed's
    version (the fixed run swaps the pin). SYNTH's closure then replaces `source`
    and adds the packaged M (`_retarget`), so the image, CNP, replay and manifests
    read it as they read any staged closure. Only a real project (`consumer:
    provided`) writes `app:` in its seed file."""
    from vexds.spec.models import AppSpec
    from vexds.sandbox.docker import _purl_pkg_name
    tseed = seed.model_copy(deep=True)
    tseed.app = AppSpec(source=str(_repo_rel(lock.parent)) + "/", lockfile=str(_repo_rel(lock)),
                        library_pin=f"{_purl_pkg_name(seed.library.purl)}=={seed.library.version}")
    return tseed


def _freeze_dependencies(seed, stage: Path) -> Path:
    """Resolve the seed's library with today's dependencies, as a direct seed's image
    does, and freeze the result to `<stage>/requirements.lock` (sandbox
    `freeze_cve_image`). The admitted closure keeps it in shared/, so a replay gets
    the same versions. A direct seed's admitted parent freezes straight into its
    shared/: the per-CVE image it was verified in is already built, so this only
    reads it, once per seed; replay installs that lock, requirements.txt is unchanged
    (wiki/decisions/2026-11-10-direct-replay-lock.md)."""
    from vexds.sandbox import docker as dockersandbox
    stage.mkdir(parents=True, exist_ok=True)
    lock = stage / progstore.LOCK_FILE
    lock.write_text(dockersandbox.freeze_cve_image(
        seed.library.purl, seed.library.version, extra_reqs=seed.library.extra_reqs,
        python_version=seed.library.python_version, lockfile=seed.library.lockfile))
    return lock


def _keep_seed_lock(seed_folder: Path | None, frozen: Path) -> Path | None:
    """A synthesized v2 seed with no lock of its own keeps the frozen lock of its admitted
    parent (`frozen`, the build's shared/requirements.lock) beside its seed.yaml, to be
    committed with it: the next build installs it instead of resolving today
    (wiki/decisions/2026-12-23-seed-lock.md). An existing lock is never overwritten.
    Returns the path written, else None."""
    if seed_folder is None:
        return None
    dst = seed_folder / SEED_LOCK_FILE
    text = frozen.read_text()
    try:
        with open(dst, "x") as fh:
            fh.write(text)
    except FileExistsError:
        return None
    log.info("  seed lock written: %s (commit it with the seed)", dst)
    return dst


def _promote_closure(seed, out_dir: Path, code: Path, lock: Path, deps: Path | None = None):
    """Move an admitted closure into the dataset: code -> <seed>/D/synth/code/,
    lock file -> <seed>/shared/requirements.lock, the packaged M ->
    <seed>/shared/deps/. Returns the seed retargeted at the promoted copy (what
    the sandbox, mutations and archive then use)."""
    final_code = (progstore.store_path(out_dir, progstore.STORE_D, "synth")
                  / progstore.CODE_DIR).resolve()
    final_lock = (out_dir / progstore.SHARED_DIR / progstore.LOCK_FILE).resolve()
    final_deps = (out_dir / progstore.SHARED_DIR / progstore.DEPS_DIR).resolve()
    if final_code.exists():
        shutil.rmtree(final_code)
    final_code.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(code, final_code)
    final_lock.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(lock, final_lock)
    if deps is not None and deps.resolve() != final_deps:
        shutil.rmtree(final_deps, ignore_errors=True)
        shutil.copytree(deps, final_deps)
    return _retarget(seed, final_code, final_lock, final_deps if deps is not None else None)


def _write_closure_manifests(tseed, out_dir: Path) -> None:
    """requirements.txt, pyproject.toml and uv.lock for an admitted app whose M is
    packaged (build/manifests.py), from its image's installed versions: a SYNTH
    closure, a reused one, or a staged app with `app.deps`."""
    from vexds.build import manifests
    from vexds.sandbox import docker as dockersandbox
    image = dockersandbox.ensure_app_image(tseed.app, python_version=tseed.library.python_version)
    code = progstore._app_source_dir(tseed)
    files = {p.relative_to(code).as_posix(): p.read_text()
             for p in sorted(code.rglob("*.py")) if p.name not in progstore.POC_SCRIPTS}
    manifests.write_manifests(out_dir, files, image,
                              dockersandbox.effective_pyver(tseed.library.python_version))


def _refuse_a_published_wrapper_name(seed) -> None:
    """M's distribution name must not be a project on PyPI: a scanner would take M for
    it, and anyone could publish the name a sample's requirements point at (Mohannad's
    #108 review: snorkel's `model-registry` is a real project). The name is the seed's
    (`reach_via`), so the seed is refused before any SYNTH call."""
    from vexds.build.manifests import pypi_has_project
    via = seed.cve.location.reach_via
    if not via:
        return
    dist = via[0].split(".")[0].replace("_", "-")
    if pypi_has_project(dist):
        raise ValueError(f"the wrapper package `{dist}` (reach_via {via[0]}) is a project on "
                         f"PyPI: rename it in the seed's reach_via")


def _generate_transitive_closure(seed, out_dir: Path, retry_app: int, retry_poc: int) -> dict:
    """LLM-Synth the WHOLE transitive closure -- P=app.py + M=wrapper package --
    and then its PoC given that closure, for a transitive seed, with retries,
    verifying-affected each pair in a throwaway sandbox built over the generated
    closure (see two_call_loop for what is retried).

    Returns the synth_with_retry-shaped dict. On success `seed` is a temp seed
    retargeted at the generated closure, promoted to <seed>/D/synth/code/ (see
    _promote_closure), so the real sandbox, the mutations, the obfuscations AND
    the program archive all operate on the model's output rather than a staged
    fixture. Rejected attempts are archived under <seed>/D_rej/. On total
    failure `synth` is None and `seed` is unchanged."""
    from vexds.build.context import gather
    _refuse_a_published_wrapper_name(seed)
    stage_root = Path(tempfile.mkdtemp(prefix="vexds-closure-"))
    sandboxes: list = []        # the open candidate's sandbox, read for the PoC context

    @contextmanager
    def candidate(app):
        code, lock, deps = _stage_closure(seed, stage_root / "attempt", app.app_files,
                                          REPO_ROOT / seed.app.lockfile)
        tseed = _retarget(seed, code, lock, deps)
        with open_sandbox(seed.library.purl, seed.library.version,
                          python_version=seed.library.python_version,
                          app_spec=tseed.app) as sb:
            def attempt(pair):
                (sb.workdir / "poc.py").write_text(pair.poc_py)
                return verify(sb, tseed, app.app_py, expect_affected=True)
            sandboxes[:] = [sb]
            yield attempt, (code, lock, deps)

    try:
        # The wrapper M is one of the generated files, which the prompt shows; the
        # library source is the same over every candidate closure, so it is read once.
        out = two_call_loop(seed, retry_app, retry_poc, candidate=candidate,
                            seed_dir=out_dir, poc_context=lambda: gather(seed, sandboxes[0]))
        if out["synth"] is None:
            return {**out, "seed": seed}
        code, lock, deps = out["state"]
        return {"attempts": out["attempts"], "synth": out["synth"],
                "aff_verdict": out["aff_verdict"],
                "seed": _promote_closure(seed, out_dir, code, lock, deps)}
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)


def _stage_frozen_closure(seed, out_dir: Path, reuse_root: Path) -> dict:
    """--reuse-app: re-stage the frozen LLM-synthesized closure archived at
    <reuse_root>/<seed_id>/D/synth/code/ (synth/code/ in a dataset from before the
    stores, such as the freeze) (+ shared/requirements.lock and the PoC script
    shared/poc.py) instead of calling the model again. A dataset built before the PoC
    was a script has no shared/poc.py and cannot be reused. The closure is COPIED into this run's out_dir and the seed
    retargeted at the copy, exactly like _generate_transitive_closure.

    Nothing was generated in this run: each target keeps the record of the build
    that generated it, unchanged (`_reused`); a provided app is `staged`, as a fresh
    build writes it. Token counts are zero (no new LLM call).

    Admission is NOT inherited: the copy is re-verified expect_affected under
    the CURRENT gate. On failure `synth` is None, the copy is removed and `seed`
    is unchanged -- that seed then needs a real re-synth (--synthesize). A closure
    the gate rejects is archived in D_rej, as a SYNTH attempt is."""
    frozen = reuse_root / seed.seed_id
    src_code = progstore.find_program_dir(frozen, "synth") / progstore.CODE_DIR
    src_lock = frozen / progstore.SHARED_DIR / progstore.LOCK_FILE
    src_poc_py = frozen / progstore.SHARED_DIR / "poc.py"
    if not (src_code.is_dir() and src_lock.is_file() and src_poc_py.is_file()):
        raise FileNotFoundError(
            f"--reuse-app: no frozen closure under {frozen} (expected synth/code/ "
            f"+ shared/requirements.lock + shared/poc.py)")
    poc_py = src_poc_py.read_text()
    src_deps = frozen / progstore.SHARED_DIR / progstore.DEPS_DIR
    tseed = _promote_closure(seed, out_dir, src_code, src_lock,
                             src_deps if src_deps.is_dir() else None)
    gen_code = progstore.store_path(out_dir, progstore.STORE_D, "synth") / progstore.CODE_DIR
    app_py = (gen_code / "app.py").read_text()
    # A real project is staged from its seed, whatever the reused build recorded.
    app_prov = (TargetProvenance.staged() if is_provided_app(seed)
                else _reused(reuse_root, seed.seed_id, TARGET_APP))
    synth = SynthResult(
        app_files={"app.py": app_py}, poc_py=poc_py,
        per_target={TARGET_APP: app_prov,
                    TARGET_POC: _reused(reuse_root, seed.seed_id, TARGET_POC)})

    rec = {"attempt": 0, "ok_synth": True, "admitted": False, "synth_s": 0.0,
           "verify_s": None, "prompt_tokens": 0, "completion_tokens": 0,
           "poc_kind": synth.poc_kind, "error": None, "reused_from": _recorded_path(src_code, reuse_root)}

    def _unstage():
        drop_promoted_closure(out_dir)

    tv = time.monotonic()
    try:
        with open_sandbox(seed.library.purl, seed.library.version,
                          python_version=seed.library.python_version,
                          app_spec=tseed.app) as sb:
            _stage_poc(sb, synth)
            v = verify(sb, tseed, app_py, expect_affected=True)
    except Exception as exc:  # noqa: BLE001
        rec["verify_s"] = round(time.monotonic() - tv, 3)
        rec["error"] = f"verify: {type(exc).__name__}: {exc}"[:200]
        log.warning("  frozen-closure verify errored: %s", rec["error"])
        _unstage()
        return {"attempts": [rec], "synth": None, "aff_verdict": None, "seed": seed}
    rec["verify_s"] = round(time.monotonic() - tv, 3)
    rec["admitted"] = v.admitted
    rec["baseline"] = baseline_state(v)
    log.info("  frozen closure %s: admitted=%s (V %.1fs)",
             src_code, v.admitted, rec["verify_s"])
    if not v.admitted:
        rec["blame"] = blame(v)
        reject_by_fixed_run(out_dir, 0, synth, dbmod.verdict_summary(v), cause=None,
                            blamed=rejmod.blamed(rec["blame"]), reused=True)
        return {"attempts": [rec], "synth": None, "aff_verdict": None, "seed": seed}
    return {"attempts": [rec], "synth": synth, "aff_verdict": v, "seed": tseed}


def reuse_affected(seed, sandbox, reuse_root: Path, seed_dir: Path | None = None) -> dict:
    """--reuse-app for a direct seed: re-stage the parent admitted in a previous
    build (<reuse_root>/<seed_id>/D/synth/code/, or synth/code/ before the stores,
    + shared/poc.py) instead of calling
    the model, so the mutations can be rebuilt on the same parents through
    `vexds build` (#57 review, point 8). Admission is NOT inherited: the copy is
    re-verified expect_affected under the CURRENT gate. Returns the same shape as
    synth_with_retry; each target keeps the record of the build that generated it
    (`_reused`)."""
    frozen = Path(reuse_root) / seed.seed_id
    src_code = progstore.find_program_dir(frozen, "synth") / progstore.CODE_DIR
    src_poc_py = frozen / progstore.SHARED_DIR / "poc.py"
    if not ((src_code / "app.py").is_file() and src_poc_py.is_file()):
        raise FileNotFoundError(
            f"--reuse-app: no admitted parent under {frozen} (expected synth/code/app.py "
            f"+ shared/poc.py)")
    app_files = {str(p.relative_to(src_code)): p.read_text()
                 for p in sorted(src_code.rglob("*"))
                 if p.is_file() and "__pycache__" not in p.parts}
    for rel, text in app_files.items():
        dst = sandbox.workdir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(text)
    synth = SynthResult(
        app_files=app_files, poc_py=src_poc_py.read_text(),
        per_target={TARGET_APP: _reused(Path(reuse_root), seed.seed_id, TARGET_APP),
                    TARGET_POC: _reused(Path(reuse_root), seed.seed_id, TARGET_POC)})
    _stage_poc(sandbox, synth)
    t = time.monotonic()
    v = verify(sandbox, seed, synth.app_py, expect_affected=True)
    rec = {"attempt": 0, "ok_synth": True, "admitted": v.admitted, "synth_s": 0.0,
           "verify_s": round(time.monotonic() - t, 3), "prompt_tokens": 0,
           "completion_tokens": 0, "error": None, "poc_kind": synth.poc_kind,
           "baseline": baseline_state(v), "reused_from": _recorded_path(src_code, reuse_root)}
    if not v.admitted:
        rec["blame"] = blame(v)
        if seed_dir is not None:
            progstore.write_rejected(seed_dir, 0, files=app_files, poc_py=synth.poc_py,
                                     verdict=dbmod.verdict_summary(v),
                                     blamed=rejmod.blamed(rec["blame"]), reused=True)
    log.info("  reused parent %s: admitted=%s (V %.1fs)", src_code, v.admitted, rec["verify_s"])
    return {"attempts": [rec], "synth": synth if v.admitted else None,
            "aff_verdict": v, "seed": seed}


def _stage_poc(sandbox, synth) -> None:
    """Put a program's PoC script where V_dyn looks for it: poc.py in the sandbox
    workdir. A sandbox opened over a closure starts without one, and the same
    workdir then serves the affected program, every mutant and every obfuscation."""
    if synth.poc_py is not None:
        (sandbox.workdir / "poc.py").write_text(synth.poc_py)


def _with_reach_via(seed, via: list[str]):
    """The seed with its wrapper named (a copy; the seed file keeps `reach_via: []`)."""
    named = seed.model_copy(deep=True)
    named.cve.location.reach_via = list(via)
    return named


def _reused_reach_via(frozen: Path) -> list[str]:
    """The wrapper name a previous build chose for this seed, from its seed.json."""
    path = frozen / progstore.SEED_FILE
    try:
        via = json.loads(path.read_text())["cve"]["location"]["reach_via"]
    except (OSError, ValueError, KeyError) as exc:
        raise FileNotFoundError(f"--reuse-app: no wrapper name in {path} ({exc})") from None
    if not via:
        raise ValueError(f"--reuse-app: {path} names no wrapper (reach_via is empty)")
    return list(via)


def _reused_sample_id(reuse_from: Path | None, seed_id: str, lineage: str) -> str | None:
    """The sample id `lineage`'s program had in the build --reuse-app reuses, or None.
    Its obfuscations are salted with it, so they come out byte-identical to that
    build's and a generator's verdicts on them still hold (2026-11-25; checked on the
    266 twins of rebuild-2026-11-22). None (no reuse, or no admitted program there):
    the fresh sample id is the salt, as before."""
    if reuse_from is None:
        return None
    path = progstore.find_program_dir(Path(reuse_from) / seed_id, lineage) / "sample.json"
    try:
        return json.loads(path.read_text())["sample_id"]
    except (OSError, ValueError, KeyError):
        return None


def run_seed(seed_id: str, out_root: Path, retry_app: int, retry_poc: int, cost_in, cost_out,
             recorder=None, synthesize: bool = False,
             reuse_from: Path | None = None, fixed_run_on: bool = False) -> dict:
    seed_src = _seed_path(seed_id)
    seed = load_seed(seed_src)
    out_dir = out_root / seed.seed_id
    # Where the admitted parent's frozen lock is kept for the next build: the folder of
    # a synthesized v2 seed without a lock (a provided app brings its own lockfile).
    lock_home = (seed_src if seed_src.is_dir() and seed.app is None
                 and seed.library.lockfile is None else None)
    if is_transitive(seed) and seed.app is None and not synthesize and reuse_from is None:
        raise ValueError(f"{seed.seed_id}: a synthetic transitive seed has no app to stage; "
                         "build it with --synthesize or --reuse-app")
    if reuse_from is not None and \
            out_dir.resolve() == (Path(reuse_from) / seed.seed_id).resolve():
        raise ValueError(
            "--reuse-app source and --out are the same dataset; rerunning in "
            "place would delete the frozen closures -- use a fresh --out")
    if out_dir.exists():
        # Its programs are indexed in vexds.db; wiping the folder would leave
        # rows pointing at nothing. Rebuild a seed into a fresh --out.
        raise FileExistsError(
            f"{out_dir} already exists; build into a fresh --out (or remove it "
            f"and its runs from vexds.db)")
    log.info("=== %s | %s | %s | %s ===", seed.seed_id, seed.cve.id,
             ",".join(seed.cve.cwe), seed.category.value)
    # A transitive seed whose wrapper M is not named yet (#37): SYNTH names it now,
    # checked against PyPI, before any app is written; with --reuse-app, the name the
    # reused build chose. One name for the whole build.
    wrapper_name = None
    if is_transitive(seed) and not seed.cve.location.reach_via:
        if reuse_from is not None:
            seed = _with_reach_via(seed, _reused_reach_via(Path(reuse_from) / seed.seed_id))
        else:
            wrapper_name = choose_wrapper_name(seed)
            wrapper_name["cost_usd"] = _cost(wrapper_name["prompt_tokens"],
                                             wrapper_name["completion_tokens"], cost_in, cost_out)
            seed = _with_reach_via(seed, [wrapper_name["reach_via"]])
            log.info("  wrapper named %s (%s)", wrapper_name["reach_via"],
                     "; ".join(f"{t['name']}: {t['refused']}" for t in wrapper_name["tries"]
                               if t["refused"]) or "first try")
    out_dir.mkdir(parents=True, exist_ok=True)

    run_id = None      # per-seed DB run; opened once Synth admits a program
    synth_pid = None
    m = {"seed_id": seed.seed_id, "cve": seed.cve.id, "cwe": seed.cve.cwe,
         "category": seed.category.value, "sink": seed.cve.location.fq_call,
         **({"wrapper_name": wrapper_name} if wrapper_name else {}),
         "synth": {}, "mutants": [], "obfuscations": [],
         "counts": {}, "wall_s": None}
    t_seed = time.monotonic()

    # Two different questions, which used to share one variable (PR #33 review):
    # is there a STAGED app (sandbox setup, staging the affected program), and is
    # the seed TRANSITIVE (generate or reuse a wrapper closure). A synthetic
    # transitive seed's file has no `app:` block (#111): it is made here, around
    # the reused closure's lock or a fresh freeze of today's dependencies. A staged
    # app (a real project, or a hand-written fixture) brings its own.
    transitive = is_transitive(seed)
    freeze_dir = None
    if transitive and seed.app is None:
        if reuse_from is not None:
            seed = _synthetic_app(seed, Path(reuse_from) / seed.seed_id
                                  / progstore.SHARED_DIR / progstore.LOCK_FILE)
        else:                                   # --synthesize (run_seed refused neither)
            freeze_dir = Path(tempfile.mkdtemp(prefix="vexds-freeze-"))
            seed = _synthetic_app(seed, _freeze_dependencies(seed, freeze_dir))
    has_app = seed.app is not None

    # LLM-Synth transitive mode: generate the whole P->M->L closure (app.py +
    # wrapper M + PoC) up front and retarget the seed at it, so the sandbox,
    # mutations, obfuscations and the DB archive all operate on the model's
    # output instead of the committed hand-authored fixture. --reuse-app
    # re-stages a frozen closure from a previous run instead of generating.
    pre_sr = None
    if transitive and reuse_from is not None:
        pre_sr = _stage_frozen_closure(seed, out_dir, reuse_from)
        seed = pre_sr["seed"]
    elif transitive and synthesize:
        pre_sr = _generate_transitive_closure(seed, out_dir, retry_app, retry_poc)
        seed = pre_sr["seed"]
    if freeze_dir is not None:
        # The admitted closure has its own copy of the lock (shared/); on failure
        # the seed is not built further.
        shutil.rmtree(freeze_dir, ignore_errors=True)
    if pre_sr is not None:
        if pre_sr["synth"] is None:
            log.error("  TRANSITIVE-%s FAILED after %d attempts; no samples",
                      "REUSE" if reuse_from is not None else "SYNTH",
                      len(pre_sr["attempts"]))
            m["synth"] = _synth_block(pre_sr["attempts"], None, cost_in, cost_out)
            m["wall_s"] = round(time.monotonic() - t_seed, 3)
            m["counts"] = {"affected": 0, "not_affected": 0, "held_out": 0,
                           "disagreements": 0, "n_samples": 0}
            (out_dir / "metrics.json").write_text(json.dumps(m, indent=2))
            _record_rejected_attempts(recorder, run_id, seed, out_dir, m)
            return m

    sandbox_kwargs = dict(python_version=seed.library.python_version,
                          extra_reqs=seed.library.extra_reqs, lockfile=seed.library.lockfile)
    if has_app:
        # app: mode — stage the pinned closure; no synth (the affected sample IS
        # the staged/synthesized app.py, a faithful transitive fixture).
        sandbox_kwargs = dict(python_version=seed.library.python_version,
                              app_spec=seed.app)
    with open_sandbox(
        seed.library.purl,
        seed.library.version,
        **sandbox_kwargs,
    ) as sandbox:
        if pre_sr is not None:
            sr = pre_sr
        elif has_app:
            # A real direct app is staged from its seed; --reuse-app brings the PoC.
            sr = stage_affected(seed, sandbox, seed_dir=out_dir, retry_poc=retry_poc,
                                reuse_root=reuse_from)
        elif reuse_from is not None:
            sr = reuse_affected(seed, sandbox, reuse_from, seed_dir=out_dir)
        else:
            sr = synth_with_retry(seed, sandbox, retry_app, retry_poc, seed_dir=out_dir)
        synth = sr["synth"]
        aff = sr["aff_verdict"]
        attempts = sr["attempts"]
        n_attempts = len(attempts)
        # The admitted parent came from an earlier build (--reuse-app): a rejection of it
        # below (the comment strip) is rej_reused, as the gate's own is.
        reused_parent = bool(attempts and attempts[-1].get("reused_from"))
        m["synth"] = _synth_block(attempts, synth, cost_in, cost_out)

        # The PoC must be in the workdir from here on: a sandbox opened over a closure
        # starts without one, so a transitive seed's fixed run always read "clean" (#42
        # review), and the mutants and obfuscations need it too.
        if synth is not None:
            _stage_poc(sandbox, synth)
        # The fixed run (#34), off by default and recorded only (#186, Jawed 2026-12-17):
        # the fixed-release run no longer decides admission; `vexds audit fixed` audits
        # the admitted PoCs on a stored build. With --fixed-run, the final parent's reading
        # goes into metrics.json and its verdict, and nothing is rejected for it.
        if synth is not None and fixed_run_on:
            reading = fixed_run(sandbox, seed)
            m.update(fixed_run_record(reading))
            record_fixed_reading(aff, reading)
            log.info("  fixed run (recorded): %s%s%s", m["fixed_run"],
                     f" on {m['fixed_run_installed']}" if m.get("fixed_run_installed") else "",
                     f" ({m['fixed_run_reason']})" if m.get("fixed_run_reason") else "")

        # P12: a synthetic parent loses SYNTH's comments once admitted, before it is
        # archived, mutated and obfuscated (strip_synthetic_parent). A staged app (a
        # real project, a hand-written fixture) keeps its own. A strip that changes
        # the program refuses the seed.
        if synth is not None and not is_provided_app(seed) and (pre_sr is not None or not has_app):
            # A docstring removed re-verifies the parent over the stripped program
            # (reverify_stripped_parent); its verdict becomes the parent's. `synth`
            # stays SYNTH's until the strip is kept, so a refusal archives it unstripped.
            try:
                strip = strip_synthetic_parent(seed, synth, sandbox.workdir)
                m["comments_stripped"] = strip.comments
                m["docstrings_stripped"] = strip.docstrings
                if strip.changed:
                    log.info("  stripped (P12): comments %s, docstrings %s",
                             strip.comments, strip.docstrings)
                install_stripped_m(sandbox, seed, strip.changed)
                if strip.docstrings:
                    aff = reverify_stripped_parent(sandbox, seed, strip, m, fixed_run_on)
                synth = strip.synth
            except CommentStripRefused as exc:
                reject_by_fixed_run(out_dir, attempts[-1]["attempt"] if attempts else 0,
                                    synth, dbmod.verdict_summary(aff),
                                    cause=rejmod.COMMENT_STRIP,
                                    blamed=rejmod.BLAMED_BY_CAUSE[rejmod.COMMENT_STRIP],
                                    detail=str(exc)[:300], reused=reused_parent)
                log.error("  REFUSED by the comment strip (P12): %s; no samples", exc)
                m["synth"]["admitted"] = False
                m["synth"]["rejected_by"] = "comment_strip"
                m["synth"]["error"] = str(exc)[:300]
                synth = None

        if synth is None:
            if not m["synth"].get("rejected_by"):
                log.error("  SYNTH FAILED after %d attempts; no samples", n_attempts)
            m["wall_s"] = round(time.monotonic() - t_seed, 3)
            m["counts"] = {"affected": 0, "not_affected": 0, "held_out": 0,
                           "disagreements": 0, "n_samples": 0}
            (out_dir / "metrics.json").write_text(json.dumps(m, indent=2))
            _record_rejected_attempts(recorder, run_id, seed, out_dir, m)
            return m

        # ---- open the DB run now that Synth admitted a program ----
        # (The PoC is already in the workdir, staged after SYNTH admitted it; it serves
        # the affected program, every mutant and every obfuscation.)
        progstore.write_shared(out_dir, seed, poc_py=synth.poc_py)
        if seed.app is None:
            _freeze_dependencies(seed, out_dir / progstore.SHARED_DIR)
        _keep_seed_lock(lock_home, out_dir / progstore.SHARED_DIR / progstore.LOCK_FILE)
        if seed.app is not None and seed.app.deps:
            _write_closure_manifests(seed, out_dir)
        if recorder is not None:
            run_id = recorder.start_run(seed, synth_model=synth.model,
                                        synth_backend=synth.backend)
        synth_dir = progstore.store_path(out_dir, progstore.STORE_D, "synth")
        synth_pid = _archive_program(
            recorder, run_id, "synth", synth_dir, seed=seed, source=synth.app_py,
            poc_py=synth.poc_py, expect_affected=True)

        # ---- affected canonical sample + its obfuscations ----
        aff_id = fresh_sample_id()
        aff_path = write_sample(make_sample(
            seed=seed, sample_id=aff_id, program_source=synth.app_py,
            poc_py=synth.poc_py,
            status=VexStatus.affected, justification=None, breakdown=aff,
            synth=synth.provenance(),
        ), synth_dir)
        if recorder is not None:
            vid = recorder.record_verdict(synth_pid, expect_affected=True, breakdown=aff)
            recorder.record_sample(aff_id, program_id=synth_pid, verdict_id=vid,
                                   status=VexStatus.affected, justification=None,
                                   held_out=False, json_path=aff_path)
        log.info("  admitted affected [%s]", aff_id)
        _emit_obfs(seed, sandbox, aff_id, synth.app_py, synth.poc_py,
                   VexStatus.affected, None, out_dir, synth, m["obfuscations"],
                   recorder=recorder, run_id=run_id, parent_program_id=synth_pid,
                   salt=_reused_sample_id(reuse_from, seed.seed_id, "synth"),
                   fixed_run_on=fixed_run_on)

        # ---- status-changing mutations + their obfuscations ----
        # Transitive (P->M->L) seeds with M in the workdir mutate the WRAPPER file M, not
        # app.py (VCCA excepted: P's call of M.f). Cache
        # M's pristine (rel_path, content) so every mutation transforms a clean
        # copy; each mutant stages its mutated M into the shared sandbox workdir
        # for verification and RESETS it afterwards (see the finally below).
        # None for direct-dep seeds (mutation lives in app.py, no staging needed).
        # A real app (#109) is mutated in every one of its files that calls the
        # location (M is never in its workdir): its pristine files and where the
        # calls are, read once.
        app_pristine = (real_app_files(sandbox.workdir, synth.app_py)
                        if is_provided_app(seed) else None)
        app_sites = (app_sink_sites(app_pristine, seed.cve.location.fq_call,
                                    seed.cve.location.reach_via)
                     if app_pristine is not None else {})
        wrapper_pristine = (resolve_wrapper_file(seed, sandbox.workdir)
                            if app_pristine is None else None)
        # Same idea for the build manifest: `component_not_present` rewrites it,
        # so cache the pristine copy to mutate from and to restore afterwards.
        _manifest_path = sandbox.workdir / "requirements.lock"
        manifest_pristine = (
            ("requirements.lock", _manifest_path.read_text())
            if _manifest_path.is_file() else None
        )
        # The arguments of c_P in the admitted parent's harmless run, and the copies of its
        # file and loopback-URL arguments (D6/P8): VCCA builds its constants from them.
        c_p_calls = parent_c_p_calls(aff, seed)
        c_p_files = parent_c_p_files(c_p_calls, sandbox.workdir)
        # The forms the seed refuses by design (its `skip:`, its profile's `none`), each
        # with why, beside the ones refused while mutating (#109).
        for j, reason in seed.mutation_skips.items():
            m["mutants"].append({"id": f"skip_{j}", "justification": j, "applied": False,
                                 "admitted": False, "mutate_s": None, "verify_s": None,
                                 "skipped": f"seed: {reason}"})
        for spec in seed.mutations:
            entry = {"id": spec.id, "justification": spec.target_justification.value,
                     "applied": False, "admitted": False, "mutate_s": None,
                     "verify_s": None, "skipped": None}
            tm = time.monotonic()
            installed = None                # the seed's installed library (VCNP only)
            try:
                # VCNP rewrites the installed library, the same for a direct and a
                # transitive seed: read it from the seed's image first.
                if spec.target_justification == VexJustification.vulnerable_code_not_present:
                    installed = vcnp_installed(sandbox, seed)
                if app_pristine is not None:
                    calls_only = (spec.target_justification == VexJustification.component_not_present
                                  and cnp_calls_only(sandbox, seed))
                    mut = apply_mutation_files(
                        seed, spec, app_pristine, app_sites,
                        manifest=progstore.build_manifest(seed, sandbox.workdir),
                        c_p_calls=c_p_calls, c_p_files=c_p_files, installed=installed,
                        cnp_call_only=calls_only)
                    # Which files the mutant rewrote, for the per-app table (#109).
                    entry["files"] = sorted(r for r in mut.file_overrides if r in app_pristine)
                    if calls_only:
                        entry["cnp_mode"] = "calls only (M imports without L)"
                elif wrapper_pristine is not None:
                    mut = apply_mutation_transitive(
                        seed, spec, synth.app_py, wrapper_pristine[1], wrapper_pristine[0],
                        manifest=progstore.build_manifest(seed, sandbox.workdir),
                        c_p_calls=c_p_calls, c_p_files=c_p_files, installed=installed)
                else:
                    mut = apply_mutation(
                        synth.app_py, spec, seed,
                        manifest=progstore.build_manifest(seed, sandbox.workdir),
                        c_p_calls=c_p_calls, c_p_files=c_p_files, installed=installed)
                # CNP verifies in an image without the library, VCNP in one with the
                # rewritten library files (the mutation names what changes).
                if mut.uninstall:
                    vsandbox = uninstalled_sandbox(sandbox, mut.uninstall, app_deps_names(seed))
                elif mut.library_files:
                    vsandbox = patched_sandbox(sandbox, seed, mut.library_files, installed["site"])
                else:
                    vsandbox = sandbox
                entry["applied"] = True
                entry["mutate_s"] = round(time.monotonic() - tm, 3)
            except (ValueError, NotImplementedError) as exc:
                entry["skipped"] = str(exc)[:600]     # the reason a form is refused, per app (#109)
                m["mutants"].append(entry)
                log.warning("  mutation %s skipped: %s", spec.id, exc)
                continue

            # Stage a transitive mutant's mutated M into the workdir (V_dyn/V_stat/
            # V_spec read M from there / the container's /app mount); reset to
            # pristine in `finally` so it never leaks into the next mutation.
            wrapper_override = None
            mut_overrides = None
            staged_new: list[Path] = []     # files the mutant adds (D6), removed after it
            staged_old: dict[Path, bytes] = {}   # files it rewrites (a real app's, #109), restored after it
            if mut.wrapper_rel_path is not None:
                wrapper_override = (mut.wrapper_rel_path, mut.wrapper_new_source)
            # `file_overrides` is the general form: the mutated wrapper M plus the
            # files the mutant ships (constant_arg's harmless-run file, D6). The
            # manifest is never among them: component_not_present keeps it as it is
            # and uninstalls L from the image. Staging all of them (not just M) is
            # what lets the verifiers see the mutant's files.
            if mut.file_overrides:
                mut_overrides = dict(mut.file_overrides)
                for rel, content in mut.file_overrides.items():
                    dst = sandbox.workdir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if not dst.exists():
                        staged_new.append(dst)
                    elif dst not in staged_old:
                        staged_old[dst] = dst.read_bytes()
                    if isinstance(content, bytes):       # a VCCA mutant's shipped file (D6/P8)
                        dst.write_bytes(content)
                    else:
                        dst.write_text(content)
            try:
                tv = time.monotonic()
                na = verify(vsandbox, seed, mut.new_source, expect_affected=False,
                            justification=spec.target_justification, vcnp=mut.vcnp)
                entry["verify_s"] = round(time.monotonic() - tv, 3)
                entry["admitted"] = na.admitted
                entry["fixed_run"] = FIXED_NA
                m["mutants"].append(entry)
                mut_store = progstore.store_of(na.admitted, held_out=False)
                mut_dir = progstore.store_path(out_dir, mut_store,
                                               progstore.lineage_name("mutate", spec.id))
                mut_pid = _archive_program(
                    recorder, run_id, "mutate", mut_dir, seed=seed, source=mut.new_source,
                    poc_py=synth.poc_py, expect_affected=False,
                    justification=spec.target_justification,
                    parent_program_id=synth_pid, transform=spec.id,
                    extra_file_overrides=mut_overrides, store=mut_store,
                    rejection=None if na.admitted else rejmod.verified("mutate", na))
                if mut.library_files:
                    progstore.write_library(mut_dir, mut.library_files, mut.vcnp, installed["site"])
                na_id = fresh_sample_id()
                status = VexStatus.not_affected if na.admitted else VexStatus.under_investigation
                na_just = spec.target_justification if na.admitted else None
                na_path = write_sample(make_sample(
                    seed=seed, sample_id=na_id, program_source=mut.new_source,
                    poc_py=synth.poc_py,
                    status=status, justification=na_just,
                    breakdown=na, synth=synth.provenance(),
                    mutation={"from_sample_id": aff_id, "transformation": spec.id,
                              "transformation_class": mut.transformation_class,
                              "target_justification": spec.target_justification.value,
                              **({"benign_values": mut.benign_values}
                                 if mut.benign_values else {})},
                ), mut_dir)
                if recorder is not None:
                    vid = recorder.record_verdict(mut_pid, expect_affected=False, breakdown=na)
                    recorder.record_sample(na_id, program_id=mut_pid, verdict_id=vid,
                                           status=status, justification=na_just,
                                           held_out=False, json_path=na_path)
                log.info("  %s/%s [%s]", status.value, spec.target_justification.value, na_id)
                if na.admitted:
                    _emit_obfs(seed, vsandbox, na_id, mut.new_source, synth.poc_py,
                               VexStatus.not_affected, spec.target_justification,
                               out_dir, synth, m["obfuscations"],
                               recorder=recorder, run_id=run_id, parent_program_id=mut_pid,
                               wrapper_override=wrapper_override, parent_name=mut_dir.name,
                               extra_overrides=mut_overrides, vcnp=mut.vcnp,
                               library=((mut.library_files, installed["site"])
                                        if mut.library_files else None),
                               salt=_reused_sample_id(reuse_from, seed.seed_id, mut_dir.name))
            finally:
                for added in staged_new:
                    added.unlink(missing_ok=True)
                for path, pristine in staged_old.items():
                    path.write_bytes(pristine)
                # Restore pristine M (and the manifest, which a
                # component_not_present mutant rewrites) for the next mutation.
                if wrapper_pristine is not None:
                    (sandbox.workdir / wrapper_pristine[0]).write_text(wrapper_pristine[1])
                if manifest_pristine is not None:
                    (sandbox.workdir / manifest_pristine[0]).write_text(manifest_pristine[1])

    # ---- per-seed counts ----
    n_aff = 1
    n_na = sum(1 for x in m["mutants"] if x["admitted"])
    emitted = emitted_obfs(m)
    n_obf_ok = sum(1 for o in emitted if o["label_preserved"])
    n_obf = len(emitted)
    n_obf_refused = len(m["obfuscations"]) - n_obf
    n_mut_disagree = sum(1 for x in m["mutants"] if x["applied"] and not x["admitted"])
    n_obf_disagree = n_obf - n_obf_ok
    # Only APPLIED mutations write a sample (a skipped mutation `continue`s
    # before write_sample), so the sample count excludes skips; counting
    # len(m["mutants"]) here once inflated N to 118 vs the 117 on disk.
    n_mut_written = sum(1 for x in m["mutants"] if x["applied"])
    n_samples = n_aff + n_mut_written + n_obf
    m["counts"] = {"affected": n_aff, "not_affected": n_na,
                   "held_out": n_obf, "held_out_preserved": n_obf_ok,
                   "held_out_refused": n_obf_refused,
                   "disagreements": n_mut_disagree + n_obf_disagree,
                   "n_samples": n_samples}
    m["wall_s"] = round(time.monotonic() - t_seed, 3)
    _record_rejected_attempts(recorder, run_id, seed, out_dir, m)
    if recorder is not None and run_id is not None:
        recorder.finish_run(run_id, "disagreement" if m["counts"]["disagreements"] else "ok")
    (out_dir / "metrics.json").write_text(json.dumps(m, indent=2))
    log.info("  seed done: affected=%s not_affected=%d/%d obf=%d/%d preserved, wall %.0fs",
             m["synth"]["admitted"], n_na,
             sum(1 for x in m["mutants"] if not x["id"].startswith("skip_")),   # tried, not refused by the seed
             n_obf_ok, n_obf, m["wall_s"])
    return m


def emitted_obfs(m: dict) -> list[dict]:
    """A seed's obfuscation entries that wrote a sample. A `refused` entry (the
    rename-back check failed, the twin's app did not run, or its verify errored
    twice) wrote none."""
    return [o for o in m["obfuscations"] if not o.get("refused")]


def aggregate(per_seed: list[dict], cost_in, cost_out) -> dict:
    # Only seeds whose synth block was populated (a crashed seed has synth={});
    # crashed seeds are surfaced in the output rather than silently dropped.
    crashed = [m.get("seed_id") for m in per_seed
               if m.get("synth", {}).get("n_attempts") is None]
    per_seed = [m for m in per_seed if m.get("synth", {}).get("n_attempts") is not None]
    ok = [m for m in per_seed if m["synth"].get("admitted")]
    # Synth yield: admitted affected / total synth attempts across seeds.
    synth_attempts = sum(m["synth"]["n_attempts"] for m in per_seed)
    synth_admitted = sum(1 for m in per_seed if m["synth"].get("admitted"))
    # Mut yield: admitted not_affected / applied mutations.
    mut_applied = sum(1 for m in per_seed for x in m["mutants"] if x["applied"])
    mut_admitted = sum(1 for m in per_seed for x in m["mutants"] if x["admitted"])
    # Obf yield: label-preserved / obf attempted.
    # A refused obfuscation (P11) wrote no sample and tested no label: not attempted.
    obf_attempted = sum(len(emitted_obfs(m)) for m in per_seed)
    obf_preserved = sum(1 for m in per_seed for o in emitted_obfs(m) if o["label_preserved"])
    obf_refused = sum(len(m["obfuscations"]) for m in per_seed) - obf_attempted

    # Recomputed from the raw per-seed lists rather than the stored
    # counts.n_samples, so re-aggregating a dataset whose per-seed metrics
    # predate the skip-counting fix (117 vs 118) still yields the true N.
    total_samples = sum(
        (1 if m["synth"].get("admitted") else 0)
        + sum(1 for x in m["mutants"] if x["applied"])
        + len(emitted_obfs(m))
        for m in per_seed)
    total_disagree = sum(m["counts"]["disagreements"] for m in per_seed)
    canonical_walls = [m["wall_s"] for m in ok]
    synth_costs = [m["synth"]["cost_usd"] for m in per_seed if m["synth"].get("cost_usd") is not None]

    # Distinct justifications present in admitted not_affected samples.
    justifs = sorted({x["justification"] for m in per_seed for x in m["mutants"] if x["admitted"]})
    retries = [m["synth"]["retries_to_first_affected"] for m in ok
               if m["synth"]["retries_to_first_affected"] is not None]

    return {
        "cost_rate": {"usd_per_mtok_in": cost_in, "usd_per_mtok_out": cost_out},
        "n_seeds": len(per_seed),
        "n_seeds_crashed": len(crashed),
        "crashed_seeds": crashed,
        "n_seeds_synth_admitted": synth_admitted,
        "N_total_samples": total_samples,               # abstract N
        "j_distinct_justifications": len(justifs),       # abstract j
        "justifications": justifs,
        "disagreements_total": total_disagree,           # feeds abstract d
        "disagreement_rate_d": (round(total_disagree / total_samples, 4)
                                if total_samples else None),
        "yields": {
            "Y_synth": round(synth_admitted / synth_attempts, 4) if synth_attempts else None,
            "Y_mut": round(mut_admitted / mut_applied, 4) if mut_applied else None,
            "Y_obf": round(obf_preserved / obf_attempted, 4) if obf_attempted else None,
            "synth_attempts": synth_attempts, "mut_applied": mut_applied,
            "obf_attempted": obf_attempted, "obf_refused": obf_refused,
        },
        # The parents the fixed run ran on (`--fixed-run`): no effect, effect, or no
        # reading and why; recorded only (#186).
        "fixed_run": fixed_run_summary([(m["seed_id"], m.get("fixed_run"), m.get("fixed_run_reason"))
                                        for m in per_seed]),
        "synth_retries_to_first_affected": {
            "per_seed": {m["seed_id"]: m["synth"]["retries_to_first_affected"] for m in per_seed},
            "max": max(retries) if retries else None,
        },
        "cost": {
            "total_synth_usd": round(sum(synth_costs), 4) if synth_costs else None,
            "median_synth_usd_per_admitted": (round(statistics.median(synth_costs), 5)
                                              if synth_costs else None),
            "total_prompt_tokens": sum(m["synth"]["prompt_tokens"] for m in per_seed),
            "total_completion_tokens": sum(m["synth"]["completion_tokens"] for m in per_seed),
        },
        "wall_clock": {
            "median_s_per_admitted_seed": (round(statistics.median(canonical_walls), 1)
                                          if canonical_walls else None),
            "total_s": round(sum(m["wall_s"] for m in per_seed if m["wall_s"]), 1),
        },
    }


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--seeds", default=None,
                    help="comma-separated seed ids, seed .yaml paths or schema v2 seed directories "
                         "(default: every seed in --seeds-dir)")
    ap.add_argument("--seeds-dir", type=Path, default=None,
                    help="directory holding the seed .yaml files and v2 seed directories "
                         "(default: $VEXDS_SEEDS_DIR; one of the two is required "
                         "unless --seeds gives paths)")
    ap.add_argument("--limit", type=int, default=None, help="run only the first N seeds")
    ap.add_argument("--retry-app", type=int, default=5,
                    help="App generations per seed (default 5)")
    ap.add_argument("--retry-poc", type=int, default=3,
                    help="PoC generations per generated app (default 3). A rejection "
                         "blamed on the PoC regenerates only the PoC.")
    ap.add_argument("--synthesize", action="store_true",
                    help="Transitive seeds: LLM-generate the whole P->M->L closure "
                         "(app.py + wrapper M + PoC) instead of staging the committed "
                         "fixture. Non-transitive seeds are unaffected.")
    ap.add_argument("--reuse-app", type=Path, default=None, metavar="DATASET",
                    help="Re-stage the parent a previous build admitted instead of "
                         "calling the model: a transitive seed's frozen closure, a "
                         "direct seed's app, from DATASET/<seed>/synth/code/ (+ shared/) "
                         "(no LLM key needed). The parent is re-verified, and "
                         "mutation/obfuscation/verification/archiving run fresh "
                         "under the current gate. Mutually exclusive with "
                         "--synthesize.")
    ap.add_argument("--cost-in", type=float, default=DEFAULT_COST_IN)
    ap.add_argument("--cost-out", type=float, default=DEFAULT_COST_OUT)
    ap.add_argument("--db", dest="use_db", default=True, action=argparse.BooleanOptionalAction,
                    help="Materialize program bytes + index every sample in <out>/vexds.db (default on; --no-db to skip).")
    ap.add_argument("--fixed-run", dest="fixed_run_on", default=False,
                    action=argparse.BooleanOptionalAction,
                    help="Also fire each admitted affected parent's PoC (and its affected "
                         "variants') with the library at its fixed version, and record the "
                         "reading in metrics.json (default off). It never rejects: the "
                         "fixed-release run is an audit, `vexds audit fixed` (#186).")
    ap.add_argument("--temperature", type=float, default=None,
                    help="SYNTH sampling temperature for both backends (default: each "
                         "backend's own; recorded per target in sample.json)")
    args = ap.parse_args(argv)
    if args.temperature is not None:
        from vexds.build.synth import TEMPERATURE_ENV
        os.environ[TEMPERATURE_ENV] = repr(args.temperature)
    if args.reuse_app is not None:
        if args.synthesize:
            ap.error("--reuse-app and --synthesize are mutually exclusive")
        if args.reuse_app.resolve() == args.out.resolve():
            ap.error("--reuse-app DATASET must differ from --out (an in-place "
                     "rerun would delete the frozen closures)")
        if not args.reuse_app.is_dir():
            ap.error(f"--reuse-app: {args.reuse_app} is not a directory")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-5s %(name)s :: %(message)s")
    logging.getLogger("vexds").setLevel(logging.WARNING)

    global SEEDS_DIR
    if args.seeds_dir is not None:
        SEEDS_DIR = args.seeds_dir
    if not args.seeds and SEEDS_DIR is None:
        ap.error("pass --seeds-dir (or set VEXDS_SEEDS_DIR), or --seeds with seed paths")
    seeds = [s.strip() for s in args.seeds.split(",")] if args.seeds else discover_seeds(SEEDS_DIR)
    if not seeds:
        ap.error(f"no seeds: pass --seeds, or put seed .yaml files or v2 seed directories in {SEEDS_DIR}")
    if args.limit:
        seeds = seeds[:args.limit]
    args.out.mkdir(parents=True, exist_ok=True)

    # Refuse up front rather than crash mid-run: a seed already built into this
    # --out keeps its folder and its DB rows.
    loaded = [load_seed(_seed_path(s)) for s in seeds]
    taken = [s.seed_id for s in loaded if (args.out / s.seed_id).exists()]
    if taken:
        ap.error(f"already built into {args.out}: {', '.join(taken)}; use a fresh --out")
    # V_dyn checks the seed's chain (api_c -> F_c -> H_c -> effect): a seed whose chain
    # is incomplete would have every sample refused (chain_incomplete), so it is
    # refused here, before anything runs.
    incomplete = [problem for s in loaded if (problem := chain_problem(s))]
    if incomplete:
        ap.error("the chain cannot be checked (chain_incomplete): " + "; ".join(incomplete))

    # One shared SQLite index for the whole run: seeds/runs/programs/verdicts/
    # samples land in <out>/vexds.db; each program's code and sample.json live
    # in its lineage folder under <out>/<seed_id>/ (see store/progstore.py).
    recorder = None
    conn = None
    if args.use_db:
        conn = dbmod.connect(args.out / "vexds.db")
        recorder = dbmod.Recorder(conn, args.out)
        log.info("DB index enabled -> %s", args.out / "vexds.db")

    per_seed = []
    try:
        for sid in seeds:
            try:
                per_seed.append(run_seed(sid, args.out, args.retry_app, args.retry_poc,
                                         args.cost_in, args.cost_out, recorder=recorder,
                                         synthesize=args.synthesize,
                                         reuse_from=args.reuse_app,
                                         fixed_run_on=args.fixed_run_on))
            except Exception as exc:  # noqa: BLE001
                log.exception("seed %s crashed: %s", sid, exc)
                per_seed.append({"seed_id": sid, "synth": {}, "mutants": [], "obfuscations": [],
                                 "counts": {"n_samples": 0, "disagreements": 0}, "wall_s": None,
                                 "error": str(exc)[:300]})
    finally:
        if conn is not None:
            conn.close()

    agg = aggregate(per_seed, args.cost_in, args.cost_out)
    (args.out / "rq1_metrics.json").write_text(json.dumps(agg, indent=2))
    log.info("=== RQ1 aggregate ===\n%s", json.dumps(agg, indent=2))


if __name__ == "__main__":
    main()
