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
  <out>/<seed_id>/<lineage>/       one folder per program: synth, mut-<id>,
                                   <parent>.obf-<id>, each with code/ + sample.json
  <out>/<seed_id>/shared/          what the seed's programs share (PoC, lock file)
  <out>/<seed_id>/rejected/        synth attempts that were not admitted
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
import json
import logging
import os
import shutil
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.store import db as dbmod  # noqa: E402
from vexds.store import progstore  # noqa: E402
from vexds.spec.models import VexStatus, load_seed  # noqa: E402
from vexds.build.mutate import apply_mutation, apply_mutation_transitive  # noqa: E402
from vexds.build.obfuscate import apply_obfuscator, supported_obfuscators  # noqa: E402
from vexds.sandbox import open_sandbox  # noqa: E402
from vexds.build.synth import PocBuilderError, run_synth  # noqa: E402
from vexds.build.synth_transitive import run_synth_transitive  # noqa: E402
from vexds.verify import resolve_wrapper_file, verify  # noqa: E402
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
    """Every seed in a seed directory, by file stem (the dataset's seed set).

    The framework ships no seeds; a seed set belongs to a dataset spec.
    """
    return sorted(p.stem for p in seeds_dir.glob("*.yaml"))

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
    """Resolve a seed id (or a direct path to a seed .yaml) to its file."""
    direct = Path(seed_id)
    if direct.suffix in (".yaml", ".yml") and direct.exists():
        return direct
    if SEEDS_DIR is None:
        raise FileNotFoundError(
            f"seed {seed_id!r}: no seeds directory (pass --seeds-dir or set VEXDS_SEEDS_DIR)")
    p = SEEDS_DIR / f"{seed_id.replace('-', '_')}.yaml"
    if not p.exists():
        alt = SEEDS_DIR / f"{seed_id}.yaml"
        p = alt if alt.exists() else p
    return p


def _cost(prompt_tokens, completion_tokens, cost_in, cost_out) -> float | None:
    if prompt_tokens is None and completion_tokens is None:
        return None
    pt = prompt_tokens or 0
    ct = completion_tokens or 0
    return pt / 1e6 * cost_in + ct / 1e6 * cost_out


def _archive_program(recorder, run_id, step, program_dir: Path, *, seed, source,
                     poc_body, expect_affected, justification=None,
                     parent_program_id=None, transform=None,
                     extra_file_overrides=None) -> str | None:
    """Write a program's code into its lineage folder and, with a DB, index it.
    Returns the program_id (None without a DB)."""
    if recorder is not None:
        return recorder.record_program(
            run_id, step, seed=seed, source=source, program_dir=program_dir,
            poc_body=poc_body, expect_affected=expect_affected,
            justification=justification, parent_program_id=parent_program_id,
            transform=transform, extra_file_overrides=extra_file_overrides)
    progstore.materialize(program_dir, source=source, seed=seed,
                          extra_file_overrides=extra_file_overrides)
    return None


def stage_affected(seed, sandbox, seed_dir: Path | None = None) -> dict:
    """app: (transitive) mode — the affected sample is the STAGED app.py (a faithful
    P->M->L fixture); no Synth. Read it, fire the seed's PoC, verify affected.
    Returns the same shape as synth_with_retry with a staged 'synth' stand-in."""
    from types import SimpleNamespace
    app_py = (sandbox.workdir / "app.py").read_text()
    poc_body = seed.cve.exploit.canonical_payload or ""
    (sandbox.workdir / "poc.body").write_text(poc_body)
    synth = SimpleNamespace(
        app_py=app_py, poc_body=poc_body, model="staged-transitive",
        prompt_id="app-mode", backend="staged", poc_kind="http",
        prompt_tokens=0, completion_tokens=0)
    t = time.monotonic()
    v = verify(sandbox, seed, app_py, expect_affected=True)
    if not v.admitted and seed_dir is not None:
        progstore.write_rejected(seed_dir, 0, files={"app.py": app_py}, poc_body=poc_body,
                                 verdict=dbmod.verdict_summary(v))
    rec = {"attempt": 0, "ok_synth": True, "admitted": v.admitted, "synth_s": 0.0,
           "verify_s": round(time.monotonic() - t, 3), "prompt_tokens": 0,
           "completion_tokens": 0, "error": None, "poc_kind": "http"}
    log.info("  staged affected: admitted=%s (V %.1fs)", v.admitted, rec["verify_s"])
    return {"attempts": [rec], "synth": synth if v.admitted else None,
            "aff_verdict": v if v.admitted else None}


def synth_with_retry(seed, sandbox, budget: int, cost_in, cost_out,
                     seed_dir: Path | None = None) -> dict:
    """Loop Synth + affected-V until admitted or the budget is spent.

    Returns a dict with the winning SynthOutput (or None), the affected
    verdict, and per-attempt instrumentation. Each attempt is a fresh LLM
    call (a candidate whose PoC does not fire is dropped, per Algorithm 1);
    a dropped candidate is archived under <seed_dir>/rejected/ when given.
    """
    attempts = []
    winner = None
    aff_verdict = None
    for i in range(budget):
        t0 = time.monotonic()
        rec = {"attempt": i, "ok_synth": False, "admitted": False,
               "synth_s": None, "verify_s": None,
               "prompt_tokens": None, "completion_tokens": None, "error": None}
        try:
            synth = run_synth(seed)
            rec["synth_s"] = round(time.monotonic() - t0, 3)
            rec["ok_synth"] = True
            rec["prompt_tokens"] = synth.prompt_tokens
            rec["completion_tokens"] = synth.completion_tokens
            rec["poc_kind"] = synth.poc_kind
        except (ValueError, PocBuilderError, RuntimeError) as exc:
            rec["synth_s"] = round(time.monotonic() - t0, 3)
            rec["error"] = f"{type(exc).__name__}: {exc}"[:200]
            attempts.append(rec)
            log.warning("  synth attempt %d failed: %s", i, rec["error"])
            continue
        (sandbox.workdir / "poc.body").write_text(synth.poc_body)
        tv = time.monotonic()
        v = verify(sandbox, seed, synth.app_py, expect_affected=True)
        rec["verify_s"] = round(time.monotonic() - tv, 3)
        rec["admitted"] = v.admitted
        attempts.append(rec)
        log.info("  synth attempt %d: admitted=%s (synth %.1fs, V %.1fs)",
                 i, v.admitted, rec["synth_s"], rec["verify_s"])
        if not v.admitted and seed_dir is not None:
            progstore.write_rejected(seed_dir, i, files={"app.py": synth.app_py},
                                     poc_body=synth.poc_body,
                                     verdict=dbmod.verdict_summary(v))
        if v.admitted:
            winner, aff_verdict = synth, v
            break
    return {"attempts": attempts, "synth": winner, "aff_verdict": aff_verdict}


def _emit_obfs(seed, sandbox, parent_id, source, poc_body, status, justification,
               out_dir, synth, metrics_obfs, recorder=None, run_id=None,
               parent_program_id=None, wrapper_override=None,
               parent_name: str = "synth") -> list[bool]:
    # `parent_name` is the parent program's lineage folder; each obfuscation is
    # written to <out_dir>/<parent_name>.obf-<obfuscator id>/.
    # `wrapper_override` = (rel_path, content) of a transitive mutant's MUTATED
    # wrapper M. Obfuscation only rewrites app.py, so M is unchanged across the
    # loop; we archive the same mutated M with each obfuscation program. The
    # mutated M is already staged in sandbox.workdir by the caller, so V_dyn/
    # V_stat/V_spec see it -- this only threads it into the on-disk archive.
    obf_overrides = {wrapper_override[0]: wrapper_override[1]} if wrapper_override else None
    preserved = []
    expect_affected = status == VexStatus.affected
    # For a method-call sink (`receiver.method`, e.g. httpx `client.get`) keep the
    # receiver identifier out of rename_locals: it is part of the sink the
    # verifiers key on, so renaming it would defeat V_spec/V_stat on an otherwise
    # label-preserving variant. No-op for module-level sinks.
    from vexds.build.obfuscate import sink_receiver
    recv = sink_receiver(seed.cve.location.fq_call)
    preserve = {recv} if recv else None
    for obf_id in supported_obfuscators():
        try:
            obf = apply_obfuscator(source, obf_id, salt=parent_id, preserve=preserve)
        except Exception as exc:  # noqa: BLE001
            log.warning("  obf %s skipped: %s", obf_id, exc)
            continue
        if obf.new_source == source:
            continue
        tv = time.monotonic()
        v = verify(sandbox, seed, obf.new_source, expect_affected=expect_affected,
                   justification=None if expect_affected else justification)
        vs = round(time.monotonic() - tv, 3)
        sid = fresh_sample_id()
        obf_status = status if v.admitted else VexStatus.under_investigation
        obf_just = justification if v.admitted else None
        obf_dir = out_dir / progstore.lineage_name(
            "obfuscate", obf.obfuscator_id, parent=parent_name)
        obf_pid = _archive_program(
            recorder, run_id, "obfuscate", obf_dir, seed=seed, source=obf.new_source,
            poc_body=poc_body, expect_affected=expect_affected,
            justification=None if expect_affected else justification,
            parent_program_id=parent_program_id, transform=obf.obfuscator_id,
            extra_file_overrides=obf_overrides)
        path = write_sample(make_sample(
            seed=seed, sample_id=sid, program_source=obf.new_source, poc_body=poc_body,
            status=obf_status,
            justification=obf_just, breakdown=v,
            synth_model=synth.model, synth_prompt_id=synth.prompt_id,
            synth_backend=synth.backend,
            obfuscation={"parent_sample_id": parent_id, "obfuscator_id": obf.obfuscator_id,
                         "description": obf.description, "label_preserved": v.admitted},
            held_out=True,
        ), obf_dir)
        if recorder is not None:
            vid = recorder.record_verdict(obf_pid, expect_affected=expect_affected, breakdown=v)
            recorder.record_sample(sid, program_id=obf_pid, verdict_id=vid,
                                   status=obf_status, justification=obf_just,
                                   held_out=True, json_path=path)
        preserved.append(v.admitted)
        metrics_obfs.append({"parent": parent_id, "obfuscator": obf.obfuscator_id,
                             "label_preserved": v.admitted, "verify_s": vs})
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


def _stage_closure(seed, stage: Path, files: dict, lock_src: Path) -> tuple[Path, Path]:
    """Write a P->M->L closure (app.py + wrapper package) to `<stage>/code/` and
    its pinned lock file to `<stage>/requirements.lock`; returns both paths.

    The code dir is always named `code`: the app-image cache key is the source
    dir's name plus the lock file hash (sandbox.app_closure_key), so every
    attempt and the admitted closure at `<seed>/synth/code/` share one image."""
    if stage.exists():
        shutil.rmtree(stage)
    code = stage / progstore.CODE_DIR
    code.mkdir(parents=True)
    for rel, content in files.items():
        dst = code / rel.lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content)
    lock = stage / progstore.LOCK_FILE
    shutil.copy(lock_src, lock)
    return code, lock


def _retarget(seed, code: Path, lock: Path, poc_body: str):
    """A copy of `seed` whose app closure is `code` + `lock` and whose canonical
    payload is `poc_body`."""
    tseed = seed.model_copy(deep=True)
    tseed.app.source = str(_repo_rel(code)) + "/"
    tseed.app.lockfile = str(_repo_rel(lock))
    tseed.cve.exploit.canonical_payload = poc_body
    return tseed


def _promote_closure(seed, out_dir: Path, code: Path, lock: Path, poc_body: str):
    """Move an admitted closure into the dataset: code -> <seed>/synth/code/,
    lock file -> <seed>/shared/requirements.lock. Returns the seed retargeted at
    the promoted copy (what the sandbox, mutations and archive then use)."""
    final_code = (out_dir / progstore.lineage_name("synth") / progstore.CODE_DIR).resolve()
    final_lock = (out_dir / progstore.SHARED_DIR / progstore.LOCK_FILE).resolve()
    if final_code.exists():
        shutil.rmtree(final_code)
    final_code.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(code, final_code)
    final_lock.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(lock, final_lock)
    return _retarget(seed, final_code, final_lock, poc_body)


def _generate_transitive_closure(seed, out_dir: Path, budget: int) -> dict:
    """LLM-Synth the WHOLE transitive closure -- P=app.py + M=wrapper package +
    PoC -- for a transitive seed, with retries, verifying-affected each attempt
    in a throwaway sandbox built over the generated closure.

    Returns the synth_with_retry-shaped dict. On success `seed` is a temp seed
    retargeted at the generated closure, promoted to <seed>/synth/code/ (see
    _promote_closure), so the real sandbox, the mutations, the obfuscations AND
    the program archive all operate on the model's output rather than a staged
    fixture. Rejected attempts are archived under <seed>/rejected/. On total
    failure `synth` is None and `seed` is unchanged."""
    from types import SimpleNamespace
    stage_root = Path(tempfile.mkdtemp(prefix="vexds-closure-"))
    attempts = []
    try:
        for i in range(budget):
            rec = {"attempt": i, "ok_synth": False, "admitted": False, "synth_s": None,
                   "verify_s": None, "prompt_tokens": 0, "completion_tokens": 0,
                   "poc_kind": None, "error": None}
            t0 = time.monotonic()
            try:
                out = run_synth_transitive(seed)
            except Exception as exc:  # noqa: BLE001
                rec["synth_s"] = round(time.monotonic() - t0, 3)
                rec["error"] = f"synth: {type(exc).__name__}: {exc}"[:200]
                attempts.append(rec)
                log.warning("  transitive-synth attempt %d failed: %s", i, rec["error"])
                continue
            rec["synth_s"] = round(time.monotonic() - t0, 3)
            rec["ok_synth"] = True
            rec["prompt_tokens"] = out.prompt_tokens or 0
            rec["completion_tokens"] = out.completion_tokens or 0
            rec["poc_kind"] = out.poc_kind

            code, lock = _stage_closure(seed, stage_root / "attempt", out.files,
                                        REPO_ROOT / seed.app.lockfile)
            tseed = _retarget(seed, code, lock, out.poc_body)

            tv = time.monotonic()
            try:
                with open_sandbox(seed.library.purl, seed.library.version,
                                  python_version=seed.library.python_version,
                                  app_spec=tseed.app) as sb:
                    (sb.workdir / "poc.body").write_text(out.poc_body)
                    v = verify(sb, tseed, out.files["app.py"], expect_affected=True)
            except Exception as exc:  # noqa: BLE001
                rec["verify_s"] = round(time.monotonic() - tv, 3)
                rec["error"] = f"verify: {type(exc).__name__}: {exc}"[:200]
                attempts.append(rec)
                progstore.write_rejected(out_dir, i, files=out.files, poc_body=out.poc_body,
                                         verdict=None, error=rec["error"])
                log.warning("  transitive-synth verify attempt %d errored: %s", i, rec["error"])
                continue
            rec["verify_s"] = round(time.monotonic() - tv, 3)
            rec["admitted"] = v.admitted
            attempts.append(rec)
            log.info("  transitive-synth attempt %d: admitted=%s (gen %.1fs, V %.1fs, "
                     "wrapper=%s)", i, v.admitted, rec["synth_s"], rec["verify_s"],
                     [k for k in out.files if k != "app.py"])
            if not v.admitted:
                progstore.write_rejected(out_dir, i, files=out.files, poc_body=out.poc_body,
                                         verdict=dbmod.verdict_summary(v))
                continue
            synth = SimpleNamespace(
                app_py=out.files["app.py"], poc_body=out.poc_body, model=out.model,
                prompt_id=out.prompt_id, backend=out.backend, poc_kind=out.poc_kind,
                prompt_tokens=out.prompt_tokens, completion_tokens=out.completion_tokens)
            tseed = _promote_closure(seed, out_dir, code, lock, out.poc_body)
            return {"attempts": attempts, "synth": synth, "aff_verdict": v, "seed": tseed}
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)
    return {"attempts": attempts, "synth": None, "aff_verdict": None, "seed": seed}


def _frozen_provenance(reuse_root: Path, seed_id: str) -> dict:
    """Synth provenance of the frozen closure -- the model/backend/prompt id
    that generated it -- read from the frozen dataset (vexds.db runs row,
    falling back to the archived synth sample.json), so re-staged samples keep
    the original generation lineage instead of pretending to be hand-staged."""
    prov = {"model": "frozen-reuse", "backend": "frozen-reuse",
            "prompt_id": "frozen-reuse", "poc_kind": None}
    db = reuse_root / "vexds.db"
    if db.exists():
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            row = con.execute(
                "SELECT synth_model, synth_backend FROM runs WHERE seed_id=? "
                "ORDER BY started_at DESC LIMIT 1", (seed_id,)).fetchone()
            con.close()
            if row:
                prov["model"] = row[0] or prov["model"]
                prov["backend"] = row[1] or prov["backend"]
        except sqlite3.Error:
            pass
    j = reuse_root / seed_id / progstore.lineage_name("synth") / progstore.SAMPLE_FILE
    try:
        d = json.loads(j.read_text())
    except (OSError, json.JSONDecodeError):
        return prov
    p = d.get("provenance", {})
    prov["model"] = p.get("synth_model") or prov["model"]
    prov["prompt_id"] = p.get("synth_prompt_id") or prov["prompt_id"]
    prov["poc_kind"] = d.get("poc", {}).get("kind") or prov["poc_kind"]
    return prov


def _stage_frozen_closure(seed, out_dir: Path, reuse_root: Path) -> dict:
    """--reuse-app: re-stage the frozen LLM-synthesized closure archived at
    <reuse_root>/<seed_id>/synth/code/ (+ shared/requirements.lock and
    shared/poc.txt) instead of calling the model again. The closure is COPIED
    into this run's out_dir and the seed retargeted at the copy, exactly like
    _generate_transitive_closure; synth provenance carries over from the frozen
    dataset and token counts are zero (no new LLM call).

    Admission is NOT inherited: the copy is re-verified expect_affected under
    the CURRENT gate. On failure `synth` is None, the copy is removed and `seed`
    is unchanged -- that seed then needs a real re-synth (--synthesize)."""
    from types import SimpleNamespace
    frozen = reuse_root / seed.seed_id
    src_code = frozen / progstore.lineage_name("synth") / progstore.CODE_DIR
    src_lock = frozen / progstore.SHARED_DIR / progstore.LOCK_FILE
    src_poc = frozen / progstore.SHARED_DIR / progstore.POC_FILE
    if not (src_code.is_dir() and src_lock.is_file() and src_poc.is_file()):
        raise FileNotFoundError(
            f"--reuse-app: no frozen closure under {frozen} (expected synth/code/ "
            f"+ shared/requirements.lock + shared/poc.txt)")
    poc_body = src_poc.read_text()
    tseed = _promote_closure(seed, out_dir, src_code, src_lock, poc_body)
    gen_code = out_dir / progstore.lineage_name("synth") / progstore.CODE_DIR
    app_py = (gen_code / "app.py").read_text()
    prov = _frozen_provenance(reuse_root, seed.seed_id)

    rec = {"attempt": 0, "ok_synth": True, "admitted": False, "synth_s": 0.0,
           "verify_s": None, "prompt_tokens": 0, "completion_tokens": 0,
           "poc_kind": prov["poc_kind"], "error": None, "reused_from": str(src_code)}

    def _unstage():
        shutil.rmtree(gen_code.parent, ignore_errors=True)
        (out_dir / progstore.SHARED_DIR / progstore.LOCK_FILE).unlink(missing_ok=True)

    tv = time.monotonic()
    try:
        with open_sandbox(seed.library.purl, seed.library.version,
                          python_version=seed.library.python_version,
                          app_spec=tseed.app) as sb:
            (sb.workdir / "poc.body").write_text(poc_body)
            v = verify(sb, tseed, app_py, expect_affected=True)
    except Exception as exc:  # noqa: BLE001
        rec["verify_s"] = round(time.monotonic() - tv, 3)
        rec["error"] = f"verify: {type(exc).__name__}: {exc}"[:200]
        log.warning("  frozen-closure verify errored: %s", rec["error"])
        _unstage()
        return {"attempts": [rec], "synth": None, "aff_verdict": None, "seed": seed}
    rec["verify_s"] = round(time.monotonic() - tv, 3)
    rec["admitted"] = v.admitted
    log.info("  frozen closure %s: admitted=%s (V %.1fs)",
             src_code, v.admitted, rec["verify_s"])
    if not v.admitted:
        _unstage()
        return {"attempts": [rec], "synth": None, "aff_verdict": None, "seed": seed}
    synth = SimpleNamespace(
        app_py=app_py, poc_body=poc_body, model=prov["model"],
        prompt_id=prov["prompt_id"], backend=prov["backend"],
        poc_kind=prov["poc_kind"], prompt_tokens=0, completion_tokens=0)
    return {"attempts": [rec], "synth": synth, "aff_verdict": v, "seed": tseed}


def run_seed(seed_id: str, out_root: Path, budget: int, cost_in, cost_out,
             recorder=None, synthesize: bool = False,
             reuse_from: Path | None = None) -> dict:
    seed = load_seed(_seed_path(seed_id))
    out_dir = out_root / seed.seed_id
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
    out_dir.mkdir(parents=True, exist_ok=True)

    run_id = None      # per-seed DB run; opened once Synth admits a program
    synth_pid = None
    m = {"seed_id": seed.seed_id, "cve": seed.cve.id, "cwe": seed.cve.cwe,
         "category": seed.category.value, "sink": seed.cve.location.fq_call,
         "synth": {}, "mutants": [], "obfuscations": [],
         "counts": {}, "wall_s": None}
    t_seed = time.monotonic()
    log.info("=== %s | %s | %s | %s ===", seed.seed_id, seed.cve.id,
             ",".join(seed.cve.cwe), seed.category.value)

    transitive = seed.app is not None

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
        pre_sr = _generate_transitive_closure(seed, out_dir, budget)
        seed = pre_sr["seed"]
    if pre_sr is not None:
        if pre_sr["synth"] is None:
            log.error("  TRANSITIVE-%s FAILED after %d attempts; no samples",
                      "REUSE" if reuse_from is not None else "SYNTH",
                      len(pre_sr["attempts"]))
            m["synth"] = {
                "attempts": pre_sr["attempts"], "n_attempts": len(pre_sr["attempts"]),
                "retries_to_first_affected": None, "admitted": False, "poc_kind": None,
                "synth_wall_s": round(sum(a["synth_s"] or 0 for a in pre_sr["attempts"]), 3),
                "prompt_tokens": sum(a["prompt_tokens"] or 0 for a in pre_sr["attempts"]),
                "completion_tokens": sum(a["completion_tokens"] or 0 for a in pre_sr["attempts"]),
            }
            m["synth"]["cost_usd"] = _cost(m["synth"]["prompt_tokens"],
                                           m["synth"]["completion_tokens"], cost_in, cost_out)
            m["wall_s"] = round(time.monotonic() - t_seed, 3)
            m["counts"] = {"affected": 0, "not_affected": 0, "held_out": 0,
                           "disagreements": 0, "n_samples": 0}
            (out_dir / "metrics.json").write_text(json.dumps(m, indent=2))
            return m

    sandbox_kwargs = dict(python_version=seed.library.python_version,
                          extra_reqs=seed.library.extra_reqs)
    if transitive:
        # app: mode — stage the pinned P->M->L closure; no synth (the affected
        # sample IS the staged/synthesized app.py, a faithful transitive fixture).
        sandbox_kwargs = dict(python_version=seed.library.python_version,
                              app_spec=seed.app)
    with open_sandbox(
        seed.library.purl,
        seed.library.version,
        **sandbox_kwargs,
    ) as sandbox:
        if pre_sr is not None:
            sr = pre_sr
        elif transitive:
            sr = stage_affected(seed, sandbox, seed_dir=out_dir)
        else:
            sr = synth_with_retry(seed, sandbox, budget, cost_in, cost_out,
                                  seed_dir=out_dir)
        synth = sr["synth"]
        aff = sr["aff_verdict"]
        attempts = sr["attempts"]
        n_attempts = len(attempts)
        first_ok = next((a["attempt"] for a in attempts if a["admitted"]), None)
        m["synth"] = {
            "attempts": attempts,
            "n_attempts": n_attempts,
            "retries_to_first_affected": first_ok,   # 0 = first try
            "admitted": synth is not None,
            "poc_kind": (synth.poc_kind if synth else None),
            "synth_wall_s": round(sum(a["synth_s"] or 0 for a in attempts), 3),
            "prompt_tokens": sum(a["prompt_tokens"] or 0 for a in attempts),
            "completion_tokens": sum(a["completion_tokens"] or 0 for a in attempts),
        }
        m["synth"]["cost_usd"] = _cost(m["synth"]["prompt_tokens"],
                                       m["synth"]["completion_tokens"], cost_in, cost_out)

        if synth is None:
            log.error("  SYNTH FAILED after %d attempts; no samples", n_attempts)
            m["wall_s"] = round(time.monotonic() - t_seed, 3)
            m["counts"] = {"affected": 0, "not_affected": 0, "held_out": 0,
                           "disagreements": 0, "n_samples": 0}
            (out_dir / "metrics.json").write_text(json.dumps(m, indent=2))
            return m

        # ---- open the DB run now that Synth admitted a program ----
        progstore.write_shared(out_dir, seed, synth.poc_body)
        if recorder is not None:
            run_id = recorder.start_run(seed, synth_model=synth.model,
                                        synth_backend=synth.backend)
        synth_dir = out_dir / progstore.lineage_name("synth")
        synth_pid = _archive_program(
            recorder, run_id, "synth", synth_dir, seed=seed, source=synth.app_py,
            poc_body=synth.poc_body, expect_affected=True)

        # ---- affected canonical sample + its obfuscations ----
        aff_id = fresh_sample_id()
        aff_path = write_sample(make_sample(
            seed=seed, sample_id=aff_id, program_source=synth.app_py, poc_body=synth.poc_body,
            status=VexStatus.affected, justification=None, breakdown=aff,
            synth_model=synth.model, synth_prompt_id=synth.prompt_id,
            synth_backend=synth.backend,
        ), synth_dir)
        if recorder is not None:
            vid = recorder.record_verdict(synth_pid, expect_affected=True, breakdown=aff)
            recorder.record_sample(aff_id, program_id=synth_pid, verdict_id=vid,
                                   status=VexStatus.affected, justification=None,
                                   held_out=False, json_path=aff_path)
        log.info("  admitted affected [%s]", aff_id)
        _emit_obfs(seed, sandbox, aff_id, synth.app_py, synth.poc_body,
                   VexStatus.affected, None, out_dir, synth, m["obfuscations"],
                   recorder=recorder, run_id=run_id, parent_program_id=synth_pid)

        # ---- status-changing mutations + their obfuscations ----
        # Transitive (P->M->L) seeds mutate the WRAPPER file M, not app.py. Cache
        # M's pristine (rel_path, content) so every mutation transforms a clean
        # copy; each mutant stages its mutated M into the shared sandbox workdir
        # for verification and RESETS it afterwards (see the finally below).
        # None for direct-dep seeds (mutation lives in app.py, no staging needed).
        wrapper_pristine = resolve_wrapper_file(seed, sandbox.workdir)
        # Same idea for the build manifest: `component_not_present` rewrites it,
        # so cache the pristine copy to mutate from and to restore afterwards.
        _manifest_path = sandbox.workdir / "requirements.lock"
        manifest_pristine = (
            ("requirements.lock", _manifest_path.read_text())
            if _manifest_path.is_file() else None
        )
        for spec in seed.mutations:
            entry = {"id": spec.id, "justification": spec.target_justification.value,
                     "applied": False, "admitted": False, "mutate_s": None,
                     "verify_s": None, "skipped": None}
            tm = time.monotonic()
            try:
                if wrapper_pristine is not None:
                    mut = apply_mutation_transitive(
                        seed, spec, synth.app_py, wrapper_pristine[1], wrapper_pristine[0],
                        manifest=manifest_pristine[1] if manifest_pristine else None)
                else:
                    mut = apply_mutation(
                        synth.app_py, spec, seed,
                        manifest=manifest_pristine[1] if manifest_pristine else None)
                entry["applied"] = True
                entry["mutate_s"] = round(time.monotonic() - tm, 3)
            except (ValueError, NotImplementedError) as exc:
                entry["skipped"] = str(exc)[:200]
                m["mutants"].append(entry)
                log.warning("  mutation %s skipped: %s", spec.id, exc)
                continue

            # Stage a transitive mutant's mutated M into the workdir (V_dyn/V_stat/
            # V_spec read M from there / the container's /app mount); reset to
            # pristine in `finally` so it never leaks into the next mutation.
            wrapper_override = None
            mut_overrides = None
            if mut.wrapper_rel_path is not None:
                wrapper_override = (mut.wrapper_rel_path, mut.wrapper_new_source)
            # `file_overrides` is the general form: the mutated wrapper M plus, for
            # component_not_present, the manifest with L's pin dropped. Staging all
            # of them (not just M) is what lets V_spec see the manifest claim.
            if mut.file_overrides:
                mut_overrides = dict(mut.file_overrides)
                for rel, content in mut.file_overrides.items():
                    dst = sandbox.workdir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_text(content)
            try:
                tv = time.monotonic()
                na = verify(sandbox, seed, mut.new_source, expect_affected=False,
                            justification=spec.target_justification)
                entry["verify_s"] = round(time.monotonic() - tv, 3)
                entry["admitted"] = na.admitted
                m["mutants"].append(entry)
                mut_dir = out_dir / progstore.lineage_name("mutate", spec.id)
                mut_pid = _archive_program(
                    recorder, run_id, "mutate", mut_dir, seed=seed, source=mut.new_source,
                    poc_body=synth.poc_body, expect_affected=False,
                    justification=spec.target_justification,
                    parent_program_id=synth_pid, transform=spec.id,
                    extra_file_overrides=mut_overrides)
                na_id = fresh_sample_id()
                status = VexStatus.not_affected if na.admitted else VexStatus.under_investigation
                na_just = spec.target_justification if na.admitted else None
                na_path = write_sample(make_sample(
                    seed=seed, sample_id=na_id, program_source=mut.new_source, poc_body=synth.poc_body,
                    status=status, justification=na_just,
                    breakdown=na, synth_model=synth.model, synth_prompt_id=synth.prompt_id,
                    synth_backend=synth.backend,
                    mutation={"from_sample_id": aff_id, "transformation": spec.id,
                              "transformation_class": mut.transformation_class,
                              "target_justification": spec.target_justification.value},
                ), mut_dir)
                if recorder is not None:
                    vid = recorder.record_verdict(mut_pid, expect_affected=False, breakdown=na)
                    recorder.record_sample(na_id, program_id=mut_pid, verdict_id=vid,
                                           status=status, justification=na_just,
                                           held_out=False, json_path=na_path)
                log.info("  %s/%s [%s]", status.value, spec.target_justification.value, na_id)
                if na.admitted:
                    _emit_obfs(seed, sandbox, na_id, mut.new_source, synth.poc_body,
                               VexStatus.not_affected, spec.target_justification,
                               out_dir, synth, m["obfuscations"],
                               recorder=recorder, run_id=run_id, parent_program_id=mut_pid,
                               wrapper_override=wrapper_override, parent_name=mut_dir.name)
            finally:
                # Restore pristine M (and the manifest, which a
                # component_not_present mutant rewrites) for the next mutation.
                if wrapper_pristine is not None:
                    (sandbox.workdir / wrapper_pristine[0]).write_text(wrapper_pristine[1])
                if manifest_pristine is not None:
                    (sandbox.workdir / manifest_pristine[0]).write_text(manifest_pristine[1])

    # ---- per-seed counts ----
    n_aff = 1
    n_na = sum(1 for x in m["mutants"] if x["admitted"])
    n_obf_ok = sum(1 for o in m["obfuscations"] if o["label_preserved"])
    n_obf = len(m["obfuscations"])
    n_mut_disagree = sum(1 for x in m["mutants"] if x["applied"] and not x["admitted"])
    n_obf_disagree = n_obf - n_obf_ok
    # Only APPLIED mutations write a sample (a skipped mutation `continue`s
    # before write_sample), so the sample count excludes skips; counting
    # len(m["mutants"]) here once inflated N to 118 vs the 117 on disk.
    n_mut_written = sum(1 for x in m["mutants"] if x["applied"])
    n_samples = n_aff + n_mut_written + n_obf
    m["counts"] = {"affected": n_aff, "not_affected": n_na,
                   "held_out": n_obf, "held_out_preserved": n_obf_ok,
                   "disagreements": n_mut_disagree + n_obf_disagree,
                   "n_samples": n_samples}
    m["wall_s"] = round(time.monotonic() - t_seed, 3)
    if recorder is not None and run_id is not None:
        recorder.finish_run(run_id, "disagreement" if m["counts"]["disagreements"] else "ok")
    (out_dir / "metrics.json").write_text(json.dumps(m, indent=2))
    log.info("  seed done: affected=%s not_affected=%d/%d obf=%d/%d preserved, wall %.0fs",
             m["synth"]["admitted"], n_na, len(m["mutants"]), n_obf_ok, n_obf, m["wall_s"])
    return m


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
    obf_attempted = sum(len(m["obfuscations"]) for m in per_seed)
    obf_preserved = sum(1 for m in per_seed for o in m["obfuscations"] if o["label_preserved"])

    # Recomputed from the raw per-seed lists rather than the stored
    # counts.n_samples, so re-aggregating a dataset whose per-seed metrics
    # predate the skip-counting fix (117 vs 118) still yields the true N.
    total_samples = sum(
        (1 if m["synth"].get("admitted") else 0)
        + sum(1 for x in m["mutants"] if x["applied"])
        + len(m["obfuscations"])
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
            "obf_attempted": obf_attempted,
        },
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
                    help="comma-separated seed ids or seed .yaml paths "
                         "(default: every *.yaml in --seeds-dir)")
    ap.add_argument("--seeds-dir", type=Path, default=None,
                    help="directory holding the seed .yaml files "
                         "(default: $VEXDS_SEEDS_DIR; one of the two is required "
                         "unless --seeds gives .yaml paths)")
    ap.add_argument("--limit", type=int, default=None, help="run only the first N seeds")
    ap.add_argument("--retry-budget", type=int, default=5, help="Synth attempts per seed")
    ap.add_argument("--synthesize", action="store_true",
                    help="Transitive seeds: LLM-generate the whole P->M->L closure "
                         "(app.py + wrapper M + PoC) instead of staging the committed "
                         "fixture. Non-transitive seeds are unaffected.")
    ap.add_argument("--reuse-app", type=Path, default=None, metavar="DATASET",
                    help="Transitive seeds: re-stage the frozen LLM-synthesized "
                         "closure from DATASET/<seed>/synth/code/ (+ shared/) instead of calling the "
                         "model (no LLM key needed; synth provenance carries over). "
                         "Mutation/obfuscation/verification/archiving still run "
                         "fresh under the current gate. Mutually exclusive with "
                         "--synthesize.")
    ap.add_argument("--cost-in", type=float, default=DEFAULT_COST_IN)
    ap.add_argument("--cost-out", type=float, default=DEFAULT_COST_OUT)
    ap.add_argument("--db", dest="use_db", default=True, action=argparse.BooleanOptionalAction,
                    help="Materialize program bytes + index every sample in <out>/vexds.db (default on; --no-db to skip).")
    args = ap.parse_args(argv)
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
        ap.error("pass --seeds-dir (or set VEXDS_SEEDS_DIR), or --seeds with .yaml paths")
    seeds = [s.strip() for s in args.seeds.split(",")] if args.seeds else discover_seeds(SEEDS_DIR)
    if not seeds:
        ap.error(f"no seeds: pass --seeds, or put seed .yaml files in {SEEDS_DIR}")
    if args.limit:
        seeds = seeds[:args.limit]
    args.out.mkdir(parents=True, exist_ok=True)

    # Refuse up front rather than crash mid-run: a seed already built into this
    # --out keeps its folder and its DB rows.
    taken = [load_seed(_seed_path(s)).seed_id for s in seeds]
    taken = [s for s in taken if (args.out / s).exists()]
    if taken:
        ap.error(f"already built into {args.out}: {', '.join(taken)}; use a fresh --out")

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
                per_seed.append(run_seed(sid, args.out, args.retry_budget,
                                         args.cost_in, args.cost_out, recorder=recorder,
                                         synthesize=args.synthesize,
                                         reuse_from=args.reuse_app))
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
