"""`vexds audit fixed`: the fixed-release audit of a built dataset's admitted PoCs (#186).

The fixed-release run decides no admission (Jawed, 2026-12-17, #186). It audits the PoC
of each seed's admitted affected parent P_s (`<seed>/D/synth`, or `<seed>/synth` in a
dataset made before the stores), synthetic and real-world alike: one outcome per seed.
The not_affected samples and the variants of a seed reuse that PoC and add none. Both
steps run on the seed's consumer deployed with Lib@fix (the fixed image), with the same
consumer deployed with Lib@vuln (the affected image) as the reference in the same audit run,
in this order (the issue text as revised on 2026-12-20):

  1. Harmless input. `poc.py --benign` (V_dyn's own benign run) on both images.
       no verdict, affected_run_failed  the input fails on the affected image (a crash, a
                                        server error, or it never took the input while the
                                        fixed image did): the deployment no longer
                                        reproduces the admitted program. Checked first.
       no verdict, program_broken       it fails on the fixed image: a crash, a server error
                                        (`benign_handled` failed: an unhandled error, a 5xx,
                                        a CLI's non-zero exit), or an app that no longer
                                        starts or takes the input. No attack is run.
     The answers are compared by the rule MUT applies to a mutant and its parent (an exact
     match of `rerun.answer_of`), and only when the affected image's answer reproduces the
     answer recorded at admission (`benign_answer` of P_s in its sample.json), if one was
     recorded; otherwise the flag `answer_unstable` and no comparison. A different answer
     does not stop: the flag `answer_differs`, both answers kept.
  2. Attack, with the sink's calls captured (`poc_sink_args`), on both images. First the
     affected image (Mohannad, #186): the audit runs later than admission, as a separate
     command, so a watcher it sets up wrongly (the SSRF canary's port, the watched
     directory, the planted file) or an image rebuilt since would make every fixed image
     read as blocked:
       no verdict, effect_not_reproduced  the effect does not appear on the affected image
     Then the fixed image:
       effect_persists        the effect appears
       blocked                no effect, and the attack reached a call of api_c itself (the
                              seed's `fq_call`; its class's constructor only when api_c is
                              the class) while the program handled it; an error the attack
                              causes does not prevent it (a fix often rejects the input so)
       no verdict, no_reading             the effect reading was not measured (the app did
                                          not run for the attack)
       no verdict, attack_not_delivered   no effect, api_c never reached
       no verdict, delivery_not_recorded  no effect, and the runner captured no sink calls
                                          or dropped some made during the attack (the
                                          50-per-name cap), even with a call of api_c
                                          captured: it may be the app's startup

Other causes with no verdict, before or between the steps: `no_fixed_release` (no fixed
release and no fix commit; nothing runs), `fixed_image_not_built`, `harmless_not_measured`
(neither image gave a harmless reading: no --benign in the PoC, ...), `no_reading` (a
container gave no output, the row's `no_reading_image` says which, or the fixed attack
gave no measured effect reading).

Flags (evidence, never an outcome): `answer_differs`, `answer_unstable` (the affected
image's answer is not the one recorded at admission), `answer_not_compared` (an answer
missing on either image).

The dataset is only read: each program is staged in a temporary folder, and nothing is
written but `--out`. The seed is the one the build stored (`seed.json`), unless
`--spec-seeds DIR` (repeatable) names spec seeds folders: then `library.fixed_version` and
`library.fixed_commit` come from the first `DIR/<seed_id>` there is (for example
linuxfabrik's restored 5.0.0), everything else from the stored seed; a seed in none of
them keeps the stored one (the row's `spec` is then null). A transitive or real-world
consumer's closure is the dataset's own (`D/synth/code`, `shared/requirements.lock`,
`shared/deps`). Needs Docker. `vexds report fixed-audit` turns one or more outputs into
the RQ's table and counts.

    vexds audit fixed --dataset <built dataset> --out audit.json \\
        [--spec-seeds datasets/paper10-direct/spec/seeds --spec-seeds datasets/paper10/spec/seeds]
        [--seeds a,b] [--jobs N]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vexds.spec.models import Seed, load_seed, load_stored_seed
from vexds.store import progstore

#: The outcomes, and the causes of no verdict (#186, with Catherine's three points).
BLOCKED = "blocked"
EFFECT_PERSISTS = "effect_persists"
OUTCOMES = (BLOCKED, EFFECT_PERSISTS)
NO_FIXED_RELEASE = "no_fixed_release"
FIXED_IMAGE_NOT_BUILT = "fixed_image_not_built"
AFFECTED_RUN_FAILED = "affected_run_failed"
PROGRAM_BROKEN = "program_broken"
ATTACK_NOT_DELIVERED = "attack_not_delivered"
DELIVERY_NOT_RECORDED = "delivery_not_recorded"
HARMLESS_NOT_MEASURED = "harmless_not_measured"
NO_READING = "no_reading"
EFFECT_NOT_REPRODUCED = "effect_not_reproduced"
CAUSES = (NO_FIXED_RELEASE, FIXED_IMAGE_NOT_BUILT, AFFECTED_RUN_FAILED, NO_READING,
          HARMLESS_NOT_MEASURED, PROGRAM_BROKEN, EFFECT_NOT_REPRODUCED, ATTACK_NOT_DELIVERED,
          DELIVERY_NOT_RECORDED)
#: Flags: evidence that never decides.
ANSWER_DIFFERS = "answer_differs"
ANSWER_NOT_COMPARED = "answer_not_compared"
ANSWER_UNSTABLE = "answer_unstable"

#: The in-container drivers. Both run the harmless input (V_dyn's benign run) and print
#: its `benign_handled` and `benign_answer`, then the attack with the same probes and the
#: sink's calls captured: always on the affected image (the reference, step 2's
#: `effect_not_reproduced`), on the fixed image only when the app handled the harmless
#: input there (step 1 passed). One JSON line.
AFFECTED_DRIVER_FILE = "run_audit_affected.py"
FIXED_DRIVER_FILE = "run_audit_fixed.py"
_DRIVER_HEAD = '''\
"""Auto-generated in-container driver for the fixed-release audit. Do not edit by hand."""
import json
from pathlib import Path

from vexds.sandbox import Sandbox
from vexds.spec.models import Seed
from vexds.verify.dyn import _benign_run, v_dyn
from vexds.verify.probes import (ANSWER_PROBE, FIXED_PROBE, HANDLED_PROBE, POC_SINK_ARGS_PROBE,
                                 audit_attack_probes)

seed = Seed.model_validate_json(Path("seed.json").read_text())
sandbox = Sandbox(library_purl=seed.library.purl, library_version=seed.library.version,
                  venv_dir=Path("/usr/local"), workdir=Path("/app"))
readings, _ = _benign_run(sandbox, seed, expect_affected=True, parent_output=None)
by = {r.name: r.to_dict() for r in readings}
out = {"harmless": by.get(HANDLED_PROBE), "answer": by.get(ANSWER_PROBE)}


def attack():
    run = v_dyn(sandbox, seed, expect_reached=True, followup=audit_attack_probes(),
                capture_sink_args=True)
    effect, sink = run.probe(FIXED_PROBE), run.probe(POC_SINK_ARGS_PROBE)
    out["attack"] = {"effect": effect.to_dict() if effect is not None else None,
                     "sink": sink.to_dict() if sink is not None else None,
                     "detail": run.detail[:400]}
'''
AFFECTED_DRIVER = _DRIVER_HEAD + "attack()\nprint(json.dumps(out))\n"
FIXED_DRIVER = _DRIVER_HEAD + '''\
h = out["harmless"] or {}
if h.get("measured") and h.get("triggered"):
    attack()
print(json.dumps(out))
'''


# ---- which programs, with which seed ------------------------------------------------

def parents(dataset: Path, only: set[str] | None = None) -> list[Path]:
    """The admitted affected parent program folders of a built dataset, by seed id."""
    out = []
    for seed_dir in sorted(p for p in Path(dataset).iterdir() if p.is_dir()):
        if only is not None and seed_dir.name not in only:
            continue
        if not (seed_dir / progstore.SEED_FILE).is_file():
            continue
        for pdir in (seed_dir / progstore.STORE_D / "synth", seed_dir / "synth"):
            sj = pdir / "sample.json"
            if sj.is_file() and _status(sj) == "affected":
                out.append(pdir)
                break
    return out


def _status(sample_json: Path) -> str | None:
    try:
        return json.loads(sample_json.read_text())["vex"]["statements"][0]["status"]
    except (OSError, ValueError, KeyError, IndexError):
        return None


def spec_dir(seed_id: str, spec_seeds: list[Path] | None) -> Path | None:
    """The first spec seeds folder that has `seed_id`, else None."""
    return next((Path(d) / seed_id for d in spec_seeds or () if (Path(d) / seed_id).is_dir()), None)


def seed_for(pdir: Path, spec_seeds: list[Path] | None = None) -> Seed:
    """The seed to audit with: the stored one, with its app closure pointed at the
    dataset's own files (a synthesized seed's library at the dataset's frozen lock), and
    with the spec's fixed version or commit when one is found.
    The closure paths are absolute: the image builder resolves a relative one against the
    repository, not the working directory (PR #183 review)."""
    pdir = Path(pdir).resolve()
    seed_dir = progstore.seed_dir_of(pdir)
    seed = load_stored_seed((seed_dir / progstore.SEED_FILE).read_text())
    if (found := spec_dir(seed_dir.name, spec_seeds)) is not None:
        spec = load_seed(found)
        seed = seed.model_copy(update={"library": seed.library.model_copy(update={
            "fixed_version": spec.library.fixed_version, "fixed_commit": spec.library.fixed_commit})})
    shared = seed_dir / progstore.SHARED_DIR
    if seed.app is None and (shared / progstore.LOCK_FILE).is_file():
        # The per-CVE image the build verified in, frozen: the audit installs it and swaps
        # in the fix, whatever the stored seed says (None on a seed's first build, else
        # the seed folder's lock, which may since have changed; #192 review).
        seed = seed.model_copy(update={"library": seed.library.model_copy(update={
            "lockfile": str(shared / progstore.LOCK_FILE)})})
    if seed.app is not None:
        deps = shared / progstore.DEPS_DIR
        seed = seed.model_copy(update={"app": seed.app.model_copy(update={
            "source": str(progstore.code_dir(pdir)) + "/",
            "lockfile": str(shared / progstore.LOCK_FILE),
            "deps": str(deps) + "/" if deps.is_dir() else None})})
    return seed


def stage(pdir: Path, workdir: Path) -> None:
    """The program's files and its PoC, as the build's sandbox held them."""
    shutil.copytree(progstore.code_dir(pdir), workdir, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__"))
    poc = progstore.seed_dir_of(pdir) / progstore.SHARED_DIR / "poc.py"
    if poc.is_file():
        shutil.copy2(poc, workdir / "poc.py")


# ---- the runs -----------------------------------------------------------------------

def image_for(seed: Seed) -> str:
    """The seed's image as the build makes it: its app closure, or the per-CVE image of
    the library at `seed.library.version`."""
    from vexds.sandbox import docker as dockersandbox
    if seed.app is not None:
        return dockersandbox.ensure_app_image(seed.app, python_version=seed.library.python_version)
    return dockersandbox.ensure_cve_image(seed.library.purl, seed.library.version,
                                          extra_reqs=seed.library.extra_reqs,
                                          python_version=seed.library.python_version,
                                          lockfile=seed.library.lockfile)


def run_driver(pdir: Path, seed: Seed, image: str, driver_file: str, driver: str,
               runs: int) -> dict:
    """One container over a fresh copy of the program: its JSON line, or {"error": ...}."""
    from vexds.sandbox import docker as dockersandbox
    from vexds.verify.gate import start_wait_extra_s
    with tempfile.TemporaryDirectory(prefix="vexds-audit-") as tmp:
        wd = Path(tmp)
        stage(pdir, wd)
        (wd / "seed.json").write_text(seed.model_dump_json())
        (wd / driver_file).write_text(driver)
        out = dockersandbox.run_verify_container(
            image, wd, driver=driver_file,
            run_timeout_s=runs * (seed.verification.v_dyn.timeout_seconds + start_wait_extra_s(seed)) + 60)
    if "harmless" not in out:
        return {"error": (str(out.get("docker_error") or "no output")[:200]),
                "stderr": str(out.get("stderr") or "")[-300:]}
    return out


def sink_qualnames(seed: Seed) -> list[str]:
    """The names a call of api_c itself (the seed's `fq_call`, `Head.name`) is recorded
    under by the runner: `name` (a function), `Head.name` (a method), and `name.__init__`,
    which only a class api_c has (its constructor). The runner also records `Head`'s
    constructor (`dyn.sink_capture_env`, for VCCA's fluent `Prompt(body).text()`) and a
    wrapper M's calls; neither is a call of api_c (Jawed, 2026-12-20): an attack that only
    built a `Prompt` never reached `Prompt.text`."""
    head, _, name = seed.cve.location.fq_call.rpartition(".")
    return [name, f"{head}.{name}", f"{name}.__init__"] if head else [name, f"{name}.__init__"]


# ---- the outcome ----------------------------------------------------------------------

def _harmless_view(run: dict | None) -> dict:
    """What a harmless run showed: measured, handled, errors, statuses or exit code,
    reason, and the answer (`answer_of` of its output)."""
    if run is None:
        return {"measured": False, "reason": "not run"}
    if run.get("error"):
        return {"measured": False, "reason": f"no reading: {run['error']}"}
    h = run.get("harmless") or {}
    ev = h.get("evidence") or {}
    a = run.get("answer") or {}
    out = {"measured": bool(h.get("measured")), "handled": bool(h.get("triggered")) if h.get("measured") else None,
           **{k: ev[k] for k in ("errors", "statuses", "exit_code", "reason") if k in ev}}
    out["answer"] = (a.get("evidence") or {}).get("answer") if a.get("measured") else None
    return out


def classify(fixed_install: str | None, fixed_image_error: str | None,
             affected: dict | None, fixed: dict | None, quals: list[str],
             admission_answer: str | None = None) -> dict:
    """The audit of one seed from what its runs printed (`run_driver`): {outcome, cause,
    stopped_at, flags, evidence}. `affected`, `fixed`: the containers' JSON (or {"error"}),
    None when not run. `quals`: api_c's recorded names (`sink_qualnames`).
    `admission_answer`: P_s's `benign_answer` recorded at admission, None if none was."""
    ev: dict = {"affected_harmless": _harmless_view(affected),
                "fixed_harmless": _harmless_view(fixed)}
    if affected is not None:
        # The affected image's attack, kept wherever the audit stops (step 2's reference).
        ev["affected_attack"] = _attack_view(affected.get("attack"), quals, affected)

    def done(outcome, cause, stopped_at, flags=(), image=None):
        return {"outcome": outcome, "cause": cause, "stopped_at": stopped_at,
                "flags": sorted(set(flags)), "evidence": ev,
                # `no_reading`: which image's container gave nothing (affected | fixed)
                "no_reading_image": image}

    if not fixed_install:
        return done(None, NO_FIXED_RELEASE, "before step 1")
    if fixed_image_error:
        ev["fixed_image_error"] = fixed_image_error
        return done(None, FIXED_IMAGE_NOT_BUILT, "before step 1")
    aff, fx = ev["affected_harmless"], ev["fixed_harmless"]
    # A container that gave no reading at all (a crash, a timeout, no output): no_reading,
    # the affected image's first (Jawed, 2026-12-20).
    if affected is None or affected.get("error"):
        ev["affected_container_error"] = (affected or {}).get("error") or "not run"
        return done(None, NO_READING, "step 1", image="affected")
    if fixed is None or fixed.get("error"):
        ev["fixed_container_error"] = (fixed or {}).get("error")
        return done(None, NO_READING, "step 1", image="fixed")
    # Step 1, the affected image first: the app must still handle the harmless input there
    # (no crash, no server error, and it took the input if the fixed one did).
    if (aff.get("measured") and not aff.get("handled")) or (not aff.get("measured") and fx.get("measured")):
        return done(None, AFFECTED_RUN_FAILED, "step 1")
    flags = []
    ev["admission_answer"] = admission_answer
    if admission_answer is not None and aff.get("answer") != admission_answer:
        # The program's answer is not stable: the affected answer is no reference.
        ev["same_answer"] = None
        flags.append(ANSWER_UNSTABLE)
    elif aff.get("answer") and fx.get("answer"):
        ev["same_answer"] = aff["answer"] == fx["answer"]
        if not ev["same_answer"]:
            flags.append(ANSWER_DIFFERS)
    else:
        ev["same_answer"] = None
        flags.append(ANSWER_NOT_COMPARED)
    if not aff.get("measured"):
        # Neither image took the harmless input (a PoC without --benign, ...).
        return done(None, HARMLESS_NOT_MEASURED, "step 1", flags)
    # The fixed image: a crash, a server error, or an app that no longer starts or takes
    # the input means the fix broke the program; the attack could not isolate the fix.
    if not fx.get("measured") or fx.get("handled") is False:
        return done(None, PROGRAM_BROKEN, "step 1", flags)
    # Step 2: the attack. First the affected image's, in this same audit run: an effect
    # that does not appear there cannot show that the fix blocked it (Mohannad, #186).
    ev.setdefault("affected_attack", _attack_view(None, quals, None))
    if not ev["affected_attack"].get("effect_seen"):
        return done(None, EFFECT_NOT_REPRODUCED, "step 2", flags)
    ev["attack"] = _attack_view(fixed.get("attack"), quals, fixed)
    att = ev["attack"]
    if not att["ran"]:
        return done(None, NO_READING, "step 2", flags, image="fixed")
    if att["effect_seen"]:
        return done(EFFECT_PERSISTS, None, "step 2", flags)
    if not att["effect_measured"]:
        # The app did not run for the attack: "no effect" proves nothing.
        return done(None, NO_READING, "step 2", flags, image="fixed")
    if not att["sink_calls_measured"]:
        # Nothing captured, or calls dropped past the runner's 50-per-name cap: a captured
        # api_c call may be the app's startup while the attack's own was dropped (Jawed,
        # 2026-12-20, following the issue text).
        return done(None, DELIVERY_NOT_RECORDED, "step 2", flags)
    if att["api_c_calls"]:
        return done(BLOCKED, None, "step 2", flags)
    return done(None, ATTACK_NOT_DELIVERED, "step 2", flags)


def _attack_view(attack: dict | None, quals: list[str], run: dict | None) -> dict:
    """What an attack run showed: whether it ran, the effect (seen, measured), whether the
    app ran, the sink calls captured and those of api_c (the first one's arguments), the
    dropped calls, V_dyn's detail; why it did not run."""
    if not attack or not attack.get("effect"):
        why = (run or {}).get("error") or ("no container" if run is None else
                                            "no attack run" if not attack else "no effect reading")
        return {"ran": False, "effect_seen": False, "reason": why}
    eff = attack["effect"]
    eff_ev = eff.get("evidence") or {}
    sink = attack.get("sink") or {"measured": False, "evidence": {"reason": "no poc_sink_args reading"}}
    sink_ev = sink.get("evidence") or {}
    calls = list(sink_ev.get("calls") or [])
    api_c = [c for c in calls if c.get("qualname") in quals]
    return {"ran": True,
            "effect_seen": bool(eff_ev.get("effect_seen", eff.get("measured") and not eff.get("triggered"))),
            "effect_measured": bool(eff.get("measured")), "app_ran": eff_ev.get("app_ran"),
            "sink_calls_measured": bool(sink.get("measured")),
            "sink_calls": len(calls), "api_c_calls": len(api_c), "api_c_names": quals,
            "first_api_c_call": ({"qualname": api_c[0].get("qualname"),
                                  "args": [{k: a.get(k) for k in ("name", "repr")}
                                           for a in api_c[0].get("args") or []][:4]}
                                 if api_c else None),
            **({"dropped": sink_ev["dropped"]} if sink_ev.get("dropped") else {}),
            **({"reason": sink_ev["reason"]} if sink_ev.get("reason") else {}),
            "detail": attack.get("detail")}


def admission_answer(sample: dict | None) -> str | None:
    """P_s's answer to the harmless input recorded at admission: the `benign_answer`
    reading in its sample.json (`evidence.v_dyn_runs[].probes[]`, the last measured one;
    `answer_of` already applied). None when none was recorded."""
    found = None
    for run in ((sample or {}).get("evidence") or {}).get("v_dyn_runs") or []:
        for p in (run or {}).get("probes") or []:
            if p.get("name") == "benign_answer" and p.get("measured"):
                found = (p.get("evidence") or {}).get("answer") or found
    return found


def audit_one(pdir: Path, spec_seeds: list[Path] | None = None) -> dict:
    """One seed's audit, in the order of #186: no fixed release -> nothing runs; the fixed
    image; the affected image's container (the harmless input and the attack: the
    references of both steps); then the fixed image's container (the harmless input, and
    the attack when step 1 passes)."""
    from vexds.verify.gate import _fixed_seed
    seed = seed_for(pdir, spec_seeds)
    try:
        sample = json.loads((pdir / "sample.json").read_text())
    except (OSError, ValueError):
        sample = None
    sample_id = (sample or {}).get("sample_id")
    fixed_install = seed.library.fixed_install
    image_error = affected = fixed = None
    if fixed_install:
        fseed = _fixed_seed(seed, fixed_install)
        try:
            fimage = image_for(fseed)
        except Exception as exc:  # noqa: BLE001 - recorded as the cause, not a crash
            image_error = f"{type(exc).__name__}: {exc}"[:300]
        if image_error is None:
            try:
                affected = run_driver(pdir, seed, image_for(seed), AFFECTED_DRIVER_FILE,
                                      AFFECTED_DRIVER, runs=2)
            except Exception as exc:  # noqa: BLE001 - recorded; step 2 then has no reference
                affected = {"error": f"affected image: {type(exc).__name__}: {exc}"[:300]}
            fixed = run_driver(pdir, fseed, fimage, FIXED_DRIVER_FILE, FIXED_DRIVER, runs=2)
    found = spec_dir(seed.seed_id, spec_seeds)
    return {"seed_id": seed.seed_id, "sample_id": sample_id,
            "affected_version": seed.library.version, "fixed_install": fixed_install,
            "spec": str(found) if found is not None else None,
            **classify(fixed_install, image_error, affected, fixed, sink_qualnames(seed),
                       admission_answer(sample))}


def summary(rows: list[dict]) -> dict:
    return {"seeds": len(rows),
            "outcomes": dict(sorted(Counter(r["outcome"] for r in rows if r.get("outcome")).items())),
            "no_verdict": dict(sorted(Counter(r["cause"] for r in rows if r.get("cause")).items())),
            "flags": dict(sorted(Counter(f for r in rows for f in r.get("flags") or []).items())),
            "from_commit": sorted(r["seed_id"] for r in rows if str(r.get("fixed_install") or "").startswith("git+"))}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True, help="a built dataset folder (read only)")
    ap.add_argument("--out", type=Path, required=True, help="the JSON to write (rows and summary)")
    ap.add_argument("--spec-seeds", type=Path, action="append", default=[], metavar="DIR",
                    help="take library.fixed_version / fixed_commit from DIR/<seed_id> (a spec seeds "
                         "folder; repeatable, the first that has the seed wins) instead of the "
                         "seed.json the build stored")
    ap.add_argument("--seeds", default=None, help="comma-separated seed ids to audit (default: all)")
    ap.add_argument("--jobs", type=int, default=1, help="seeds audited at once (default 1)")
    a = ap.parse_args(argv)
    a.dataset = a.dataset.resolve()                 # absolute closure paths (seed_for)
    if a.out.resolve().is_relative_to(a.dataset):
        ap.error("--out must be outside --dataset: the dataset is only read")
    only = {s.strip() for s in a.seeds.split(",") if s.strip()} if a.seeds else None
    todo = parents(a.dataset, only)
    if only is not None and (missing := only - {progstore.seed_dir_of(p).name for p in todo}):
        print(f"[audit] no admitted parent for: {', '.join(sorted(missing))}", file=sys.stderr)

    def one(pdir: Path) -> dict:
        try:
            row = audit_one(pdir, a.spec_seeds)
        except Exception as exc:  # noqa: BLE001 - one seed must not stop the others
            row = {"seed_id": progstore.seed_dir_of(pdir).name, "outcome": None, "cause": None,
                   "error": f"{type(exc).__name__}: {exc}"[:300]}
        print(f"[audit] {row['seed_id']}: {row.get('outcome') or 'no verdict'}"
              + (f" ({row['cause']})" if row.get("cause") else "")
              + (f" [{', '.join(row['flags'])}]" if row.get("flags") else "")
              + (f" ERROR {row['error']}" if row.get("error") else ""), file=sys.stderr)
        return row

    with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        rows = list(pool.map(one, todo))
    out = {"dataset": str(a.dataset), "spec_seeds": [str(d) for d in a.spec_seeds],
           "summary": summary([r for r in rows if not r.get("error")]),
           "errors": sum(1 for r in rows if r.get("error")), "rows": rows}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1, default=str))
    print(f"[audit] {len(rows)} seed(s): {out['summary']['outcomes']}, no verdict "
          f"{out['summary']['no_verdict']} -> {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
