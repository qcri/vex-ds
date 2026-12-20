"""`vexds audit fixed`: the fixed-release audit of a built dataset's admitted PoCs (#186).

Two steps on Lib@fix, in order: the harmless input (rerun on Lib@vuln in the same
validation as the reference: `affected_run_failed` when it fails there, `program_broken`
when it fails on Lib@fix, the answers compared only when the affected one reproduces the
admission answer), then the attack (on Lib@vuln first: `effect_not_reproduced` when it
shows no effect there; then on Lib@fix: `effect_persists`, `blocked`, or no verdict). Docker is stubbed: the image builders and the
containers; each container answers by seed and by image (`img:<version>`).
tests/integration/test_fixed_audit_docker.py runs the drivers for real.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from vexds.cli.commands import COMMANDS
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import AppSpec, load_seed
from vexds.verify import audit
from vexds.verify.probes import (ANSWER_PROBE, FIXED_PROBE, HANDLED_PROBE, POC_SINK_ARGS_PROBE,
                                 ROLE_DECIDES_AFFECTED, ROLE_RECORDED, ProbeResult)

REPO = Path(__file__).resolve().parents[2]
SPEC = REPO / "datasets/paper10-direct/spec/seeds"
LF = "linuxfabrik-lib-cve-2026-55426"
TD = "templated_dictionary-cve-2023-6395"
TC = "terminal-controller-cve-2025-61492"
PY = "pyyaml-cve-2017-18342"          # api_c: yaml.load


def _seed_dir(ds: Path, seed_id: str, *, fixed=None, status="affected", app=None,
              admission=None) -> Path:
    """A built seed as the store layout keeps it, from the repo's spec, with the fixed
    version the paper build had (none) unless `fixed` is given; `admission`: P_s's
    `benign_answer` recorded at admission in its sample.json (none by default)."""
    seed = load_seed(SPEC / seed_id)
    lib = seed.library.model_copy(update={"fixed_version": fixed, "fixed_commit": None})
    seed = seed.model_copy(update={"library": lib, "app": app})
    d = ds / seed_id
    (d / "D" / "synth" / "code").mkdir(parents=True)
    (d / "shared").mkdir()
    (d / "seed.json").write_text(seed.model_dump_json(indent=2))
    (d / "D" / "synth" / "code" / "app.py").write_text("print('app')\n")
    (d / "shared" / "poc.py").write_text("import sys\nBENIGN = '--benign' in sys.argv\n")
    probes = [] if admission is None else [answer(admission)]
    (d / "D" / "synth" / "sample.json").write_text(json.dumps({
        "sample_id": f"s-{seed_id}", "vex": {"statements": [{"status": status}]},
        "evidence": {"v_dyn_runs": [{"probes": probes}]}}))
    return d


# ---- what the containers print ---------------------------------------------------------

def handled(ok: bool | None, errors=(), statuses=None) -> dict:
    """benign_handled; None: not measured."""
    if ok is None:
        return ProbeResult(HANDLED_PROBE, "rerun", False, ROLE_DECIDES_AFFECTED, measured=False,
                           evidence={"reason": "the input never reached the app"}).to_dict()
    return ProbeResult(HANDLED_PROBE, "rerun", ok, ROLE_DECIDES_AFFECTED,
                       evidence={"errors": list(errors),
                                 "statuses": statuses if statuses is not None else ([200] if ok else [500]),
                                 "transport": "http"}).to_dict()


def answer(text: str | None) -> dict:
    return ProbeResult(ANSWER_PROBE, "rerun", bool(text), ROLE_RECORDED, measured=bool(text),
                       evidence={"answer": text or "", "output": text or ""}).to_dict()


def attack(effect: bool, calls=("yaml.load",), measured=True, dropped=None, effect_measured=True) -> dict:
    sink_ev = {"calls": [{"qualname": q, "args": [{"name": "stream", "repr": "'!!python/object'"}]}
                         for q in calls]}
    if dropped:
        sink_ev = {**sink_ev, "dropped": dropped, "reason": "the runner dropped sink calls made during the attack"}
    elif not measured:
        sink_ev = {"reason": "the runner did not capture the sink's arguments"}
    eff_ev = {"effect_seen": effect, "app_ran": effect_measured,
              **({} if effect_measured else {"reason": "the app did not run"})}
    return {"effect": ProbeResult(FIXED_PROBE, "control", not effect, ROLE_RECORDED,
                                  measured=effect_measured, evidence=eff_ev).to_dict(),
            "sink": ProbeResult(POC_SINK_ARGS_PROBE, "rerun", bool(calls) and measured and not dropped,
                                ROLE_RECORDED, measured=measured and not dropped, evidence=sink_ev).to_dict(),
            "detail": "attack run"}


def harmless_run(ok=True, text="ok", **kw) -> dict:
    return {"harmless": handled(ok, **kw), "answer": answer(text)}


@pytest.fixture
def docker(monkeypatch):
    """Containers that answer from `docker.plan[seed_id]` = (affected output, fixed output);
    a fixed output with no "attack" is a container that never ran the attack. An affected
    output with no "attack" gets one whose effect appears (the reference reproduces), and
    with `"attack": None` none. The images are `img:<version>`; a version in
    `docker.broken` does not build."""
    class _D:
        plan: dict = {}
        broken: set = set()
        images: list = []
        runs: list = []
    d = _D()

    def cve_image(purl, version, **k):
        d.images.append((purl, version))
        if version in d.broken:
            raise RuntimeError(f"pip could not install {version}")
        return f"img:{version}"
    monkeypatch.setattr(dockersandbox, "ensure_cve_image", cve_image)

    def app_image(spec, **k):
        d.images.append(spec)
        return f"img-app:{spec.library_pin}"
    monkeypatch.setattr(dockersandbox, "ensure_app_image", app_image)

    def container(image, wd, *, driver, run_timeout_s, **k):
        seed = json.loads((wd / "seed.json").read_text())
        d.runs.append((seed["seed_id"], driver, image, sorted(p.name for p in wd.iterdir()), run_timeout_s))
        aff, fixed = d.plan[seed["seed_id"]]
        if driver != audit.AFFECTED_DRIVER_FILE:
            return fixed
        aff = dict(aff)
        if "harmless" in aff and "attack" not in aff:
            aff["attack"] = attack(True)
        if aff.get("attack", 0) is None:
            del aff["attack"]
        return aff
    monkeypatch.setattr(dockersandbox, "run_verify_container", container)
    return d


def _audit(ds: Path, tmp_path: Path, *args) -> dict:
    out = tmp_path / "audit.json"
    assert audit.main(["--dataset", str(ds), "--out", str(out), *args]) == 0
    res = json.loads(out.read_text())
    res["by_seed"] = {r["seed_id"]: r for r in res["rows"]}
    return res


def _one(tmp_path, docker, seed_id, aff, fixed, *, fixed_version="9.9", admission=None) -> dict:
    ds = tmp_path / "built"
    _seed_dir(ds, seed_id, fixed=fixed_version, admission=admission)
    docker.plan[seed_id] = (aff, fixed)
    return _audit(ds, tmp_path)["by_seed"][seed_id]


# ---- the command --------------------------------------------------------------------------

def test_the_command_is_registered():
    assert "recheck" not in COMMANDS
    assert ("fixed", "vexds.verify.audit:main") in [c[:2] for c in COMMANDS["audit"]]


def test_the_drivers_compile_and_the_attack_waits_for_step_1_on_the_fixed_image_only():
    compile(audit.AFFECTED_DRIVER, audit.AFFECTED_DRIVER_FILE, "exec")
    compile(audit.FIXED_DRIVER, audit.FIXED_DRIVER_FILE, "exec")
    # one attack, the same probes and capture on both images, after the harmless input
    common = audit._DRIVER_HEAD
    assert common.index("_benign_run(") < common.index("def attack():")
    assert "capture_sink_args=True" in common and "followup=audit_attack_probes()" in common
    # Lib@vuln: the attack always (step 2's reference); Lib@fix: only once step 1 passed
    assert audit.AFFECTED_DRIVER == common + "attack()\nprint(json.dumps(out))\n"
    head, tail = audit.FIXED_DRIVER[len(common):].split('if h.get("measured") and h.get("triggered"):')
    assert "attack()" not in head and "    attack()" in tail


def test_the_attack_run_captures_the_sinks_calls():
    """The runner records sink calls only when asked: the audit's attack run asks."""
    from vexds.verify import dyn
    from vexds.verify.probes import audit_attack_probes
    assert "capture_sink_args" in inspect.signature(dyn.v_dyn).parameters
    assert "benign or justification == VCCA or capture_sink_args" in inspect.getsource(dyn.v_dyn)
    assert [(p.name, p.role) for p in audit_attack_probes()] == [
        (FIXED_PROBE, ROLE_RECORDED), (POC_SINK_ARGS_PROBE, ROLE_RECORDED)]


# ---- every outcome and cause ---------------------------------------------------------------

def test_blocked_no_effect_and_the_attack_reached_api_c(tmp_path, docker):
    row = _one(tmp_path, docker, PY, harmless_run(text="{'a': 1}"),
               {**harmless_run(text="{'a': 1}"), "attack": attack(False)})
    assert (row["outcome"], row["cause"], row["stopped_at"], row["flags"]) == ("blocked", None, "step 2", [])
    a = row["evidence"]["attack"]
    assert a["effect_seen"] is False and a["api_c_calls"] == 1
    assert a["first_api_c_call"]["qualname"] == "yaml.load"
    assert row["evidence"]["same_answer"] is True


def test_blocked_even_when_the_attack_raised(tmp_path, docker):
    """A fix often rejects the malicious input with an error: no effect, api_c reached."""
    fixed = {**harmless_run(), "attack": attack(False)}
    fixed["attack"]["effect"]["evidence"]["unhandled_errors"] = ["ConstructorError"]
    assert _one(tmp_path, docker, PY, harmless_run(), fixed)["outcome"] == "blocked"


def test_effect_persists(tmp_path, docker):
    row = _one(tmp_path, docker, PY, harmless_run(), {**harmless_run(), "attack": attack(True)})
    assert (row["outcome"], row["cause"]) == ("effect_persists", None)
    assert row["evidence"]["attack"]["effect_seen"] is True


def test_attack_not_delivered(tmp_path, docker):
    """No effect and no call of api_c; a wrapper M's own call does not count."""
    row = _one(tmp_path, docker, PY, harmless_run(),
               {**harmless_run(), "attack": attack(False, calls=("parse_config",))})
    assert (row["outcome"], row["cause"]) == (None, "attack_not_delivered")
    assert row["evidence"]["attack"]["sink_calls"] == 1 and row["evidence"]["attack"]["api_c_calls"] == 0


@pytest.mark.parametrize("how", ["not captured", "dropped"])
def test_delivery_not_recorded(tmp_path, docker, how):
    """No call of api_c captured, and nothing captured at all or some calls dropped."""
    att = attack(False, measured=False) if how == "not captured" else \
        attack(False, calls=("parse_config",), dropped={"yaml.load": 3})
    row = _one(tmp_path, docker, PY, harmless_run(), {**harmless_run(), "attack": att})
    assert (row["outcome"], row["cause"]) == (None, "delivery_not_recorded")
    assert row["evidence"]["attack"]["sink_calls_measured"] is False
    assert ("dropped" in row["evidence"]["attack"]) is (how == "dropped")


def test_no_fixed_release_runs_nothing(tmp_path, docker):
    """terminal-controller: no fixed release and no fix commit in the spec."""
    ds = tmp_path / "built"
    _seed_dir(ds, TC, fixed="0.1.9")                   # the build's; the spec has none
    row = _audit(ds, tmp_path, "--spec-seeds", str(SPEC))["by_seed"][TC]
    assert (row["fixed_install"], row["outcome"], row["cause"]) == (None, None, "no_fixed_release")
    assert row["stopped_at"] == "before step 1" and docker.runs == [] and docker.images == []


def test_fixed_image_not_built(tmp_path, docker):
    docker.broken.add("9.9")
    row = _one(tmp_path, docker, PY, harmless_run(), {**harmless_run(), "attack": attack(False)})
    assert (row["outcome"], row["cause"]) == (None, "fixed_image_not_built")
    assert "pip could not install 9.9" in row["evidence"]["fixed_image_error"] and docker.runs == []


def test_pyyaml_601_a_consumer_calling_yaml_load_without_a_loader_is_program_broken(tmp_path, docker):
    """#186's example: PyYAML 6.0 made Loader a required argument of yaml.load. A consumer
    that calls yaml.load(data) raises TypeError on every request with 6.0.1 (the server
    answers 500), shows no effect, and read clean before. Step 1 stops: program_broken,
    no attack, the error and both answers kept as evidence."""
    fixed = harmless_run(ok=False, text="500 Internal Server Error", errors=["TypeError"], statuses=[500])
    row = _one(tmp_path, docker, PY, harmless_run(text="{'a': 1}"), fixed, fixed_version="6.0.1")
    assert (row["outcome"], row["cause"], row["stopped_at"]) == (None, "program_broken", "step 1")
    fx, aff = row["evidence"]["fixed_harmless"], row["evidence"]["affected_harmless"]
    assert fx["handled"] is False and fx["errors"] == ["TypeError"] and fx["statuses"] == [500]
    assert aff["handled"] is True and (aff["answer"], fx["answer"]) == ("{'a': 1}", "500 Internal Server Error")
    assert "attack" not in row["evidence"] and row["fixed_install"] == "6.0.1"
    assert row["flags"] == ["answer_differs"]
    # the affected image's attack ran in the same audit run and is kept as evidence
    assert row["evidence"]["affected_attack"]["effect_seen"] is True
    # both images ran the harmless input, the affected one first
    assert [r[1] for r in docker.runs] == [audit.AFFECTED_DRIVER_FILE, audit.FIXED_DRIVER_FILE]
    assert docker.runs[1][2] == "img:6.0.1" and docker.runs[0][2] == f"img:{row['affected_version']}"


def test_a_different_answer_is_flagged_and_the_attack_still_runs(tmp_path, docker):
    """Catherine's point 1: an error text or a repr may change across releases; the fixed
    image's answer is compared with a fresh answer on the affected image, a difference is
    evidence only."""
    row = _one(tmp_path, docker, PY, harmless_run(text="Loaded: <obj at 0x7f01>"),
               {**harmless_run(text="Loaded: <obj at 0x7f99>"), "attack": attack(False)})
    assert (row["outcome"], row["flags"]) == ("blocked", ["answer_differs"])
    ev = row["evidence"]
    assert ev["same_answer"] is False and ev["attack"]["ran"] is True
    assert (ev["affected_harmless"]["answer"], ev["fixed_harmless"]["answer"]) == \
        ("Loaded: <obj at 0x7f01>", "Loaded: <obj at 0x7f99>")


def test_the_app_never_taking_the_input_on_lib_fix_is_program_broken(tmp_path, docker):
    """The harmless input reached the app on Lib@vuln and never on Lib@fix (it did not
    come up, e.g. an import the fix removed)."""
    row = _one(tmp_path, docker, PY, harmless_run(), {"harmless": handled(None), "answer": answer(None)})
    assert (row["outcome"], row["cause"]) == (None, "program_broken")
    assert row["evidence"]["fixed_harmless"]["reason"] == "the input never reached the app"


def test_harmless_not_measured_on_either_image(tmp_path, docker):
    none = {"harmless": handled(None), "answer": answer(None)}
    row = _one(tmp_path, docker, PY, none, none)
    assert (row["outcome"], row["cause"]) == (None, "harmless_not_measured")
    assert "answer_not_compared" in row["flags"]


def test_no_reading_from_the_fixed_container(tmp_path, docker):
    row = _one(tmp_path, docker, PY, harmless_run(), {"docker_error": "timeout"})
    assert (row["outcome"], row["cause"], row["stopped_at"]) == (None, "no_reading", "step 1")
    assert row["evidence"]["fixed_container_error"] == "timeout" and row["no_reading_image"] == "fixed"


@pytest.mark.parametrize("aff", ["fails", "not taken"])
def test_affected_run_failed_stops_before_the_fixed_image_is_judged(tmp_path, docker, aff):
    """The app fails the harmless input on the affected image (a crash, a server error, or
    it never took the input while the fixed image did): the deployment no longer
    reproduces the admitted program. Checked before the fixed image's harmless run, which
    here would be program_broken."""
    affected = {"fails": harmless_run(ok=False, text="", errors=["OSError"]),
                "not taken": {"harmless": handled(None), "answer": answer(None)}}[aff]
    broken = harmless_run(ok=False, text="", errors=["TypeError"])
    row = _one(tmp_path, docker, PY, affected, broken)
    assert (row["outcome"], row["cause"], row["stopped_at"]) == (None, "affected_run_failed", "step 1")
    assert row["flags"] == [] and "attack" not in row["evidence"] and row["no_reading_image"] is None


def test_an_affected_container_with_no_reading_is_no_reading(tmp_path, docker):
    """Jawed (2026-12-20): a container that gave nothing (crash, timeout, no output) is
    `no_reading` whichever image it was; the row says which."""
    row = _one(tmp_path, docker, PY, {"docker_error": "timeout"}, harmless_run(ok=False, text=""))
    assert (row["outcome"], row["cause"], row["stopped_at"], row["no_reading_image"]) == \
        (None, "no_reading", "step 1", "affected")
    assert row["evidence"]["affected_container_error"] == "timeout"


def test_answer_unstable_when_the_affected_answer_is_not_the_admission_one(tmp_path, docker):
    """banks answers with a nonce: the affected image's answer is not the one recorded at
    admission, so it is no reference; the answers are not compared (no answer_differs
    although they differ) and the attack still runs."""
    row = _one(tmp_path, docker, PY, harmless_run(text="Hello, BANKS[9f1c]!"),
               {**harmless_run(text="Hello, BANKS[77ab]!"), "attack": attack(False)},
               admission="Hello, BANKS[3c4e]!")
    assert (row["outcome"], row["flags"]) == ("blocked", ["answer_unstable"])
    ev = row["evidence"]
    assert ev["admission_answer"] == "Hello, BANKS[3c4e]!" and ev["same_answer"] is None


@pytest.mark.parametrize("fixed_text, flags", [("{'a': 1}", []), ("{'a': 2}", ["answer_differs"])])
def test_the_affected_answer_is_the_reference_when_it_reproduces_admission(tmp_path, docker,
                                                                           fixed_text, flags):
    row = _one(tmp_path, docker, PY, harmless_run(text="{'a': 1}"),
               {**harmless_run(text=fixed_text), "attack": attack(False)}, admission="{'a': 1}")
    assert (row["outcome"], row["flags"]) == ("blocked", flags)
    assert row["evidence"]["same_answer"] is (not flags)


def test_api_c_captured_but_calls_dropped_is_delivery_not_recorded(tmp_path, docker):
    """Jawed (2026-12-20), following the issue text: with calls dropped past the runner's
    50-per-name cap, a captured api_c call may be the app's startup while the attack's own
    was dropped, so it does not prove delivery."""
    row = _one(tmp_path, docker, PY, harmless_run(),
               {**harmless_run(), "attack": attack(False, dropped={"yaml.load": 12})})
    assert (row["outcome"], row["cause"]) == (None, "delivery_not_recorded")
    a = row["evidence"]["attack"]
    assert a["api_c_calls"] == 1 and a["sink_calls_measured"] is False and a["dropped"] == {"yaml.load": 12}


def test_an_unmeasured_effect_on_the_fixed_image_is_no_reading(tmp_path, docker):
    """The app did not come up for the attack: its "no effect" proves nothing, so neither
    `blocked` (api_c was even reached) nor `attack_not_delivered`."""
    for calls in (("yaml.load",), ()):
        row = _one(tmp_path, docker, PY, harmless_run(),
                   {**harmless_run(), "attack": attack(False, calls=calls, effect_measured=False)})
        assert (row["outcome"], row["cause"], row["stopped_at"]) == (None, "no_reading", "step 2")
        assert row["evidence"]["attack"]["effect_measured"] is False and row["no_reading_image"] == "fixed"
        import shutil
        shutil.rmtree(tmp_path / "built")


@pytest.mark.parametrize("fixed_effect", [False, True])
def test_effect_not_reproduced_on_the_affected_image(tmp_path, docker, fixed_effect):
    """Mohannad (#186): the attack runs on the affected image in the same audit run. No
    effect there (a watcher set up wrongly, an image rebuilt since admission) means the
    fixed image's reading cannot be put down to the fix, whatever it is."""
    row = _one(tmp_path, docker, PY, {**harmless_run(), "attack": attack(False)},
               {**harmless_run(), "attack": attack(fixed_effect)})
    assert (row["outcome"], row["cause"], row["stopped_at"]) == (None, "effect_not_reproduced", "step 2")
    aa = row["evidence"]["affected_attack"]
    assert aa["ran"] is True and aa["effect_seen"] is False and aa["api_c_calls"] == 1
    assert "attack" not in row["evidence"]                   # the fixed attack is not judged


def test_an_affected_image_that_does_not_build_is_no_reading(tmp_path, docker):
    ds = tmp_path / "built"
    _seed_dir(ds, PY, fixed="9.9")
    seed = json.loads((ds / PY / "seed.json").read_text())
    docker.broken = {seed["library"]["version"]}
    docker.plan[PY] = (None, {**harmless_run(), "attack": attack(False)})
    row = _audit(ds, tmp_path)["by_seed"][PY]
    assert (row["outcome"], row["cause"], row["no_reading_image"]) == (None, "no_reading", "affected")
    assert row["evidence"]["affected_container_error"].startswith("affected image")


# ---- what counts as reaching api_c (Jawed, 2026-12-20) ----------------------------------

BANKS = "banks-cve-2026-44209"          # api_c: Prompt.text


def test_api_c_names_are_its_own_and_a_class_api_cs_constructor():
    from vexds.verify.dyn import sink_capture_env
    banks = load_seed(SPEC / BANKS)
    assert audit.sink_qualnames(banks) == ["text", "Prompt.text", "text.__init__"]
    assert "Prompt.__init__" in sink_capture_env(banks)["VEXDS_SINK_QUALNAMES"]   # recorded, not api_c
    td = load_seed(SPEC / TD)                 # api_c is the class TemplatedDictionary
    assert "TemplatedDictionary.__init__" in audit.sink_qualnames(td)


@pytest.mark.parametrize("calls, outcome, cause", [
    (("Prompt.__init__",), None, "attack_not_delivered"),        # built a Prompt, never .text()
    (("Prompt.__init__", "Prompt.text"), "blocked", None),
])
def test_the_head_classs_constructor_is_not_a_call_of_api_c(tmp_path, docker, calls, outcome, cause):
    row = _one(tmp_path, docker, BANKS, harmless_run(),
               {**harmless_run(), "attack": attack(False, calls=calls)})
    assert (row["outcome"], row["cause"]) == (outcome, cause)
    assert row["evidence"]["attack"]["api_c_names"] == ["text", "Prompt.text", "text.__init__"]


def test_a_class_api_cs_constructor_is_reached(tmp_path, docker):
    row = _one(tmp_path, docker, TD, harmless_run(),
               {**harmless_run(), "attack": attack(False, calls=("TemplatedDictionary.__init__",))})
    assert row["outcome"] == "blocked"


# ---- the dataset, the seed, the output --------------------------------------------------

@pytest.fixture
def dataset(tmp_path, docker):
    ds = tmp_path / "built"
    _seed_dir(ds, LF)                       # the paper build: no fixed version
    _seed_dir(ds, TD, fixed="1.2.1")       # a made-up fixed release
    _seed_dir(ds, TC, fixed="0.1.9")       # the effect persists there
    (ds / "rejected-seed").mkdir()          # SYNTH admitted nothing: no D/synth
    (ds / "rejected-seed" / "seed.json").write_text((ds / LF / "seed.json").read_text())
    docker.plan.update({
        # linuxfabrik at 5.0.0: shell_exec raises TypeError on the app's string
        LF: (harmless_run(), harmless_run(ok=False, text="", errors=["TypeError"])),
        TD: (harmless_run(), {**harmless_run(), "attack": attack(False, calls=("TemplatedDictionary.__init__",))}),
        TC: (harmless_run(), {**harmless_run(), "attack": attack(True)}),
    })
    return ds


def _snapshot(d: Path) -> dict:
    return {str(p.relative_to(d)): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
            for p in sorted(d.rglob("*"))}


def test_one_row_per_admitted_parent_and_a_summary(dataset, docker, tmp_path):
    before = _snapshot(dataset)
    res = _audit(dataset, tmp_path, "--spec-seeds", str(SPEC))
    assert _snapshot(dataset) == before                        # the dataset is only read
    rows = res["by_seed"]
    assert set(rows) == {LF, TD, TC}                           # no parent, no row
    # the spec's 5.0.0 (restored), not the build's empty fixed_version
    assert (rows[LF]["fixed_install"], rows[LF]["cause"]) == ("5.0.0", "program_broken")
    assert rows[LF]["sample_id"] == f"s-{LF}"
    # the spec's fix commit for templated_dictionary; api_c is its constructor
    assert rows[TD]["fixed_install"].startswith("git+https://") and rows[TD]["outcome"] == "blocked"
    # terminal-controller has no fix in the spec: not the stored 0.1.9
    assert rows[TC]["cause"] == "no_fixed_release"
    assert res["summary"] == {"seeds": 3, "outcomes": {"blocked": 1},
                              "no_verdict": {"no_fixed_release": 1, "program_broken": 1},
                              "flags": {"answer_not_compared": 1}, "from_commit": [TD]}
    fixed_runs = [r for r in docker.runs if r[1] == audit.FIXED_DRIVER_FILE]
    assert all({"app.py", "poc.py", audit.FIXED_DRIVER_FILE, "seed.json"} <= set(r[3]) for r in fixed_runs)
    # two runs' time on each image: the harmless input and the attack
    (lf_aff, lf_fix) = [r[4] for r in docker.runs if r[0] == LF]
    assert lf_fix == lf_aff >= 2 * load_seed(SPEC / LF).verification.v_dyn.timeout_seconds


def test_the_stored_seed_by_default_and_a_seed_filter(dataset, docker, tmp_path):
    rows = _audit(dataset, tmp_path, "--seeds", f"{TC},{TD}", "--jobs", "2")["by_seed"]
    assert set(rows) == {TC, TD}
    assert (rows[TC]["fixed_install"], rows[TC]["outcome"]) == ("0.1.9", "effect_persists")
    assert (rows[TD]["fixed_install"], rows[TD]["outcome"]) == ("1.2.1", "blocked")
    assert rows[TD]["spec"] is None


def test_several_spec_folders_the_first_with_the_seed_wins(dataset, docker, tmp_path):
    other = tmp_path / "other-spec"
    other.mkdir()
    (row,) = _audit(dataset, tmp_path, "--seeds", LF, "--spec-seeds", str(other),
                    "--spec-seeds", str(SPEC))["rows"]
    assert row["spec"] == str(SPEC / LF) and row["fixed_install"] == "5.0.0"


def _closure(tmp_path, docker):
    ds = tmp_path / "built"
    app = AppSpec(source="/elsewhere/code/", lockfile="/elsewhere/shared/requirements.lock",
                  library_pin="linuxfabrik-lib==4.4.0", deps="/elsewhere/shared/deps/")
    d = _seed_dir(ds, LF, fixed="5.0.0", app=app)
    (d / "shared" / "requirements.lock").write_text("linuxfabrik-lib==4.4.0\n")
    (d / "shared" / "deps").mkdir()
    docker.plan[LF] = (harmless_run(), {**harmless_run(), "attack": attack(False)})
    return ds, d


def test_a_closure_is_the_datasets_own_on_both_images(tmp_path, docker):
    """A transitive or real-world consumer: the stored app spec points at the build it was
    made in; the audit uses this dataset's code, lock and M, at L@vuln and at L@fix."""
    ds, d = _closure(tmp_path, docker)
    _audit(ds, tmp_path)
    specs = [s for s in docker.images if isinstance(s, AppSpec)]
    assert sorted(s.library_pin for s in specs) == ["linuxfabrik-lib==4.4.0", "linuxfabrik-lib==5.0.0"]
    for spec in specs:
        assert spec.source == str(d / "D" / "synth" / "code") + "/"
        assert spec.lockfile == str(d / "shared" / "requirements.lock")
        assert spec.deps == str(d / "shared" / "deps") + "/"


def test_a_relative_dataset_gives_absolute_closure_paths(tmp_path, docker, monkeypatch):
    """PR #183 review: the image builder resolves a relative app path against the repo."""
    ds, d = _closure(tmp_path, docker)
    monkeypatch.chdir(tmp_path)
    assert audit.main(["--dataset", "built", "--out", "r.json"]) == 0
    d = d.resolve()
    for spec in (s for s in docker.images if isinstance(s, AppSpec)):
        assert spec.source == str(d / "D" / "synth" / "code") + "/"
    seed = audit.seed_for(Path("built") / LF / "D" / "synth")
    assert Path(seed.app.source).is_absolute() and Path(seed.app.lockfile).is_absolute()


def test_out_inside_the_dataset_is_refused(dataset):
    with pytest.raises(SystemExit):
        audit.main(["--dataset", str(dataset), "--out", str(dataset / "x.json")])


def test_a_seed_that_errors_is_a_row_and_the_others_go_on(dataset, docker, tmp_path, monkeypatch):
    real = audit.audit_one

    def flaky(pdir, spec_seeds=None):
        if pdir.parent.parent.name == TD:
            raise RuntimeError("docker went away")
        return real(pdir, spec_seeds)
    monkeypatch.setattr(audit, "audit_one", flaky)
    res = _audit(dataset, tmp_path)
    assert res["errors"] == 1 and res["summary"]["seeds"] == 2
    assert "docker went away" in res["by_seed"][TD]["error"]
