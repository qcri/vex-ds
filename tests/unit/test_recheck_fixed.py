"""`vexds recheck fixed`: the fixed-version check again on a built dataset's admitted parents
(Jawed, 2026-12-13). Docker is stubbed: the image builders and the container."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds.cli.commands import COMMANDS
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import AppSpec, load_seed
from vexds.verify import gate, recheck
from vexds.verify.probes import FIXED_PROBE, HANDLED_PROBE, ROLE_DECIDES_AFFECTED, ProbeResult

REPO = Path(__file__).resolve().parents[2]
SPEC = REPO / "datasets/paper10-direct/spec/seeds"
LF = "linuxfabrik-lib-cve-2026-55426"
TD = "templated_dictionary-cve-2023-6395"
TC = "terminal-controller-cve-2025-61492"


def _seed_dir(ds: Path, seed_id: str, *, fixed=None, status="affected", app=None) -> Path:
    """A built seed as the store layout keeps it, from the repo's spec, with the fixed
    version the paper build had (none) unless `fixed` is given."""
    seed = load_seed(SPEC / seed_id)
    lib = seed.library.model_copy(update={"fixed_version": fixed, "fixed_commit": None})
    seed = seed.model_copy(update={"library": lib, "app": app})
    d = ds / seed_id
    (d / "D" / "synth" / "code").mkdir(parents=True)
    (d / "shared").mkdir()
    (d / "seed.json").write_text(seed.model_dump_json(indent=2))
    (d / "D" / "synth" / "code" / "app.py").write_text("print('app')\n")
    (d / "shared" / "poc.py").write_text("import sys\nBENIGN = '--benign' in sys.argv\n")
    (d / "D" / "synth" / "sample.json").write_text(json.dumps({
        "sample_id": f"s-{seed_id}", "vex": {"statements": [{"status": status}]}}))
    return d


@pytest.fixture
def dataset(tmp_path):
    ds = tmp_path / "built"
    _seed_dir(ds, LF)                       # the paper build: no fixed version
    _seed_dir(ds, TD, fixed="1.2.1")       # a made-up fixed release, to see a pass
    _seed_dir(ds, TC, fixed="0.1.9")       # fires on the fixed version
    (ds / "rejected-seed").mkdir()          # SYNTH admitted nothing: no D/synth
    (ds / "rejected-seed" / "seed.json").write_text((ds / LF / "seed.json").read_text())
    return ds


def _poc(effect: bool) -> dict:
    return ProbeResult(FIXED_PROBE, "control", not effect, ROLE_DECIDES_AFFECTED,
                       evidence={"effect_seen": effect, "app_ran": True}).to_dict()


def _harmless(handled: bool, errors=()) -> dict:
    return ProbeResult(HANDLED_PROBE, "rerun", handled, ROLE_DECIDES_AFFECTED,
                       evidence={"errors": list(errors), "statuses": [200] if handled else []}).to_dict()


@pytest.fixture
def docker(monkeypatch):
    """The container answers by seed: linuxfabrik at 5.0.0 crashes on the harmless input
    (TypeError), terminal-controller fires, the rest is clean."""
    seen = {"images": [], "workdirs": []}
    monkeypatch.setattr(dockersandbox, "ensure_cve_image",
                        lambda purl, version, **k: seen["images"].append((purl, version)) or "img")
    monkeypatch.setattr(dockersandbox, "ensure_app_image",
                        lambda spec, **k: seen["images"].append(spec) or "img-app")

    def container(image, wd, **k):
        seed = json.loads((wd / "seed.json").read_text())
        seen["workdirs"].append(sorted(p.name for p in wd.iterdir()))
        sid = seed["seed_id"]
        if sid.startswith(LF):
            return {"fixed": _poc(False), "harmless": _harmless(False, ["TypeError"])}
        if sid.startswith(TC):
            return {"fixed": _poc(True), "harmless": _harmless(True)}
        return {"fixed": _poc(False), "harmless": _harmless(True)}
    monkeypatch.setattr(dockersandbox, "run_verify_container", container)
    return seen


def _snapshot(d: Path) -> dict:
    return {str(p.relative_to(d)): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
            for p in sorted(d.rglob("*"))}


def test_the_command_is_registered():
    assert ("fixed", "vexds.verify.recheck:main") in [c[:2] for c in COMMANDS["recheck"]]


def test_every_admitted_parent_gets_a_row_under_the_new_rules(dataset, docker, tmp_path):
    before = _snapshot(dataset)
    out = tmp_path / "recheck.json"
    assert recheck.main(["--dataset", str(dataset), "--out", str(out), "--spec-seeds", str(SPEC)]) == 0
    assert _snapshot(dataset) == before                        # the dataset is only read
    res = json.loads(out.read_text())
    rows = {r["seed_id"]: r for r in res["rows"]}
    assert set(rows) == {LF, TD, TC}                           # no parent, no row
    lf = rows[LF]
    # the spec's 5.0.0 (restored), not the build's empty fixed_version
    assert lf["fixed_install"] == "5.0.0" and lf["sample_id"] == f"s-{LF}"
    assert lf["poc"] == {"measured": True, "effect_seen": False, "app_ran": True}
    assert lf["harmless"]["handled"] is False and lf["harmless"]["errors"] == ["TypeError"]
    assert (lf["verdict"], lf["reason"], lf["reason_kind"]) == (
        recheck.REJECT_UNAVAILABLE, gate.FIXED_APP_FAILS, "app fails on the fixed version")
    # the spec's fix commit for templated_dictionary
    assert rows[TD]["fixed_install"].startswith("git+https://") and rows[TD]["verdict"] == recheck.PASS
    # terminal-controller has no fix in the spec: unavailable, not the stored 0.1.9
    assert (rows[TC]["verdict"], rows[TC]["reason"]) == (recheck.REJECT_UNAVAILABLE, "no fixed version")
    assert res["summary"] == {"programs": 3, "verdicts": {"pass": 1, "reject: unavailable": 2},
                              "unavailable_by_reason": {"app fails on the fixed version": 1,
                                                        "no fixed version": 1},
                              "from_commit": [TD]}
    assert all({"app.py", "poc.py", gate.FIXED_DRIVER_FILE} <= set(w) for w in docker["workdirs"])


def test_the_stored_seed_by_default_and_a_seed_filter(dataset, docker, tmp_path):
    out = tmp_path / "r.json"
    recheck.main(["--dataset", str(dataset), "--out", str(out), "--seeds", f"{TC},{TD}", "--jobs", "2"])
    rows = {r["seed_id"]: r for r in json.loads(out.read_text())["rows"]}
    assert set(rows) == {TC, TD}
    assert (rows[TC]["fixed_install"], rows[TC]["verdict"]) == ("0.1.9", recheck.REJECT_EFFECT)
    assert rows[TC]["poc"]["effect_seen"] is True and rows[TC]["harmless"]["handled"] is True
    assert (rows[TD]["fixed_install"], rows[TD]["verdict"]) == ("1.2.1", recheck.PASS)
    assert rows[TD]["spec"] is None


def test_several_spec_folders_the_first_with_the_seed_wins(dataset, docker, tmp_path):
    other = tmp_path / "other-spec"
    other.mkdir()
    out = tmp_path / "r.json"
    recheck.main(["--dataset", str(dataset), "--out", str(out), "--seeds", LF,
                  "--spec-seeds", str(other), "--spec-seeds", str(SPEC)])
    (row,) = json.loads(out.read_text())["rows"]
    assert row["spec"] == str(SPEC / LF) and row["fixed_install"] == "5.0.0"


def test_a_closure_is_the_datasets_own(tmp_path, docker):
    """A transitive or real-world consumer: the stored app spec points at the build it was
    made in; the recheck uses this dataset's code, lock and M."""
    ds = tmp_path / "built"
    app = AppSpec(source="/elsewhere/code/", lockfile="/elsewhere/shared/requirements.lock",
                  library_pin="linuxfabrik-lib==4.4.0", deps="/elsewhere/shared/deps/")
    d = _seed_dir(ds, LF, fixed="5.0.0", app=app)
    (d / "shared" / "requirements.lock").write_text("linuxfabrik-lib==4.4.0\n")
    (d / "shared" / "deps").mkdir()
    out = tmp_path / "r.json"
    recheck.main(["--dataset", str(ds), "--out", str(out)])
    (spec,) = [s for s in docker["images"] if isinstance(s, AppSpec)]
    assert spec.source == str(d / "D" / "synth" / "code") + "/"
    assert spec.lockfile == str(d / "shared" / "requirements.lock")
    assert spec.deps == str(d / "shared" / "deps") + "/"
    assert spec.library_pin == "linuxfabrik-lib==5.0.0"


def test_a_relative_dataset_gives_absolute_closure_paths(tmp_path, docker, monkeypatch):
    """PR #183 review: the image builder resolves a relative app path against the repo, so
    a relative --dataset must still give the closure as absolute paths into that dataset."""
    ds = tmp_path / "built"
    app = AppSpec(source="/elsewhere/code/", lockfile="/elsewhere/shared/requirements.lock",
                  library_pin="linuxfabrik-lib==4.4.0", deps="/elsewhere/shared/deps/")
    d = _seed_dir(ds, LF, fixed="5.0.0", app=app)
    (d / "shared" / "requirements.lock").write_text("linuxfabrik-lib==4.4.0\n")
    (d / "shared" / "deps").mkdir()
    monkeypatch.chdir(tmp_path)
    assert recheck.main(["--dataset", "built", "--out", "r.json"]) == 0
    (spec,) = [s for s in docker["images"] if isinstance(s, AppSpec)]
    d = d.resolve()
    assert spec.source == str(d / "D" / "synth" / "code") + "/"
    assert spec.lockfile == str(d / "shared" / "requirements.lock")
    assert spec.deps == str(d / "shared" / "deps") + "/"
    # and through seed_for alone, with a relative program folder
    seed = recheck.seed_for(Path("built") / LF / "D" / "synth")
    assert Path(seed.app.source).is_absolute() and Path(seed.app.lockfile).is_absolute()


def test_out_inside_the_dataset_is_refused(dataset):
    with pytest.raises(SystemExit):
        recheck.main(["--dataset", str(dataset), "--out", str(dataset / "x.json")])


def test_a_seed_that_errors_is_a_row_and_the_others_go_on(dataset, docker, tmp_path, monkeypatch):
    real = recheck.recheck_one

    def flaky(pdir, spec_seeds=None):
        if pdir.parent.parent.name == TD:
            raise RuntimeError("docker went away")
        return real(pdir, spec_seeds)
    monkeypatch.setattr(recheck, "recheck_one", flaky)
    out = tmp_path / "r.json"
    recheck.main(["--dataset", str(dataset), "--out", str(out)])
    res = json.loads(out.read_text())
    assert res["errors"] == 1 and res["summary"]["programs"] == 2
