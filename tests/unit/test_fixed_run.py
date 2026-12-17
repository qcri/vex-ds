"""The fixed run (#34, phase C of the code pass).

After the SYNTH loop admits a parent, its PoC is fired once more at the same app
with the library at `library.fixed_version`, in a second container. If the effect
still fires, the parent does not test its CVE: it is rejected with its whole
lineage (Jawed, 2026-10-07 Q2) and no new SYNTH attempt is made (2026-10-13).
Docker is stubbed here; tests/integration/test_fixed_run_docker.py runs it for real.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build import run
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import AppSpec, Seed, load_seed, seed_paths
from vexds.verify import gate
from vexds.verify.dyn import VDynResult
from vexds.verify.probes import (
    FIXED_PROBE, ROLE_DECIDES_AFFECTED, ProbeResult, fixed_probes_for, load_catalogue)

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))


def _seed(fixed="6.0.1", app=None) -> Seed:
    library = SEED.library.model_copy(update={"fixed_version": fixed})
    return SEED.model_copy(update={"library": library, "app": app})


# --------------------------------------------------------------------------
# The model, the menu, the paper seeds
# --------------------------------------------------------------------------


def test_fixed_version_is_optional():
    assert SEED.library.fixed_version is None


def test_the_fixed_run_probe_is_decisive_and_reuses_no_effect():
    (probe,) = fixed_probes_for()
    assert (probe.name, probe.role) == (FIXED_PROBE, ROLE_DECIDES_AFFECTED)
    assert load_catalogue()["probes"][FIXED_PROBE]["check"] == "no_effect"


PAPER = {
    "banks-cve-2026-44209": "2.4.2", "monai-cve-2025-58757": "1.5.1",
    "pyjwt-cve-2026-48522": "2.13.0",
    "pyyaml-cve-2020-14343": "6.0.1", "snorkel-cve-2026-31223": None,
    "terminal-controller-cve-2025-61492": None, "utcp-cli-cve-2026-45369": "1.1.2",
    # The 10 other direct seeds of the 24 (committed 2026-11-10 for the rebuild).
    "copier-cve-2025-55214": "9.9.1", "dulwich-cve-2026-42563": "1.2.5",
    "flask-reuploaded-cve-2026-27641": "1.5.0", "linuxfabrik-lib-cve-2026-55426": "5.0.0",
    "numexpr-cve-2023-39631": "2.8.5", "owlmixin-cve-2017-16618": "2.0.0",
    "pyyaml-cve-2017-18342": "5.1", "redshift-connector-cve-2026-8838": "2.1.14",
    # the fix commit (`library.fixed_commit`): 1.4.1 never reached PyPI (2026-12-13)
    "templated_dictionary-cve-2023-6395": "git+https://github.com/xsuchy/templated-dictionary"
                                          "@bcd90f0dafa365575c4b101e6f5d98c4ef4e4b69",
    "transmute-core-cve-2023-47204": "1.13.5",
}


def test_the_paper10_direct_seeds_carry_their_fixed_version():
    """What each seed's fixed run installs (`fixed_install`); the transitive twins the same.
    terminal-controller and snorkel have no fix: the gate rejects them (2026-12-13)."""
    got, twins = {}, {}
    for p in seed_paths(REPO / "datasets/paper10-direct/spec/seeds"):
        s = load_seed(p)
        got[s.seed_id] = s.library.fixed_install
    assert got == PAPER
    for p in seed_paths(REPO / "datasets/paper10/spec/seeds"):
        s = load_seed(p)
        twins[s.seed_id.removesuffix("-transitive")] = s.library.fixed_install
    assert {k: v for k, v in PAPER.items() if k in twins} == twins


# --------------------------------------------------------------------------
# fixed_run: when it cannot measure
# --------------------------------------------------------------------------


def _sandbox(tmp_path, backend="docker"):
    wd = tmp_path / "wd"
    wd.mkdir()
    (wd / "app.py").write_text("print('app')\n")
    (wd / "poc.py").write_text("print('poc')\n")
    (wd / "poc.stdout").write_text("the parent's own capture\n")
    return SimpleNamespace(workdir=wd, backend=backend)


@pytest.mark.parametrize("seed,backend,reason", [
    (_seed(fixed=None), "docker", "no fixed version"),
    (_seed(), "host", "docker backend"),
])
def test_unavailable_without_a_version_or_docker(tmp_path, seed, backend, reason):
    r = gate.fixed_run(_sandbox(tmp_path, backend), seed)
    assert not r.measured and not r.triggered and reason in r.evidence["reason"]


def test_unavailable_when_the_fixed_image_does_not_build(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("pip failed")
    monkeypatch.setattr(dockersandbox, "ensure_cve_image", boom)
    r = gate.fixed_run(_sandbox(tmp_path), _seed())
    assert not r.measured and "did not build" in r.evidence["reason"]


def test_unavailable_when_the_container_gives_no_reading(tmp_path, monkeypatch):
    monkeypatch.setattr(dockersandbox, "ensure_cve_image", lambda *a, **k: "img")
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda *a, **k: {"docker_error": "run timed out"})
    r = gate.fixed_run(_sandbox(tmp_path), _seed())
    assert not r.measured and "no reading" in r.evidence["reason"]
    assert "timed out" in r.evidence["error"]


# --------------------------------------------------------------------------
# fixed_run: the second container
# --------------------------------------------------------------------------


def _reading(fires: bool) -> dict:
    return ProbeResult(FIXED_PROBE, "control", not fires, ROLE_DECIDES_AFFECTED,
                       evidence={"effect_seen": fires, "app_ran": True}).to_dict()


def test_the_fixed_image_and_a_copy_of_the_workdir(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(dockersandbox, "ensure_cve_image",
                        lambda purl, version, **k: seen.update(version=version) or "img-fixed")

    def container(image, wd, **k):
        seen.update(image=image, driver=k["driver"],
                    seed=json.loads((wd / "seed.json").read_text()),
                    files=sorted(p.name for p in wd.iterdir()))
        (wd / "poc.stdout").write_text("overwritten in the copy\n")
        return {"fixed": _reading(fires=True)}

    monkeypatch.setattr(dockersandbox, "run_verify_container", container)
    sb = _sandbox(tmp_path)
    r = gate.fixed_run(sb, _seed())
    assert seen["version"] == "6.0.1" and seen["image"] == "img-fixed"
    assert seen["driver"] == gate.FIXED_DRIVER_FILE
    assert seen["seed"]["library"]["version"] == "6.0.1"
    assert {"app.py", "poc.py", gate.FIXED_DRIVER_FILE} <= set(seen["files"])
    assert (sb.workdir / "poc.stdout").read_text() == "the parent's own capture\n"
    assert r.measured and not r.triggered and r.evidence["fixed_version"] == "6.0.1"


def test_a_staged_app_closure_gets_the_library_pin_flipped(tmp_path, monkeypatch):
    app = AppSpec(source="apps/x", lockfile="apps/x/requirements.lock",
                  library_pin="pyyaml==5.3.1")
    pins = []
    monkeypatch.setattr(dockersandbox, "ensure_app_image",
                        lambda spec, **k: pins.append(spec.library_pin) or "img-app")
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda *a, **k: {"fixed": _reading(fires=False)})
    r = gate.fixed_run(_sandbox(tmp_path), _seed(app=app))
    assert pins == ["pyyaml==6.0.1"] and r.measured and r.triggered


def test_the_driver_runs_only_vdyn_with_the_fixed_probe():
    compile(gate.FIXED_DRIVER, gate.FIXED_DRIVER_FILE, "exec")
    assert "v_dyn(" in gate.FIXED_DRIVER and "fixed_probes_for()" in gate.FIXED_DRIVER
    assert "verify(" not in gate.FIXED_DRIVER.replace("v_dyn(", "")


def test_the_container_runner_takes_another_driver(monkeypatch, tmp_path):
    cmds = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: cmds.append(cmd) or SimpleNamespace(
        stdout='{"fixed": {}}', stderr="", returncode=0))
    dockersandbox.run_verify_container("img", tmp_path, driver="run_fixed.py")
    dockersandbox.run_verify_container("img", tmp_path)
    assert cmds[0][-2:] == [dockersandbox.HARNESS_PYTHON, "run_fixed.py"]
    assert cmds[1][-2:] == [dockersandbox.HARNESS_PYTHON, "run_harness.py"]


# --------------------------------------------------------------------------
# The verdict and the metrics
# --------------------------------------------------------------------------


class _Breakdown:
    def __init__(self):
        self.v_dyn = VDynResult(ok=True, location_reached=True, side_effect_observed=True,
                                runnable=True, server_exit_code=0, duration_s=0.1,
                                detail="exploit run")

    @property
    def admitted(self):
        return self.v_dyn.ok


@pytest.mark.parametrize("fires,measured,admitted,state", [
    (True, True, False, "fires"),
    (False, True, True, "clean"),
    (False, False, False, "unavailable"),     # no reading rejects too (2026-12-13)
])
def test_apply_and_state(fires, measured, admitted, state):
    reading = ProbeResult(FIXED_PROBE, "control", not fires, ROLE_DECIDES_AFFECTED,
                          measured=measured, evidence={"fixed_version": "6.0.1",
                                                       **({} if measured else {"reason": "no fixed version"})})
    v = _Breakdown()
    assert gate.apply_fixed_reading(v, reading) is admitted
    assert v.v_dyn.probe(FIXED_PROBE) is reading
    assert run.fixed_state(reading) == state
    assert ("does not test its CVE" in v.v_dyn.detail) is (state == "fires")
    assert ("no fixed-version reading (no fixed version)" in v.v_dyn.detail) is (state == "unavailable")
    assert run.fixed_cause(reading) == ("fixed_run_unavailable" if state == "unavailable" else "fixed_run")


def test_a_parent_rejected_by_the_fixed_run_is_not_counted_as_admitted():
    """#42 review point 5: the synth block is written before the fixed run."""
    from vexds.build.run import aggregate, mark_rejected_by_fixed_run

    def seed_metrics(admitted):
        return {"seed_id": "s", "wall_s": 1.0, "mutants": [], "obfuscations": [],
                "counts": {"disagreements": 0},
                "synth": {"n_attempts": 1, "admitted": admitted, "cost_usd": None,
                          "retries_to_first_affected": 0, "prompt_tokens": 0,
                          "completion_tokens": 0, "synth_wall_s": 0.0, "by_target": {}}}

    rejected = seed_metrics(True)
    mark_rejected_by_fixed_run(rejected)
    assert rejected["synth"] == {**seed_metrics(False)["synth"], "rejected_by": "fixed_run"}
    out = aggregate([rejected], None, None)
    assert out["n_seeds_synth_admitted"] == 0 and out["N_total_samples"] == 0
    assert aggregate([seed_metrics(True)], None, None)["n_seeds_synth_admitted"] == 1


# --------------------------------------------------------------------------
# An unavailable fixed run admits, and is counted with its reason (2026-12-10)
# --------------------------------------------------------------------------


@pytest.mark.parametrize("reason, kind", [
    ("no fixed version", "no fixed version"),
    ("the fixed image did not build: CalledProcessError", "image did not build"),
    ("the fixed run gave no reading", "no reading"),
    ("the app did not run", "no reading"),
    ("the fixed run needs the docker backend", "not docker"),
    (None, "unknown"),
])
def test_unavailable_kind(reason, kind):
    assert gate.unavailable_kind(reason) == kind


def test_the_summary_counts_parents_with_no_fixed_run():
    out = gate.fixed_run_summary([("a", "clean", None), ("b", "unavailable", "no fixed version"),
                                  ("c", "unavailable", "the fixed image did not build: X"),
                                  ("d", "unavailable", "no fixed version"), ("e", None, None)])
    assert out == {"checked": 4, "clean": 1, "fires": 0, "no_fixed_run": 3,
                   "by_reason": {"image did not build": 1, "no fixed version": 2},
                   "seeds": {"b": "no fixed version", "c": "the fixed image did not build: X",
                             "d": "no fixed version"}}


def test_the_summary_counts_rows_not_seed_ids():
    """PR #183 review: `report paper` takes one seed in several --part inputs, so two
    unavailable parents of one seed count twice, with both reasons."""
    out = gate.fixed_run_summary([("a", "unavailable", "no fixed version"),
                                  ("a", "unavailable", "the fixed image did not build: X"),
                                  ("a", "unavailable", "no fixed version"), ("b", "clean", None)])
    assert (out["checked"], out["clean"], out["no_fixed_run"]) == (4, 1, 3)
    assert out["by_reason"] == {"image did not build": 1, "no fixed version": 2}
    assert out["seeds"] == {"a": "no fixed version; the fixed image did not build: X"}


def test_the_build_summary_counts_the_parents_with_no_fixed_run():
    from vexds.build.run import aggregate

    def seed_metrics(sid, state, reason=None, admitted=True):
        m = {"seed_id": sid, "wall_s": 1.0, "mutants": [], "obfuscations": [],
             "counts": {"disagreements": 0}, "fixed_run": state,
             "synth": {"n_attempts": 1, "admitted": admitted, "cost_usd": None,
                       "retries_to_first_affected": 0, "prompt_tokens": 0, "completion_tokens": 0}}
        return {**m, "fixed_run_reason": reason} if reason else m

    out = aggregate([seed_metrics("a", "clean"), seed_metrics("b", "unavailable", "no fixed version"),
                     seed_metrics("c", "unavailable", "no fixed version", admitted=False),
                     seed_metrics("f", "fires", admitted=False), seed_metrics("old", "unavailable"),
                     seed_metrics("none", None, admitted=False)], None, None)
    # every parent that reached the fixed run counts, admitted or rejected by it; "old" is a
    # metrics.json written before the reason was kept; "none" never reached it
    assert out["fixed_run"] == {"checked": 5, "clean": 1, "fires": 1, "no_fixed_run": 3,
                                "by_reason": {"no fixed version": 2, "unknown": 1},
                                "seeds": {"b": "no fixed version", "c": "no fixed version", "old": None}}


def test_a_rejected_transitive_parent_leaves_no_promoted_closure(tmp_path):
    """#42 review point 7: the closure is promoted when the parent is admitted."""
    from vexds.build.run import drop_promoted_closure
    from vexds.store import progstore
    code = progstore.store_path(tmp_path, progstore.STORE_D, "synth") / progstore.CODE_DIR
    code.mkdir(parents=True)
    (code / "app.py").write_text("x = 1\n")
    lock = tmp_path / progstore.SHARED_DIR / progstore.LOCK_FILE
    lock.parent.mkdir(parents=True)
    lock.write_text("banks==2.4.1\n")
    (tmp_path / progstore.STORE_REJ).mkdir()
    drop_promoted_closure(tmp_path)
    assert not (progstore.store_path(tmp_path, progstore.STORE_D, "synth")).exists() and not lock.exists()
    assert (tmp_path / progstore.STORE_REJ).is_dir()
    drop_promoted_closure(tmp_path)                     # a direct seed: nothing there, no error


def test_the_poc_is_staged_before_the_fixed_run():
    """#42 review point 7: a closure sandbox starts without poc.py."""
    import inspect
    from vexds.build import run
    src = inspect.getsource(run.run_seed)
    assert src.index("_stage_poc(sandbox, synth)") < src.index("fixed_run(sandbox, seed)")


# ---- CNP: the image without the library (uninstall_from_image) ----

def test_the_uninstall_image_keeps_the_version_suffix_and_runs_pip_check(monkeypatch):
    built = {}
    monkeypatch.setattr(dockersandbox, "_image_exists", lambda tag: False)

    def fake_run(cmd, **k):
        from pathlib import Path as P
        built["tag"] = cmd[3]
        built["dockerfile"] = (P(cmd[4]) / "Dockerfile").read_text()
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    tag = dockersandbox.ensure_uninstalled_image("vexds-cve:pyyaml_5_3_1_py3_11_v0-2-0", "PyYAML")
    assert tag == built["tag"] == "vexds-cve:pyyaml_5_3_1_py3_11_no_pyyaml_v0-2-0"
    assert built["dockerfile"] == ("FROM vexds-cve:pyyaml_5_3_1_py3_11_v0-2-0\n"
                                   f"RUN pip uninstall -y PyYAML && {dockersandbox.pip_check('PyYAML')}\n")


def test_a_cnp_program_replays_in_an_image_without_the_library():
    from vexds.store.progstore import _direct_dockerfile
    assert "RUN pip uninstall -y pyyaml && { pip check " in _direct_dockerfile("base", "pyyaml", deps="pyyaml==5.3.1\n")
    assert "uninstall" not in _direct_dockerfile("base", deps="pyyaml==5.3.1\n")


def test_cnp_needs_the_docker_backend():
    from vexds.build.run import uninstalled_sandbox
    with pytest.raises(ValueError, match="docker backend"):
        uninstalled_sandbox(SimpleNamespace(backend="host", docker_image=None), "pyyaml")


def test_a_rejected_transitive_parent_keeps_its_wrapper_in_rejected(tmp_path):
    """#42 review, second round, point 4: the fixed run's rejection archives every
    file of the app (the wrapper M too) before the promoted closure is dropped."""
    from types import SimpleNamespace
    from vexds.build.run import reject_by_fixed_run
    from vexds.store import progstore
    promoted = progstore.store_path(tmp_path, progstore.STORE_D, "synth") / "code" / "wrapper_m"
    promoted.mkdir(parents=True)
    (promoted / "__init__.py").write_text("def entry(x): return x\n")
    synth = SimpleNamespace(app_py="import wrapper_m\n", poc_py="print('poc')\n",
                            app_files={"app.py": "import wrapper_m\n",
                                       "wrapper_m/__init__.py": "def entry(x): return x\n"})
    reject_by_fixed_run(tmp_path, 3, synth, {"admitted": False}, cause="fixed_run", blamed="seed")
    code = tmp_path / progstore.STORE_REJ / "synth.attempt-3" / progstore.CODE_DIR
    assert (code / "app.py").read_text() == "import wrapper_m\n"
    assert (code / "wrapper_m" / "__init__.py").read_text() == "def entry(x): return x\n"
    assert not (progstore.store_path(tmp_path, progstore.STORE_D, "synth")).exists()   # the closure is dropped


def test_a_rejected_closure_keeps_its_binary_files_byte_for_byte(tmp_path):
    """A real app's closure, reused, promotes databases, PDFs and images into
    synth/code/: the rejection copies them as bytes (no decode, no crash), and
    SYNTH's own app_files win over the promoted copy."""
    from vexds.build.run import reject_by_fixed_run
    from vexds.store import progstore
    png = b"\x89PNG\r\n\x00\xff\xfe"
    code = progstore.store_path(tmp_path, progstore.STORE_D, "synth") / progstore.CODE_DIR
    (code / "utils").mkdir(parents=True)
    (code / "__pycache__").mkdir()
    (code / "app.py").write_text("promoted\n")
    (code / "utils" / "photo.png").write_bytes(png)
    (code / "__pycache__" / "app.cpython-311.pyc").write_bytes(b"\x00\xff")
    synth = SimpleNamespace(app_py="synth\n", poc_py=None, app_files={"app.py": "synth\n"})
    reject_by_fixed_run(tmp_path, 1, synth, None, cause="comment_strip", blamed="consumer",
                        detail="a comment")
    archived = tmp_path / progstore.STORE_REJ / "synth.attempt-1" / progstore.CODE_DIR
    assert (archived / "utils" / "photo.png").read_bytes() == png
    assert (archived / "app.py").read_text() == "synth\n"
    assert not (archived / "__pycache__").exists()
    assert not (progstore.store_path(tmp_path, progstore.STORE_D, "synth")).exists()


def test_a_rejected_direct_parent_keeps_its_app(tmp_path):
    from types import SimpleNamespace
    from vexds.build.run import reject_by_fixed_run
    from vexds.store import progstore
    reject_by_fixed_run(tmp_path, 0, SimpleNamespace(app_py="x = 1\n", poc_py=None, app_files=None),
                        None, cause="fixed_run", blamed="seed", reused=True)
    archive = tmp_path / progstore.STORE_REJ / "synth.attempt-0"
    assert sorted(p.relative_to(archive).as_posix() for p in archive.rglob("*") if p.is_file()) \
        == ["code/app.py", "rejection.json", "verdict.json"]   # nothing promoted, nothing more
    assert json.loads((archive / "rejection.json").read_text()) == \
        {"rej_kind": "synth_rejected", "rej_cause": "fixed_run", "rej_blamed": "seed", "rej_reused": True}


# ---- PR #140 review: a reused transitive closure is archived whole ----

M_INIT = "import yaml\n\ndef parse_config(t):\n    return yaml.load(t, Loader=yaml.Loader)\n"
M_TOML = "[project]\nname = \"config-ingest\"\n"


def _frozen_closure(root: Path, seed_id: str) -> None:
    """A dataset an earlier transitive build left, as `_stage_frozen_closure` reads
    it: the app and a helper module in synth/code/, M packaged in shared/deps/."""
    from vexds.store import progstore
    seed_dir = root / seed_id
    code = seed_dir / progstore.lineage_name("synth") / progstore.CODE_DIR
    (code / "helpers").mkdir(parents=True)
    (code / "app.py").write_text("import config_ingest\nfrom helpers import util\n")
    (code / "helpers" / "util.py").write_text("X = 1\n")
    shared = seed_dir / progstore.SHARED_DIR
    shared.mkdir()
    (shared / progstore.LOCK_FILE).write_text("PyYAML==5.3.1\n")
    (shared / "poc.py").write_text("print('poc')\n")
    m = shared / progstore.DEPS_DIR / "config-ingest"
    (m / "config_ingest").mkdir(parents=True)
    (m / "config_ingest" / "__init__.py").write_text(M_INIT)
    (m / "pyproject.toml").write_text(M_TOML)


def _reused_closure_build(tmp_path, monkeypatch, by, verdict=None):
    """run_seed with --reuse-app over a frozen transitive closure, stubbed below the
    pipeline (no Docker, no LLM), with a DB: the gate answers `verdict` (admits by
    default); `by` = fixed_run makes the fixed run fire, comment_strip refuses the strip."""
    from contextlib import contextmanager
    from vexds.build.strip_comments import CommentStripRefused
    from vexds.store import db as dbmod
    from vexds.verify.gate import VerdictBreakdown, VSpecResult, VStatResult

    seeds = REPO / "tests/fixtures/seeds"
    seed = load_seed(seeds / "pyyaml_cve_2020_14343_transitive.yaml")
    _frozen_closure(tmp_path / "frozen", seed.seed_id)
    admitted = VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=True, side_effect_observed=True, runnable=True,
                         server_exit_code=0, duration_s=0.1, detail="dyn", probes=[]))

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "workdir"
        wd.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=wd, backend="host")

    def refuse(source):
        raise CommentStripRefused("tree check")
    monkeypatch.setattr(run, "SEEDS_DIR", seeds)
    monkeypatch.setattr(run, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run, "verify", lambda *a, **kw: verdict or admitted)
    monkeypatch.setattr(run, "fixed_run", lambda sb, seed: None)
    monkeypatch.setattr(run, "fixed_state", lambda reading: "fires" if by == "fixed_run" else "clean")
    monkeypatch.setattr(run, "apply_fixed_reading", lambda aff, reading: by != "fixed_run")
    monkeypatch.setattr(run, "strip_comments", refuse)

    rec = dbmod.Recorder(dbmod.connect(tmp_path / "out" / "vexds.db"), tmp_path / "out")
    m = run.run_seed(seed.seed_id, tmp_path / "out", retry_app=0, retry_poc=0, cost_in=0,
                     cost_out=0, reuse_from=tmp_path / "frozen", recorder=rec)
    return m, tmp_path / "out" / seed.seed_id, rec


def _stored_record(out, rec):
    """The one D_rej attempt's rejection record, from its row and from rejection.json
    (asserted equal)."""
    from vexds.store import rejection
    (row,) = rec.conn.execute("SELECT rej_kind, rej_cause, rej_blamed, rej_reused FROM programs "
                              "WHERE store = 'D_rej'").fetchall()
    found = rejection.read(out / "D_rej" / "synth.attempt-0")
    assert tuple(row) == (found["rej_kind"], found["rej_cause"], found["rej_blamed"],
                          int(found["rej_reused"]))
    return found


@pytest.mark.parametrize("by", ["fixed_run", "comment_strip"])
def test_a_rejected_reused_closure_keeps_its_helpers_and_m(tmp_path, monkeypatch, by):
    """--reuse-app over a transitive seed: SYNTH's stand-in holds app.py alone, so
    the archive is read from the promoted closure. Both rejections (the fixed run
    and the comment strip, P12) keep app.py, the helper module and the packaged M
    under D_rej/ before D/synth/ and shared/deps/ are dropped. The record (row and
    rejection.json): the fixed run blames the seed, the strip the consumer, and the
    parent is rej_reused (#169 review)."""
    from vexds.store import progstore
    m, out, rec = _reused_closure_build(tmp_path, monkeypatch, by)
    assert _stored_record(out, rec) == {
        "rej_kind": "synth_rejected", "rej_cause": by,
        "rej_blamed": "seed" if by == "fixed_run" else "consumer", "rej_reused": True}
    assert m["synth"]["rejected_by"] == by and m["counts"]["n_samples"] == 0
    archive = out / progstore.STORE_REJ / "synth.attempt-0"
    assert (archive / "code" / "app.py").read_text() == "import config_ingest\nfrom helpers import util\n"
    assert (archive / "code" / "helpers" / "util.py").read_text() == "X = 1\n"
    assert (archive / "deps" / "config-ingest" / "config_ingest" / "__init__.py").read_text() == M_INIT
    assert (archive / "deps" / "config-ingest" / "pyproject.toml").read_text() == M_TOML
    assert (archive / "poc.py").read_text() == "print('poc')\n"
    assert not (out / progstore.STORE_D).exists()
    assert not (out / progstore.SHARED_DIR / progstore.DEPS_DIR).exists()


def test_a_reused_closure_the_gate_rejects_takes_its_verdicts_blame(tmp_path, monkeypatch):
    """A --reuse-app closure the current gate rejects (snorkel-T: V_stat finds no path,
    V_dyn passes): cause v_stat, blamed as SYNTH's `blame` blames that verdict (the
    consumer), rej_reused; the attempt's metrics carry the same blame."""
    from vexds.verify.gate import VerdictBreakdown, VSpecResult, VStatResult
    no_path = VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=False, detail="0 paths", rule="B506", issues_for_rule=0, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=True, side_effect_observed=True, runnable=True,
                         server_exit_code=0, duration_s=0.1, detail="dyn", probes=[]))
    m, out, rec = _reused_closure_build(tmp_path, monkeypatch, "gate", verdict=no_path)
    assert m["synth"]["attempts"][0]["blame"] == "app"
    assert _stored_record(out, rec) == {"rej_kind": "synth_rejected", "rej_cause": "v_stat",
                                        "rej_blamed": "consumer", "rej_reused": True}


def test_the_cve_image_tag_carries_the_extra_reqs():
    """A seed that pins a dependency (terminal-controller's `mcp<2`) must not reuse
    an image built without the pin: same library, different tag."""
    from vexds.sandbox import docker as dockersandbox
    plain = dockersandbox.cve_image_tag("pkg:pypi/terminal-controller", "0.1.7", "3.11")
    pinned = dockersandbox.cve_image_tag("pkg:pypi/terminal-controller", "0.1.7", "3.11", ["mcp<2"])
    assert plain == "vexds-cve:terminal_controller_0_1_7_py3_11_v0-2-0"
    assert pinned != plain and pinned.endswith("_v0-2-0") and "_x" in pinned
    assert pinned == dockersandbox.cve_image_tag("pkg:pypi/terminal-controller", "0.1.7", "3.11", ["mcp<2"])
