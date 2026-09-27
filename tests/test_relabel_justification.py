"""Wrapper-aware justification inference + relabel guards (PR #7 review A3/A4).

A3: post-A1 (commit 4026c71) status-changing mutations rewrite the wrapper
package M and leave app.py byte-identical, so the re-labeler's structural
presence/dead-guard leg must scan M, not app.py. `pysa_relabel.infer_label`
is that leg extracted as a pure function; these tests pin its per-cell
behavior on exactly the artifact shapes the post-A1 constructor produces.

A4: an engine must never rate its own labels. `run_relabel.run_tool` refuses
(records `unresolved`) when the rater's tool equals the sample's construction
V_stat engine, and when an app.py-scoped rater meets a transitive sample.

No pyre / semgrep / codeql binaries are invoked anywhere here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO / "experiments"))

from vexds import db as dbmod
from vexds.models import load_seed

import pysa_relabel as pr  # noqa: E402
import run_relabel as rr  # noqa: E402

SEEDS_DIR = REPO / "tests" / "fixtures" / "seeds"
PYYAML_TRANSITIVE = SEEDS_DIR / "pyyaml_cve_2020_14343_transitive.yaml"
PYYAML_DIRECT = SEEDS_DIR / "pyyaml_cve_2020_14343.yaml"

# Post-A1 artifact shapes: app.py is byte-identical across ALL mutants (it
# keeps calling the reach_via wrapper); only M's body differs per cell.
APP_P = (
    "import config_ingest\n"
    "\n"
    "def handle(body):\n"
    "    return config_ingest.parse_config(body)\n"
)
WRAPPER_LIVE = (
    "import yaml\n"
    "\n"
    "def parse_config(raw):\n"
    "    return yaml.load(raw, Loader=yaml.Loader)\n"
)
WRAPPER_VCNP = (  # sink rewritten to the safe alternative
    "import yaml\n"
    "\n"
    "def parse_config(raw):\n"
    "    return yaml.safe_load(raw)\n"
)
WRAPPER_VCNIP = (  # sink dead-guarded
    "import yaml\n"
    "\n"
    "def parse_config(raw):\n"
    "    if False:\n"
    "        return yaml.load(raw, Loader=yaml.Loader)\n"
    "    return None\n"
)


def _prog(tmp_path, wrapper_src, *, seed_path=PYYAML_TRANSITIVE, app_src=APP_P):
    """Materialize a minimal archived-program dir (app.py, M, seed.json)."""
    seed = load_seed(seed_path)
    prog = tmp_path / "prog"
    prog.mkdir()
    (prog / "app.py").write_text(app_src)
    if wrapper_src is not None:
        pkg = prog / "config_ingest"
        pkg.mkdir()
        (pkg / "__init__.py").write_text(wrapper_src)
    (prog / "seed.json").write_text(seed.model_dump_json())
    return prog, json.loads((prog / "seed.json").read_text())


# -- infer_label: transitive cells scan the WRAPPER --------------------------


def test_transitive_vcnp_scans_wrapper_not_app(tmp_path):
    """The A1/A3 regression: app.py still calls reach_via, but the sink is gone
    from M -- the old app.py-scoped scan saw present>=1 and misfiled this as
    cannot_be_controlled."""
    prog, seed_raw = _prog(tmp_path, WRAPPER_VCNP)
    status, just, trace = pr.infer_label(prog, seed_raw, issues=0)
    assert (status, just) == (rr.S_NOT_AFFECTED, rr.J_NOT_PRESENT)
    assert trace["justification_scan_target"] == "config_ingest/__init__.py"
    assert trace["app_present"] >= 1  # app-side call survives; trace-only signal


def test_transitive_vcnip_dead_guard_beats_taint(tmp_path):
    """Pysa taint is flow-insensitive to `if False:`; the dead-guard test must
    win even when issues > 0."""
    prog, seed_raw = _prog(tmp_path, WRAPPER_VCNIP)
    status, just, _ = pr.infer_label(prog, seed_raw, issues=7)
    assert (status, just) == (rr.S_NOT_AFFECTED, rr.J_NOT_IN_PATH)


def test_transitive_live_sink_issue_driven_split(tmp_path):
    """With M's sink present and live, the affected / cannot_be_controlled
    split is the engine-derived leg (Pysa issues)."""
    prog, seed_raw = _prog(tmp_path, WRAPPER_LIVE)
    assert pr.infer_label(prog, seed_raw, issues=2)[:2] == (rr.S_AFFECTED, None)
    assert pr.infer_label(prog, seed_raw, issues=0)[:2] == (
        rr.S_NOT_AFFECTED, rr.J_NOT_CONTROLLED)


def test_transitive_wrapper_missing_is_unresolved_not_rescoped(tmp_path):
    """A transitive seed whose M cannot be located must be `unresolved`; a
    silent fallback to the app.py scan would re-open the A3 hole."""
    prog, seed_raw = _prog(tmp_path, None)
    status, just, trace = pr.infer_label(prog, seed_raw, issues=0)
    assert status == rr.S_UNRESOLVED and just is None
    assert "wrapper" in trace["reason"]


# -- infer_label: direct seeds keep the app.py-scoped tree -------------------


def test_direct_seed_app_scope_unchanged(tmp_path):
    direct_app = (
        "import yaml\n"
        "\n"
        "def handle(body):\n"
        "    return yaml.load(body, Loader=yaml.Loader)\n"
    )
    prog, seed_raw = _prog(tmp_path, None, seed_path=PYYAML_DIRECT, app_src=direct_app)
    status, just, trace = pr.infer_label(prog, seed_raw, issues=1)
    assert (status, just) == (rr.S_AFFECTED, None)
    assert trace["justification_scan_target"] == "app.py"

    safe_app = "def handle(body):\n    return body\n"
    prog2 = tmp_path / "prog2"
    prog2.mkdir()
    (prog2 / "app.py").write_text(safe_app)
    (prog2 / "seed.json").write_text(load_seed(PYYAML_DIRECT).model_dump_json())
    seed_raw2 = json.loads((prog2 / "seed.json").read_text())
    assert pr.infer_label(prog2, seed_raw2, issues=0)[:2] == (
        rr.S_NOT_AFFECTED, rr.J_NOT_PRESENT)


# -- run_tool refusal guards (A4 engine identity, A3 app.py scope) -----------


class _FakeRater:
    version = "fake 1.0"
    ruleset_hash = "sha256:fake"

    def __init__(self, tool="bandit", app_scoped=True):
        self.tool = tool
        self.app_scoped = app_scoped
        self.calls = []

    def relabel(self, app_py, fq_call):
        self.calls.append((app_py, fq_call))
        return {"status": rr.S_NOT_AFFECTED, "justification": rr.J_NOT_PRESENT,
                "finding_count": 0, "trace": {}}


def _seed_db(tmp_path, n_samples=1):
    conn = dbmod.connect(tmp_path / "t.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES ('s1')")
    conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('r1', 's1')")
    samples = []
    for i in range(n_samples):
        pid, sid = f"p{i}", f"smp{i}"
        conn.execute(
            "INSERT INTO programs (program_id, run_id, repo_path) VALUES (?, 'r1', ?)",
            (pid, f"programs/r1/{pid}"))
        conn.execute(
            "INSERT INTO samples (sample_id, program_id, vex_status, justification, "
            "held_out) VALUES (?,?,?,?,0)",
            (sid, pid, rr.S_NOT_AFFECTED, rr.J_NOT_PRESENT))
        samples.append({
            "sample_id": sid, "program_id": pid,
            "construction_status": rr.S_NOT_AFFECTED,
            "construction_justification": rr.J_NOT_PRESENT,
            "held_out": False, "app_py": tmp_path / "app.py",
            "fq_call": "yaml.load", "transitive": False,
            "v_stat_engine": "bandit",
        })
    conn.commit()
    return conn, samples


def _stored_status(conn, rater):
    row = conn.execute(
        "SELECT relabel_status, raw_output FROM relabels WHERE tool=?",
        (rater.tool,)).fetchone()
    return row["relabel_status"], row["raw_output"]


def test_run_tool_refuses_engine_identity(tmp_path):
    conn, samples = _seed_db(tmp_path)
    samples[0]["v_stat_engine"] = "codeql"
    rater = _FakeRater(tool="codeql")
    run = rr.run_tool(rater, conn, samples)
    assert rater.calls == []  # never invoked
    assert run["unresolved"] == [samples[0]["sample_id"]]
    status, raw = _stored_status(conn, rater)
    assert status == rr.S_UNRESOLVED and "A4" in raw


def test_run_tool_refuses_app_scoped_rater_on_transitive(tmp_path):
    conn, samples = _seed_db(tmp_path)
    samples[0]["transitive"] = True
    samples[0]["v_stat_engine"] = "codeql"  # != rater.tool: engine guard silent
    rater = _FakeRater(tool="semgrep", app_scoped=True)
    run = rr.run_tool(rater, conn, samples)
    assert rater.calls == []
    assert run["unresolved"] == [samples[0]["sample_id"]]
    status, raw = _stored_status(conn, rater)
    assert status == rr.S_UNRESOLVED and "pysa_relabel" in raw


def test_run_tool_allows_closure_rater_on_transitive(tmp_path):
    """A rater that analyzes the whole closure (PysaRater declares
    app_scoped=False) must NOT be refused on transitive samples."""
    conn, samples = _seed_db(tmp_path)
    samples[0]["transitive"] = True
    samples[0]["v_stat_engine"] = "codeql"
    rater = _FakeRater(tool="pysa", app_scoped=False)
    rr.run_tool(rater, conn, samples)
    assert len(rater.calls) == 1


def test_pysa_rater_declares_closure_scope():
    assert pr.PysaRater.app_scoped is False


def test_codeql_rater_is_retired():
    assert not hasattr(rr, "CodeqlRater")
    assert "A4" in rr.CODEQL_REMOVED_MSG


# -- compute_metrics: per-cell confusion + taint-scoped kappa (A3) -----------


def test_compute_metrics_per_cell_and_taint_scope(tmp_path):
    conn, samples = _seed_db(tmp_path, n_samples=5)
    rater = _FakeRater(tool="fake")
    rec = dbmod.Recorder(conn, tmp_path)
    rows = [
        # (construction_status, construction_just, relabel_status, relabel_just, teeth)
        (rr.S_AFFECTED, None, rr.S_AFFECTED, None, True),
        (rr.S_NOT_AFFECTED, rr.J_NOT_PRESENT, rr.S_NOT_AFFECTED, rr.J_NOT_PRESENT, False),
        (rr.S_NOT_AFFECTED, rr.J_NOT_IN_PATH, rr.S_NOT_AFFECTED, rr.J_NOT_IN_PATH, False),
        (rr.S_NOT_AFFECTED, rr.J_NOT_CONTROLLED, rr.S_NOT_AFFECTED, rr.J_NOT_CONTROLLED, False),
        (rr.S_NOT_AFFECTED, rr.J_NOT_CONTROLLED, rr.S_AFFECTED, None, False),  # disagree
    ]
    for s, (cs, cj, rs, rj, teeth) in zip(samples, rows):
        rec.record_relabel(
            s["program_id"], sample_id=s["sample_id"], tool=rater.tool,
            tool_version=rater.version, ruleset_hash=rater.ruleset_hash,
            construction_status=cs, construction_justification=cj,
            relabel_status=rs, relabel_justification=rj,
            finding_count=0, raw_output={}, is_teeth_control=teeth)

    m = rr.compute_metrics(conn, rater, include_held_out=False)
    conf = m["justification_confusion"]
    assert conf[rr.J_NOT_PRESENT] == {rr.J_NOT_PRESENT: 1}
    assert conf[rr.J_NOT_IN_PATH] == {rr.J_NOT_IN_PATH: 1}
    # The disagreeing ccbc row re-labeled affected shows up under its status.
    assert conf[rr.J_NOT_CONTROLLED] == {rr.J_NOT_CONTROLLED: 1, rr.S_AFFECTED: 1}
    # Taint scope = teeth + ccbc rows: (aff->aff, na->na, na->aff) => kappa 0.4.
    assert m["n_taint_scope"] == 3
    assert abs(m["kappa_binary_taint_scope"]["kappa"] - 0.4) < 1e-9
    assert "fidelity" in m["independence_scope"]
