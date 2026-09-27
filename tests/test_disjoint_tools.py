"""Disjoint re-labeler tools added for the label-validity story:

  * tree-sitter as the V_spec structural leg (structural_scan) -- must agree with
    the stdlib `ast` backend, so switching to it is label-preserving while giving
    an independent-parser witness.
  * OpenGrep as a V_stat-direct rater -- a Semgrep FORK, so it must be refused on
    semgrep-constructed samples (shared engine family) yet allowed on the
    Bandit-built cohort.

Pure-Python; no pyre / semgrep / opengrep binary required.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "pipeline"))
sys.path.insert(0, str(HERE.parent / "experiments"))

import structural_scan as ss  # noqa: E402
import run_relabel as rr  # noqa: E402
from vexds import db as dbmod  # noqa: E402


# -- tree-sitter vs ast: the two structural parsers must agree ---------------

_CASES = [
    # (source, names, expected_present, expected_dead)
    ("import yaml\nyaml.load(x)\n", {"load"}, 1, 0),
    ("import yaml\nif False:\n    yaml.load(x)\n", {"load"}, 1, 1),
    ("if 0:\n    load(a)\nload(b)\n", {"load"}, 2, 1),
    ("if False:\n    load(a)\nelse:\n    load(b)\n", {"load"}, 2, 1),  # else not dead
    ("def f():\n    return 1\ng(load(h(x)))\n", {"load"}, 1, 0),       # nested call
    ("wrap(y)\nother(z)\n", {"load"}, 0, 0),                          # absent
    ("if True:\n    load(a)\n", {"load"}, 1, 0),                      # true guard live
]


def test_treesitter_available():
    # The wheels are a declared dependency; if this fails, the structural leg
    # silently degrades to ast (still correct, but not the intended disjointness).
    assert ss.TREE_SITTER_AVAILABLE, "tree-sitter backend not installed"
    assert ss.DEFAULT_BACKEND == "tree-sitter"


def test_ast_and_treesitter_agree_on_cases():
    for src, names, exp_present, exp_dead in _CASES:
        a = ss.ast_scan(src, names)
        t = ss.treesitter_scan(src, names)
        assert a == (exp_present, exp_dead), (src, a)
        assert t == a, f"parser disagreement on {src!r}: ast={a} tree-sitter={t}"


def test_cross_check_reports_agreement():
    agree, a, t = ss.cross_check("import yaml\nif False:\n    yaml.load(x)\n", {"load"})
    assert agree and a == t == (1, 1)


# -- OpenGrep engine-family disjointness guard -------------------------------


class _FamilyRater:
    """Minimal rater carrying an engine_family, like OpenGrepRater."""
    version = "opengrep 1.25.0"
    ruleset_hash = "sha256:fake"
    tool = "opengrep"
    engine_family = "semgrep"
    app_scoped = True

    def __init__(self):
        self.calls = []

    def relabel(self, app_py, fq_call):
        self.calls.append((app_py, fq_call))
        return {"status": rr.S_NOT_AFFECTED, "justification": rr.J_NOT_PRESENT,
                "finding_count": 0, "trace": {}}


def _seed_db(tmp_path, v_stat_engine):
    conn = dbmod.connect(tmp_path / "t.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES ('s1')")
    conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('r1', 's1')")
    conn.execute("INSERT INTO programs (program_id, run_id, repo_path) "
                 "VALUES ('p0', 'r1', 'programs/r1/p0')")
    conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, "
                 "justification, held_out) VALUES ('smp0','p0',?,?,0)",
                 (rr.S_NOT_AFFECTED, rr.J_NOT_PRESENT))
    conn.commit()
    samples = [{
        "sample_id": "smp0", "program_id": "p0",
        "construction_status": rr.S_NOT_AFFECTED,
        "construction_justification": rr.J_NOT_PRESENT,
        "held_out": False, "app_py": tmp_path / "app.py",
        "fq_call": "yaml.load", "transitive": False,
        "v_stat_engine": v_stat_engine,
    }]
    return conn, samples


def test_opengrep_refused_on_semgrep_constructed():
    """A fork is not disjoint from its parent: opengrep must refuse a sample
    whose construction V_stat engine was semgrep."""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        conn, samples = _seed_db(Path(td), v_stat_engine="semgrep")
        rater = _FamilyRater()
        run = rr.run_tool(rater, conn, samples)
        assert rater.calls == []  # never invoked
        assert run["unresolved"] == ["smp0"]


def test_opengrep_allowed_on_bandit_constructed():
    """Bandit is a different family, so opengrep is a valid disjoint rater there."""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        conn, samples = _seed_db(Path(td), v_stat_engine="bandit")
        rater = _FamilyRater()
        rr.run_tool(rater, conn, samples)
        assert rater.calls  # invoked (not refused)


def test_engine_family_mapping():
    assert rr._engine_family("opengrep") == "semgrep"
    assert rr._engine_family("semgrep") == "semgrep"
    assert rr._engine_family("bandit") == "bandit"
    assert rr._engine_family(None) is None
