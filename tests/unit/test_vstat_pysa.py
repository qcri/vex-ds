"""V_stat runs CodeQL and Pysa, and passes when at least one gives the verdict the
label expects (#78). Pure Python: CodeQL and Pysa are stubbed, except the last test,
which runs a real pyre when one is on PATH."""

from pathlib import Path

import pytest

from vexds.spec.models import VStatSpec, VexJustification
from vexds.verify import stat, stat_pysa
from vexds.verify.stat import VStatResult


# --------------------------------------------------------------------------
# What Pysa is given
# --------------------------------------------------------------------------

def test_the_sink_query_taints_every_argument_of_the_call():
    one = stat_pysa.sink_models(["yaml.full_load"])
    assert 'where = [fully_qualified_name.equals("yaml.full_load")]' in one
    assert "model = [Parameters(TaintSink[SeedSink])]" in one
    assert 'find = "functions"' in one and 'find = "methods"' in one
    two = stat_pysa.sink_models(["pkg.f", "pkg.core.f"])
    assert 'AnyOf(fully_qualified_name.equals("pkg.f"), fully_qualified_name.equals("pkg.core.f"))' in two


def test_the_xi_cwe_sanitizers_stop_the_taint():
    models = stat_pysa.sanitizer_models(["shlex.quote"])
    assert 'fully_qualified_name.equals("shlex.quote")' in models
    assert "AllParameters(Sanitize[TaintInTaintOut])" in models
    assert stat_pysa.sanitizer_models([]) == ""


def test_the_search_path_holds_only_what_the_program_imports(tmp_path):
    site = tmp_path / "site"
    for pkg in ("yaml", "flask", "werkzeug", "numpy"):
        (site / pkg).mkdir(parents=True)
    (site / "terminal_controller.py").write_text("")
    proj = tmp_path / "proj"
    (proj / "config_ingest").mkdir(parents=True)
    (proj / "app.py").write_text(
        "import yaml\nfrom flask import request\nimport terminal_controller\n"
        "from config_ingest import parse_config\nimport missing_pkg\nfrom . import rel\n")
    entries = stat_pysa.search_path(proj, site, ["yaml.load"])
    assert [e["source"] for e in entries] == ["flask", "terminal_controller.py", "werkzeug", "yaml"]
    assert {e["import_root"] for e in entries} == {str(site)}
    assert stat_pysa.search_path(proj, None, ["yaml.load"]) == []


def test_a_transitive_program_brings_its_local_wrapper(tmp_path):
    (tmp_path / "config_ingest").mkdir()
    (tmp_path / "config_ingest" / "__init__.py").write_text("import yaml\n")
    (tmp_path / "poc.py").write_text("")
    (tmp_path / "app.py").write_text("import config_ingest\n")
    direct, transitive = tmp_path / "d", tmp_path / "t"
    stat_pysa.stage_project(direct, tmp_path / "app.py", with_local_packages=False)
    stat_pysa.stage_project(transitive, tmp_path / "app.py", with_local_packages=True)
    assert sorted(p.name for p in direct.iterdir()) == ["app.py"]
    assert sorted(p.name for p in transitive.iterdir()) == ["app.py", "config_ingest"]


def test_no_pyre_gives_no_verdict(monkeypatch, tmp_path):
    monkeypatch.setattr(stat_pysa, "pyre_bin", lambda: None)
    (tmp_path / "app.py").write_text("")
    assert stat_pysa.run_pysa(tmp_path / "app.py", "yaml.load").issues is None


# --------------------------------------------------------------------------
# The rule: at least one engine follows the label
# --------------------------------------------------------------------------

def _engines(monkeypatch, codeql_paths, pysa_issues):
    seen = {}

    def codeql(source_path, fq_call, *, expect_alert, **kw):
        seen["expect_alert"] = expect_alert
        ok = (codeql_paths > 0) == expect_alert
        return VStatResult(ok=ok, rule="codeql", issues_for_rule=codeql_paths, raw={},
                           detail=f"codeql: {codeql_paths}")
    monkeypatch.setattr(stat, "_v_stat_codeql", codeql)
    monkeypatch.setattr(stat_pysa, "run_pysa",
                        lambda *a, **k: stat_pysa.PysaRun(pysa_issues, f"pysa: {pysa_issues}"))
    return seen


def _run(tmp_path, *, expect_alert, justification=None, engine="codeql"):
    (tmp_path / "app.py").write_text("")
    return stat.v_stat(tmp_path / "app.py", VStatSpec(engine=engine), expect_alert=expect_alert,
                       justification=justification, fq_call="yaml.full_load", module="yaml")


@pytest.mark.parametrize("codeql_paths, pysa_issues, ok, agree", [
    (0, 1, True, False),     # dead guard: CodeQL sees `if False:`, Pysa does not
    (1, 1, False, True),     # both find a path to a "not affected" call: refused
    (1, 0, True, False),     # Pysa alone follows the label: still admitted
    (0, 0, True, True),
    (1, None, False, None),  # no Pysa verdict: CodeQL decides
])
def test_a_not_affected_mutant(monkeypatch, tmp_path, codeql_paths, pysa_issues, ok, agree):
    _engines(monkeypatch, codeql_paths, pysa_issues)
    res = _run(tmp_path, expect_alert=False,
               justification=VexJustification.vulnerable_code_not_in_execute_path)
    assert res.ok is ok
    assert res.raw["engines_agree"] is agree
    assert res.rule == "codeql+pysa:yaml.full_load"
    assert ("disagree" in res.detail) is (agree is False)


@pytest.mark.parametrize("codeql_paths, pysa_issues, ok", [
    (0, 1, True),            # a path CodeQL misses, Pysa finds
    (2, 0, True),
    (0, 0, False),
    (0, None, False),
])
def test_an_affected_parent(monkeypatch, tmp_path, codeql_paths, pysa_issues, ok):
    _engines(monkeypatch, codeql_paths, pysa_issues)
    assert _run(tmp_path, expect_alert=True, engine="semgrep").ok is ok


def test_component_not_present_expects_the_path(monkeypatch, tmp_path):
    """The library leaves the image, the app keeps its call: a path is expected."""
    seen = _engines(monkeypatch, 3, None)
    res = _run(tmp_path, expect_alert=False, justification=VexJustification.component_not_present)
    assert seen["expect_alert"] is True and res.ok


def test_bandit_keeps_its_presence_semantics(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(stat, "_v_stat_reach", lambda *a, **k: called.append(1))
    (tmp_path / "app.py").write_text("x = 1\n")
    res = stat.v_stat(tmp_path / "app.py", VStatSpec(engine="bandit", bandit_rule="B506"),
                      expect_alert=False)
    assert not called and res.rule == "B506"


# --------------------------------------------------------------------------
# A real pyre, when there is one
# --------------------------------------------------------------------------

@pytest.mark.skipif(stat_pysa.pyre_bin() is None, reason="pyre (pyre-check) is not installed")
def test_real_pysa_follows_a_helper_and_stops_at_a_constant(tmp_path):
    yaml = pytest.importorskip("yaml")
    site = Path(yaml.__file__).parent.parent
    app = ("import yaml\nfrom http.server import BaseHTTPRequestHandler\n\n"
           "def parse(b):\n    return yaml.load(b, Loader=yaml.Loader)\n\n"
           "class H(BaseHTTPRequestHandler):\n    def do_POST(self):\n"
           "        body = self.rfile.read(10)\n        parse(body)\n"
           "        yaml.load('a: 1', Loader=yaml.Loader)\n")
    (tmp_path / "app.py").write_text(app)
    assert stat_pysa.run_pysa(tmp_path / "app.py", "yaml.load", module="yaml",
                              site_packages=site).issues == 1
    (tmp_path / "app.py").write_text(app.replace("parse(body)", "parse('a: 1')"))
    assert stat_pysa.run_pysa(tmp_path / "app.py", "yaml.load", module="yaml",
                              site_packages=site).issues == 0
