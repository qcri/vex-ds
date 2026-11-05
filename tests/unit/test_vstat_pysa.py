"""V_stat runs CodeQL and Pysa, and passes when at least one gives the verdict the
label expects, with CodeQL deciding a not_affected mutant when it gives a verdict
(#78). Pure Python: CodeQL and Pysa are stubbed, except the last test,
which runs a real pyre when one is on PATH."""

import sys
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


def test_a_class_relative_sink_resolves_to_where_it_is_defined(monkeypatch, tmp_path):
    """banks' `Prompt.text`: the class path is followed, not just the last name."""
    pkg = tmp_path / "fakebanks"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from .prompt import Prompt\n")
    (pkg / "prompt.py").write_text("class Prompt:\n    def text(self):\n        pass\n")
    (tmp_path / "fakeply").mkdir()
    (tmp_path / "fakeply" / "__init__.py").write_text("")
    (tmp_path / "fakeply" / "yacc.py").write_text("def yacc():\n    pass\n")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    py = Path(sys.executable)
    assert "fakebanks.prompt.Prompt.text" in stat_pysa.resolve_sink(py, "fakebanks", "Prompt.text")
    # ply's `yacc.yacc` under module `ply.yacc`: the last name.
    assert "fakeply.yacc.yacc" in stat_pysa.resolve_sink(py, "fakeply.yacc", "yacc.yacc")


@pytest.mark.parametrize("dump, matched", [
    # pyre 0.9.25's format, seen on a real run.
    ('[{"/m/seed.pysa/vexds_seed_sink_functions": [{"callable": "yaml.load"}]}]', True),
    ("[]", False),                                         # nothing matched
    ('[{"/m/seed.pysa/vexds_seed_sink_functions": []}]', False),
    ('[{"/m/seed.pysa/vexds_xi_cwe_functions": [{"callable": "shlex.quote"}]}]', False),
    ('[{"vexds_seed_sink_functions": ', False),            # truncated
])
def test_the_sink_counts_as_matched_only_with_a_match(tmp_path, dump, matched):
    (tmp_path / "q.json").write_text(dump)
    assert stat_pysa._sink_matched(tmp_path / "q.json") is matched


_MATCH = '[{"/m/seed.pysa/vexds_seed_sink_functions": [{"callable": "yaml.load"}]}]'


@pytest.mark.parametrize("stdout, code, issues", [
    ("[]", 0, 0),                          # a clean run with no issue: no path
    ("[]", 1, None),                       # a failed run is no verdict, whatever it printed
    ('{"error": "crash"}', 0, None),       # not a list of issues
    ("null", 0, None),
    ("pyre: command failed", 2, None),
])
def test_a_failed_pyre_run_gives_no_verdict(monkeypatch, tmp_path, stdout, code, issues):
    fake = tmp_path / "pyre"
    fake.write_text("#!/bin/sh\n"
                    'for a; do [ "$prev" = --dump-model-query-results ] && '
                    f"printf '%s' '{_MATCH}' > \"$a\"; prev=$a; done\n"
                    f"printf '%s' '{stdout}'\nexit {code}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("VEXDS_PYRE_BIN", str(fake))
    (tmp_path / "app.py").write_text("")
    assert stat_pysa.run_pysa(tmp_path / "app.py", "yaml.load").issues == issues


def test_a_pyre_that_cannot_start_gives_no_verdict(monkeypatch, tmp_path):
    monkeypatch.setenv("VEXDS_PYRE_BIN", str(tmp_path / "missing" / "pyre"))
    (tmp_path / "app.py").write_text("")
    run = stat_pysa.run_pysa(tmp_path / "app.py", "yaml.load")
    assert run.issues is None and "could not start" in run.detail


# --------------------------------------------------------------------------
# The rule: either engine for a path; CodeQL first for "no path"
# --------------------------------------------------------------------------

def _engines(monkeypatch, codeql_paths, pysa_issues):
    seen = {}

    def codeql(source_path, fq_call, *, expect_alert, **kw):
        seen["expect_alert"] = expect_alert
        if codeql_paths is None:   # every CodeQL failure: not ok, raw={}
            return VStatResult(ok=False, rule="codeql", issues_for_rule=0, raw={},
                               detail="codeql timed out")
        ok = (codeql_paths > 0) == expect_alert
        return VStatResult(ok=ok, rule="codeql", issues_for_rule=codeql_paths,
                           raw={"n_taint": codeql_paths}, detail=f"codeql: {codeql_paths}")
    monkeypatch.setattr(stat, "_v_stat_codeql", codeql)
    monkeypatch.setattr(stat_pysa, "run_pysa",
                        lambda *a, **k: stat_pysa.PysaRun(pysa_issues, f"pysa: {pysa_issues}"))
    return seen


def _run(tmp_path, *, expect_alert, justification=None, engine="codeql"):
    (tmp_path / "app.py").write_text("")
    return stat.v_stat(tmp_path / "app.py", VStatSpec(engine=engine), expect_alert=expect_alert,
                       justification=justification, fq_call="yaml.full_load", module="yaml")


@pytest.mark.parametrize("codeql_paths, pysa_issues, ok, agree", [
    (0, 1, True, False),        # dead guard: CodeQL sees `if False:`, Pysa does not
    (1, 1, False, True),        # both find a path to a "not affected" call: refused
    (1, 0, False, False),       # Pysa lost the call CodeQL sees: CodeQL's path refuses
    (0, 0, True, True),
    (1, None, False, None),     # no Pysa verdict: CodeQL decides
    (None, 0, True, None),      # no CodeQL verdict: Pysa decides
    (None, 1, False, None),
    (None, None, False, None),  # neither engine: refused
])
def test_a_not_affected_mutant(monkeypatch, tmp_path, codeql_paths, pysa_issues, ok, agree):
    _engines(monkeypatch, codeql_paths, pysa_issues)
    res = _run(tmp_path, expect_alert=False,
               justification=VexJustification.vulnerable_code_not_in_execute_path)
    assert res.ok is ok
    assert res.raw["engines_agree"] is agree
    assert res.rule == "codeql+pysa:yaml.full_load"
    assert ("disagree" in res.detail) is (agree is False)
    assert ("holds the mutant back" in res.detail) is (agree is False and not ok)


@pytest.mark.parametrize("codeql_paths, pysa_issues, ok", [
    (0, 1, True),            # a path CodeQL misses, Pysa finds
    (2, 0, True),
    (0, 0, False),
    (0, None, False),
    (None, 1, True),            # no CodeQL verdict, Pysa finds the path
    (None, 0, False),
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


# --------------------------------------------------------------------------
# Both verdicts are stored
# --------------------------------------------------------------------------

def test_the_engine_verdicts_cross_the_container_hop(monkeypatch, tmp_path):
    from vexds.verify.gate import breakdown_from_container
    _engines(monkeypatch, 1, 0)
    res = _run(tmp_path, expect_alert=False,
               justification=VexJustification.vulnerable_code_not_in_execute_path)
    sent = {"v_stat_ok": res.ok, "v_stat_raw": stat.engine_verdicts(res.raw)}
    got = breakdown_from_container(sent, rule=res.rule, v_stat_required=True).v_stat.raw
    assert got == {"n_taint": 1, "codeql_ok": False, "pysa_issues": 0, "pysa_ok": True,
                   "engines_agree": False}


def test_only_the_engine_fields_are_stored():
    """Bandit's raw is its whole report: none of it is kept."""
    assert stat.engine_verdicts({"results": [1], "metrics": {}}) == {}


# --------------------------------------------------------------------------
# What CodeQL is given: the boundary query, direct seeds included (#103 review)
# --------------------------------------------------------------------------

def test_a_direct_query_takes_the_receiver_and_the_direct_steps():
    from vexds.verify.boundary import boundary_query
    q = boundary_query("Prompt.text", "banks", ["CWE-94"], direct=True)
    assert 'getMember("Prompt").getMember("text")' in q   # not module `Prompt`
    assert "k = m.getObject()" in q                         # Prompt(body).text()
    assert 'API::moduleImport("banks").getAMember*().getACall()' in q   # through banks
    assert '"mkstemp"' in q                                 # a temp file's path


def test_a_transitive_query_is_unchanged():
    from vexds.verify.boundary import boundary_query
    q = boundary_query("Prompt.text", "banks", ["CWE-94"])
    assert "k = m.getObject()" not in q and "mkstemp" not in q


def test_codeql_runs_the_boundary_query_for_a_direct_seed(monkeypatch, tmp_path):
    """No more VstatTaint.ql with --external seedSink: the query file is boundary.ql,
    built with direct=True when there is no source root."""
    seen = {}
    monkeypatch.setattr(stat, "_codeql_bin", lambda: "codeql")

    def fake_run(cmd, **kw):
        import subprocess as sp
        if cmd[1:3] == ["query", "run"]:
            seen["query"] = Path(cmd[3]).read_text()
            seen["external"] = any(c.startswith("--external") for c in cmd)
        out = '{"result-sets": [{"rows": 2}]}' if cmd[1:3] == ["bqrs", "info"] else ""
        return sp.CompletedProcess(cmd, 0, out, "")
    monkeypatch.setattr(stat.subprocess, "run", fake_run)
    (tmp_path / "app.py").write_text("")
    res = stat._v_stat_codeql(tmp_path / "app.py", "LabelModel.load", expect_alert=True,
                              module="snorkel.labeling.model.label_model", cwe=["CWE-502"])
    assert res.ok and res.raw == {"n_taint": 2}
    assert not seen["external"] and '"mkstemp"' in seen["query"]
