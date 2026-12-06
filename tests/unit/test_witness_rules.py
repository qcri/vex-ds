"""The witness rule of a not_affected sample states what its mutation does (#96):
each justification's rule in `writer.STRUCT_RULES` names the built forms it was
written for, and the forms must be the ones mutation_profiles.yaml builds."""

from __future__ import annotations

import pytest

from vexds.build.writer import STRUCT_RULES, _build_witness
from vexds.spec.models import VexJustification, VexStatus
from vexds.spec.profiles import load
from vexds.verify.dyn import VDynResult
from vexds.verify.gate import VerdictBreakdown
from vexds.verify.spec import VSpecResult
from vexds.verify.stat import VStatResult

PROFILES = load()


def _built_forms(justification: str) -> set[str]:
    return {name for name, t in PROFILES.transformers.items()
            if t["justification"] == justification and t["status"] == "built"}


def test_every_justification_has_a_rule():
    assert {j.value for j in STRUCT_RULES} == set(PROFILES.justifications)


@pytest.mark.parametrize("justification", PROFILES.justifications)
def test_rule_was_written_for_the_built_forms(justification):
    forms, rule = STRUCT_RULES[VexJustification(justification)]
    assert forms == _built_forms(justification), (
        f"the built {justification} forms changed: check that its witness rule "
        f"({rule!r}) still holds for them, then update STRUCT_RULES in build/writer.py")


@pytest.mark.parametrize("justification", list(STRUCT_RULES))
def test_not_affected_witness_carries_the_rule(justification):
    breakdown = VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=0, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=False, side_effect_observed=False,
                         runnable=True, server_exit_code=0, duration_s=0.1, detail="dyn"),
    )
    witness = _build_witness(VexStatus.not_affected, breakdown, location_symbol="yaml.load",
                             justification=justification)
    assert witness.struct == {"rule": STRUCT_RULES[justification][1], "location_calls_found": 1}


def _alerting(probes=()) -> VerdictBreakdown:
    """A not_affected mutant that keeps the call: V_stat alerts, V_spec holds."""
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=False, side_effect_observed=False,
                         runnable=True, server_exit_code=0, duration_s=0.1, detail="dyn",
                         probes=list(probes)),
    )


@pytest.mark.parametrize("engine", ["bandit", "semgrep", "codeql"])
@pytest.mark.parametrize("justification", list(STRUCT_RULES))
def test_a_not_affected_witness_names_the_check_behind_its_rule(justification, engine):
    """#99 point 1: the witness is V_spec (and V_dyn's component_absent for CNP), never
    V_stat, which alerts on a mutant that keeps the call; its outcome is evidence."""
    from vexds.build.writer import _build_evidence
    from vexds.verify.probes.base import ProbeResult
    absent = ProbeResult(name="component_absent", family="rerun", triggered=True)
    breakdown = _alerting([absent])
    witness = _build_witness(VexStatus.not_affected, breakdown, location_symbol="yaml.load",
                             justification=justification, vstat_engine=engine)
    assert witness.result == "holds" and witness.tool["name"].startswith("V_spec")
    cnp = justification == VexJustification.component_not_present
    assert witness.query["checks"] == ["V_spec"] + (["V_dyn:component_absent"] if cnp else [])
    alerts = _build_evidence(breakdown, poc_py=None, vstat_engine=engine).v_stat_alerts
    assert alerts[0]["result"] == "alert" and alerts[0]["count"] == 1
    assert alerts[0]["tool"]["name"] in ("bandit", "codeql+pysa")


def test_a_cnp_witness_needs_the_component_absent_probe():
    from vexds.verify.probes.base import ProbeResult
    cnp = VexJustification.component_not_present
    for probes in ([], [ProbeResult(name="component_absent", family="rerun", triggered=False)]):
        witness = _build_witness(VexStatus.not_affected, _alerting(probes), location_symbol="yaml.load",
                                 justification=cnp)
        assert witness.result == "violated", probes


@pytest.mark.parametrize("justification, app", [
    (VexJustification.vulnerable_code_not_in_execute_path,
     "from config_ingest import parse_config\n\ndef handle(body):\n"
     "    if False:\n        return parse_config(body)\n    return {}\n"),
    (VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
     "from config_ingest import parse_config\n\ndef handle(body):\n"
     "    return parse_config('a: 1')\n"),
])
def test_a_transitive_rule_names_the_wrapper_v_spec_checked(justification, app):
    """#99 point 3: the mutant rewrites the app's call to the wrapper M, and M (which
    calls yaml.load) is unchanged, so the rule, the count and V_spec's detail name the
    wrapper."""
    from vexds.spec.models import VSpecSpec
    from vexds.verify.spec import v_spec
    rv = ("config_ingest.parse_config",)
    res = v_spec(app, VSpecSpec(affected_must_contain_call_to="yaml.load"), expect_present=False,
                 justification=justification, reach_via=rv)
    assert res.ok and res.via == rv and res.location_calls_found == 1, res.detail
    assert "`config_ingest.parse_config`" in res.detail and "yaml.load" not in res.detail
    breakdown = _alerting()
    breakdown.v_spec = res
    witness = _build_witness(VexStatus.not_affected, breakdown, location_symbol="yaml.load",
                             justification=justification)
    assert "the wrapper (`config_ingest.parse_config`), the only route" in witness.struct["rule"]
    assert witness.struct["via"] == list(rv) and witness.struct["location_calls_found"] == 1


@pytest.mark.parametrize("justification", list(STRUCT_RULES))
def test_a_direct_rule_is_unchanged(justification):
    witness = _build_witness(VexStatus.not_affected, _alerting(), location_symbol="yaml.load",
                             justification=justification)
    assert witness.struct == {"rule": STRUCT_RULES[justification][1], "location_calls_found": 1}


def test_via_crosses_the_container_hop():
    """V_spec runs in the container: the host's breakdown keeps the wrappers it counted."""
    from vexds.store.progstore import RUN_HARNESS
    from vexds.verify.gate import breakdown_from_container
    assert '"v_spec_via": list(bd.v_spec.via)' in RUN_HARNESS
    sent = {"v_spec_ok": True, "v_spec_calls_found": 1, "v_spec_detail": "d",
            "v_spec_via": ["config_ingest.parse_config"]}
    got = breakdown_from_container(sent, rule="r", v_stat_required=True).v_spec
    assert got.via == ("config_ingest.parse_config",)
    assert breakdown_from_container({}, rule="r", v_stat_required=True).v_spec.via == ()


@pytest.mark.parametrize("measured", [True, False])
def test_a_cnp_obfuscation_measures_its_own_component_absent(tmp_path, monkeypatch, measured):
    """#121 review: `component_absent` is a harmless-run probe. Since
    2026-11-25-full-runs-and-vstat-rule an obfuscation gets the harmless run too, in its
    mutant's image, so its CNP witness rests on its own reading; none is inherited."""
    import json
    from types import SimpleNamespace
    from vexds.build import run
    from vexds.paths import REPO_ROOT
    from vexds.spec.models import load_seed
    from vexds.verify.probes.base import ProbeResult
    seed = load_seed(REPO_ROOT / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    own = [ProbeResult(name="component_absent", family="rerun", triggered=True,
                       evidence={"installed": False})] if measured else []
    kwargs = []
    monkeypatch.setattr(run, "supported_obfuscators", lambda: ["rename_locals"])
    monkeypatch.setattr(run, "apply_obfuscator", lambda src, oid, **kw: SimpleNamespace(
        new_source=src + "# obf\n", obfuscator_id=oid, description="d"))
    monkeypatch.setattr(run, "verify", lambda *a, **kw: kwargs.append(kw) or _alerting(own))
    monkeypatch.setattr(run, "_archive_program", lambda *a, **kw: None)
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}},
                            poc_py=None)
    cnp = VexJustification.component_not_present
    run._emit_obfs(seed, None, "parent-id", "x = 1\n", None, VexStatus.not_affected, cnp,
                   tmp_path, synth, [], parent_name="mut-cnp")
    assert kwargs[0]["baseline"] is True and kwargs[0]["justification"] == cnp
    (sample,) = tmp_path.rglob("sample.json")
    s = json.loads(sample.read_text())
    assert s["witness"]["result"] == ("holds" if measured else "violated")
    absent = [p for p in s["evidence"]["v_dyn_runs"][0]["probes"] if p["name"] == "component_absent"]
    assert [p["evidence"].get("inherited_from") for p in absent] == ([None] if measured else [])
