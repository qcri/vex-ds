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
