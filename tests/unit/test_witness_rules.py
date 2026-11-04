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
