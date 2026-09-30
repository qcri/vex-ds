"""V_dyn's probe registry: catalogue integrity, selection, and verdict parity.

The point of these tests is the third one. Turning V_dyn's hard-coded
observable into a probe registry is only allowed to be a refactor, so the
role-based verdict is checked against a literal transcription of the rule it
replaced, over the whole truth table -- not against itself.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import get_args

import pytest
import yaml

from vexds.spec.models import Seed, VDynSpec
from vexds.store import progstore
from vexds.verify.dyn import _probe_verdict, VDynResult
from vexds.verify.gate import breakdown_from_container
from vexds.verify.probes import (
    CHECKS,
    ROLE_ATTRIBUTION,
    ROLE_LIVENESS,
    ROLE_REQUIRED,
    ROLE_SUPPORTING,
    ROLES,
    ProbeContext,
    ProbeResult,
    load_catalogue,
    probes_for,
)

REPO = Path(__file__).resolve().parents[2]
SEED_DIRS = [
    REPO / "datasets" / "paper10-direct" / "spec" / "seeds",
    REPO / "datasets" / "paper10" / "spec" / "seeds",
    REPO / "tests" / "fixtures" / "seeds",
]


def _seeds():
    for d in SEED_DIRS:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.yaml")):
            yield f, Seed.model_validate(yaml.safe_load(f.read_text()))


# --------------------------------------------------------------------------
# Catalogue
# --------------------------------------------------------------------------


def test_every_catalogue_entry_names_a_known_check():
    for name, entry in (load_catalogue()["probes"] or {}).items():
        assert entry.get("check") in CHECKS, f"{name}: unknown check {entry.get('check')!r}"
        assert entry.get("family"), f"{name}: no family"
        assert entry.get("observes"), f"{name}: no observes"


def test_catalogue_declares_no_roles():
    """Roles are per seed, not per probe: the same check is decisive for one
    seed and informational for another, so the catalogue must not fix one."""
    for name, entry in (load_catalogue()["probes"] or {}).items():
        assert "role" not in entry, f"{name} declares a role; the registry assigns it"


def test_witness_map_covers_every_witness_the_schema_allows():
    """A seed whose witness has no probe would resolve to no oracle at all.
    This is what keeps the frozen-schema derivation honest."""
    declared = set(get_args(VDynSpec.model_fields["witness"].annotation))
    assert set(load_catalogue()["witness_probes"]) == declared


def test_the_catalogue_ships_with_the_package():
    from vexds.paths import RESOURCES
    assert (RESOURCES / "probes.yaml").is_file()


# --------------------------------------------------------------------------
# Selection
# --------------------------------------------------------------------------


def test_every_committed_seed_resolves_to_exactly_one_required_probe():
    seen = 0
    for path, seed in _seeds():
        probes = probes_for(seed)
        required = [p for p in probes if p.role == ROLE_REQUIRED]
        assert len(required) == 1, f"{path.name}: {[p.name for p in required]}"
        expected = load_catalogue()["witness_probes"][seed.verification.v_dyn.witness]
        assert required[0].name == expected, path.name
        assert {p.role for p in probes} <= set(ROLES)
        seen += 1
    assert seen >= 10, "no seeds found; the parity claim would be vacuous"


def test_library_reach_is_decisive_only_when_the_seed_opts_in():
    for path, seed in _seeds():
        lr = next(p for p in probes_for(seed) if p.name == "library_reach")
        want = (
            ROLE_ATTRIBUTION
            if seed.verification.v_dyn.require_library_reach
            else ROLE_SUPPORTING
        )
        assert lr.role == want, path.name


def test_runnable_is_liveness_for_every_seed():
    for _path, seed in _seeds():
        r = next(p for p in probes_for(seed) if p.name == "runnable")
        assert r.role == ROLE_LIVENESS


def test_probes_are_fresh_instances_per_call():
    """A probe holds live state between prepare and stop (the canary's server
    handle), so a cached instance would leak one run's canary into the next."""
    _path, seed = next(iter(_seeds()))
    a, b = probes_for(seed), probes_for(seed)
    assert [p.name for p in a] == [p.name for p in b]
    assert all(x is not y for x, y in zip(a, b))


# --------------------------------------------------------------------------
# Verdict parity -- the whole point
# --------------------------------------------------------------------------


def _legacy_ok(
    *, expect_reached: bool, side_effect: bool, runnable: bool,
    require_library_reach: bool, library_function_reached: bool,
) -> bool:
    """The pre-probe verdict, transcribed verbatim from the block this work
    replaced (dyn.py, before 2026-09-30)."""
    if expect_reached:
        if require_library_reach:
            return side_effect and library_function_reached
        return side_effect
    if not runnable:
        return False
    return not side_effect


def _results(*, side_effect, runnable, require_library_reach, library_function_reached):
    return [
        ProbeResult("fs_marker", "integrity", side_effect, ROLE_REQUIRED),
        ProbeResult(
            "library_reach", "attribution", library_function_reached,
            ROLE_ATTRIBUTION if require_library_reach else ROLE_SUPPORTING,
        ),
        ProbeResult("runnable", "liveness", runnable, ROLE_LIVENESS),
    ]


@pytest.mark.parametrize(
    "expect_reached,side_effect,runnable,require_lr,lfr",
    list(itertools.product([True, False], repeat=5)),
)
def test_role_verdict_equals_the_rule_it_replaced(
    expect_reached, side_effect, runnable, require_lr, lfr
):
    ok, _blocking = _probe_verdict(
        _results(
            side_effect=side_effect, runnable=runnable,
            require_library_reach=require_lr, library_function_reached=lfr,
        ),
        expect_reached=expect_reached,
    )
    assert ok == _legacy_ok(
        expect_reached=expect_reached, side_effect=side_effect, runnable=runnable,
        require_library_reach=require_lr, library_function_reached=lfr,
    )


def test_liveness_is_not_checked_on_the_affected_direction():
    """A CLI exploit that crashes the interpreter after firing is still a
    successful exploit; the affected verdict never looked at runnable."""
    ok, _ = _probe_verdict(
        _results(side_effect=True, runnable=False,
                 require_library_reach=False, library_function_reached=False),
        expect_reached=True,
    )
    assert ok is True


def test_attribution_is_not_checked_on_the_not_affected_direction():
    """A not_affected mutant is EXPECTED to break the library path."""
    ok, _ = _probe_verdict(
        _results(side_effect=False, runnable=True,
                 require_library_reach=True, library_function_reached=False),
        expect_reached=False,
    )
    assert ok is True


def test_supporting_probes_never_decide():
    base = _results(side_effect=True, runnable=True,
                    require_library_reach=False, library_function_reached=False)
    loud = base + [ProbeResult("audit_subprocess", "integrity", True, ROLE_SUPPORTING)]
    for expect in (True, False):
        assert (
            _probe_verdict(base, expect_reached=expect)[0]
            == _probe_verdict(loud, expect_reached=expect)[0]
        )


def test_the_blocking_list_names_what_broke():
    ok, blocking = _probe_verdict(
        _results(side_effect=False, runnable=True,
                 require_library_reach=True, library_function_reached=True),
        expect_reached=True,
    )
    assert ok is False and blocking == ["fs_marker"]


def test_an_unmeasured_probe_cannot_admit_an_affected_program():
    """measured=False forces triggered=False, so a probe that could not read
    its channel rejects rather than silently passes."""
    r = ProbeResult("fs_marker", "integrity", triggered=False,
                    role=ROLE_REQUIRED, measured=False)
    assert _probe_verdict([r], expect_reached=True)[0] is False


# --------------------------------------------------------------------------
# The canary port comes from config, not from the payload
# --------------------------------------------------------------------------


def _ctx(seed, tmp_path) -> ProbeContext:
    return ProbeContext(
        sandbox=None, seed=seed, spec=seed.verification.v_dyn, workdir=tmp_path
    )


def test_canary_port_is_the_seed_field_not_the_payload(tmp_path, monkeypatch):
    """`_extract_ssrf_port` used to parse the canary's own listening port out
    of the attacker payload, so the program under test chose where the witness
    listened. The seed field is authoritative now."""
    path = REPO / "datasets" / "paper10-direct" / "spec" / "seeds" / "pyjwt_cve_2026_48522.yaml"
    seed = Seed.model_validate(yaml.safe_load(path.read_text()))
    assert seed.verification.v_dyn.canary_port == 9302

    seen = {}

    def _fake(port, marker):
        seen["port"] = port
        return None

    monkeypatch.setattr("vexds.verify.probes.net.start_ssrf_canary", _fake)
    probe = next(p for p in probes_for(seed) if p.name == "ssrf_canary_hit")
    # A payload naming a different port must not move the oracle.
    (tmp_path / "poc.body").write_text("http://127.0.0.1:1234/pwn")
    probe.prepare(_ctx(seed, tmp_path))
    assert seen["port"] == 9302


def test_extract_ssrf_port_is_gone():
    import vexds.verify.dyn as dyn
    assert not hasattr(dyn, "_extract_ssrf_port")


def test_committed_ssrf_payloads_agree_with_their_canary_port():
    """The replacement is only parity-neutral while every stored payload points
    at the port its seed declares. Assert it rather than assume it."""
    import re
    checked = 0
    for path, seed in _seeds():
        if seed.verification.v_dyn.witness != "ssrf_canary":
            continue
        payload = seed.cve.exploit.canonical_payload or ""
        for m in re.finditer(r"https?://[^\s'\"]+", payload):
            port = int(m.group(0).split(":")[2].split("/")[0])
            assert port == seed.verification.v_dyn.canary_port, path.name
            checked += 1
    assert checked, "no ssrf_canary seed found; this test proved nothing"


# --------------------------------------------------------------------------
# The container hop
# --------------------------------------------------------------------------


def test_library_file_reached_crosses_the_container_hop():
    """It was computed in the container and dropped on the way out, so every
    value recorded on the Docker path -- the only backend -- was a constant
    False. Both halves of the hop are asserted: the sender is a source string,
    the receiver is real code."""
    assert '"library_file_reached": bd.v_dyn.library_file_reached' in progstore.RUN_HARNESS

    bd = breakdown_from_container(
        {"library_file_reached": True, "library_function_reached": True},
        rule="B301", v_stat_required=True,
    )
    assert bd.v_dyn.library_file_reached is True


def test_probe_results_cross_the_container_hop():
    assert '"probes": [p.to_dict() for p in bd.v_dyn.probes]' in progstore.RUN_HARNESS

    payload = ProbeResult(
        "ssrf_canary_hit", "access_control", True, ROLE_REQUIRED,
        evidence={"canary_port": 9302},
    ).to_dict()
    bd = breakdown_from_container(
        {"probes": [payload]}, rule="B310", v_stat_required=False)
    got = bd.v_dyn.probe("ssrf_canary_hit")
    assert got is not None and got.triggered and got.evidence["canary_port"] == 9302


def test_a_container_verdict_without_probes_still_parses():
    """An older dataset replayed through a newer host emits no `probes` key."""
    bd = breakdown_from_container({"v_dyn_ok": True}, rule="B301", v_stat_required=True)
    assert bd.v_dyn.probes == []


def test_probe_result_round_trips_through_json():
    r = ProbeResult(
        "ssrf_canary_hit", "access_control", True, ROLE_REQUIRED,
        evidence={"canary_port": 9302, "canary_bound": True},
    )
    back = ProbeResult.from_dict(json.loads(json.dumps(r.to_dict())))
    assert back == r


def test_vdyn_result_defaults_to_no_probes():
    """Every existing caller constructs VDynResult by keyword; the new field
    must not become required."""
    r = VDynResult(
        ok=True, location_reached=True, side_effect_observed=True, runnable=True,
        server_exit_code=0, duration_s=0.1, detail="",
    )
    assert r.probes == [] and r.probe("fs_marker") is None
