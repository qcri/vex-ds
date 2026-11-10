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

from vexds.spec.models import Seed, VDynSpec, load_seed, seed_paths
from vexds.store import progstore
from vexds.verify.dyn import _probe_verdict, VDynResult
from vexds.verify.gate import breakdown_from_container
from vexds.verify.probes import (
    CHECKS,
    FAMILIES,
    LEGACY_ROLES,
    ROLE_DECIDES_AFFECTED,
    ROLE_DECIDES_NOT_AFFECTED,
    ROLE_DECIDES_BOTH,
    ROLE_RECORDED,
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
        for f in seed_paths(d):
            yield f, load_seed(f)


# --------------------------------------------------------------------------
# Catalogue
# --------------------------------------------------------------------------


def test_every_catalogue_entry_names_a_known_check():
    for name, entry in (load_catalogue()["probes"] or {}).items():
        assert entry.get("check") in CHECKS, f"{name}: unknown check {entry.get('check')!r}"
        assert entry.get("observes"), f"{name}: no observes"


def test_every_probe_is_in_one_of_the_families():
    """The families are a closed list (#77). The loader does not refuse an unknown
    one, because nothing branches on a family and a newer catalogue must still
    load on older code; this test is what keeps the list closed."""
    for name, entry in (load_catalogue()["probes"] or {}).items():
        assert entry.get("family") in FAMILIES, f"{name}: family {entry.get('family')!r}"


def test_every_family_has_a_probe():
    used = {entry.get("family") for entry in (load_catalogue()["probes"] or {}).values()}
    assert used == set(FAMILIES)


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


def test_every_committed_seed_resolves_to_exactly_one_witness_probe():
    seen = 0
    for path, seed in _seeds():
        probes = probes_for(seed)
        witness = [p for p in probes if p.role == ROLE_DECIDES_BOTH]
        assert len(witness) == 1, f"{path.name}: {[p.name for p in witness]}"
        expected = load_catalogue()["witness_probes"][seed.verification.v_dyn.witness]
        assert witness[0].name == expected, path.name
        assert {p.role for p in probes} <= set(ROLES)
        seen += 1
    assert seen >= 10, "no seeds found; the parity claim would be vacuous"


def test_library_reach_is_decisive_unless_the_catalogue_excepts_the_seed():
    excepted = (load_catalogue().get("exceptions") or {}).get("library_reach") or {}
    for path, seed in _seeds():
        lr = next(p for p in probes_for(seed) if p.name == "library_reach")
        want = ROLE_RECORDED if seed.seed_id in excepted else ROLE_DECIDES_AFFECTED
        assert lr.role == want, path.name


def test_every_reach_exception_names_a_reason():
    excepted = (load_catalogue().get("exceptions") or {}).get("library_reach") or {}
    for seed_id, reason in excepted.items():
        assert isinstance(reason, str) and len(reason.split()) >= 5, seed_id


def test_runnable_decides_not_affected_for_every_seed():
    for _path, seed in _seeds():
        r = next(p for p in probes_for(seed) if p.name == "runnable")
        assert r.role == ROLE_DECIDES_NOT_AFFECTED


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
        ProbeResult("fs_marker", "witness", side_effect, ROLE_DECIDES_BOTH),
        ProbeResult(
            "library_reach", "attribution", library_function_reached,
            ROLE_DECIDES_AFFECTED if require_library_reach else ROLE_RECORDED,
        ),
        ProbeResult("runnable", "liveness", runnable, ROLE_DECIDES_NOT_AFFECTED),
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


def test_decides_not_affected_is_not_read_on_the_affected_direction():
    """A CLI exploit that crashes the interpreter after firing is still a
    successful exploit; the affected verdict never looked at runnable."""
    ok, _ = _probe_verdict(
        _results(side_effect=True, runnable=False,
                 require_library_reach=False, library_function_reached=False),
        expect_reached=True,
    )
    assert ok is True


def test_decides_affected_is_not_read_on_the_not_affected_direction():
    """A not_affected mutant is EXPECTED to break the library path."""
    ok, _ = _probe_verdict(
        _results(side_effect=False, runnable=True,
                 require_library_reach=True, library_function_reached=False),
        expect_reached=False,
    )
    assert ok is True


def test_recorded_probes_never_decide():
    base = _results(side_effect=True, runnable=True,
                    require_library_reach=False, library_function_reached=False)
    loud = base + [ProbeResult("audit_subprocess", "diagnostic", True, ROLE_RECORDED)]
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
    r = ProbeResult("fs_marker", "witness", triggered=False,
                    role=ROLE_DECIDES_BOTH, measured=False)
    assert _probe_verdict([r], expect_reached=True)[0] is False


# --------------------------------------------------------------------------
# Role names (#77): an old name reads as the new one, an unknown one is refused
# --------------------------------------------------------------------------


@pytest.mark.parametrize("old,new", sorted(LEGACY_ROLES.items()))
def test_a_verdict_recorded_before_the_rename_reads_in_the_new_names(old, new):
    stored = {"name": "fs_region", "family": "integrity", "triggered": True,
              "role": old, "measured": True, "evidence": {}}
    assert ProbeResult.from_dict(stored).role == new


def test_old_and_new_role_names_judge_alike():
    """Old and new names can meet in one list (an old record, an image built
    before the rename); the verdict must not depend on which spelling it got."""
    legacy = {new: old for old, new in LEGACY_ROLES.items()}
    for se, ran, req_lr, lfr in itertools.product([True, False], repeat=4):
        new = _results(side_effect=se, runnable=ran,
                       require_library_reach=req_lr, library_function_reached=lfr)
        old = [ProbeResult(r.name, r.family, r.triggered, legacy[r.role]) for r in new]
        for expect in (True, False):
            assert _probe_verdict(old, expect_reached=expect) == \
                _probe_verdict(new, expect_reached=expect)


def test_an_unknown_role_is_refused_not_dropped():
    """The verdict picks probes by their exact role: an unknown one would fall out
    of both branches and let a not_affected program through without its checks."""
    with pytest.raises(ValueError, match="unknown probe role"):
        ProbeResult("runnable", "liveness", False, "alive")
    with pytest.raises(ValueError, match="unknown probe role"):
        ProbeResult.from_dict({"name": "runnable", "role": "alive"})
    with pytest.raises(ValueError, match="unknown probe role"):
        CHECKS["app_started"]("runnable", "liveness", role="alive")


# --------------------------------------------------------------------------
# The canary port comes from config, not from the payload
# --------------------------------------------------------------------------


def _ctx(seed, tmp_path) -> ProbeContext:
    return ProbeContext(
        sandbox=None, seed=seed, spec=seed.verification.v_dyn, workdir=tmp_path
    )


def test_canary_port_is_the_catalogues_not_the_seed_or_the_payload(tmp_path, monkeypatch):
    """`_extract_ssrf_port` used to parse the canary's own listening port out
    of the attacker payload, so the program under test chose where the witness
    listened; then the seed declared it. Since P5 it is one catalogue value,
    and a seed file's leftover `canary_port: 9302` is ignored."""
    raw = load_seed(REPO / "datasets" / "paper10-direct" / "spec" / "seeds"
                    / "pyjwt-cve-2026-48522").model_dump(mode="json")
    raw["verification"]["v_dyn"]["canary_port"] = 9302    # what the legacy file carried
    raw["verification"]["v_dyn"]["witness"] = "ssrf_canary"  # pyjwt's witness before #98
    seed = Seed.model_validate(raw)
    assert not hasattr(seed.verification.v_dyn, "canary_port")

    seen = {}

    def _fake(port, marker):
        seen["port"], seen["marker"] = port, marker
        return None

    monkeypatch.setattr("vexds.verify.probes.net.start_ssrf_canary", _fake)
    probe = next(p for p in probes_for(seed) if p.name == "ssrf_canary_hit")
    # A PoC naming a different port must not move the oracle.
    (tmp_path / "poc.py").write_text("URL = 'http://127.0.0.1:1234/pwn'\n")
    probe.prepare(_ctx(seed, tmp_path))
    assert seen["port"] == 9301 and seen["marker"] == "/tmp/vexds_ssrf_canary.hit"


def test_extract_ssrf_port_is_gone():
    import vexds.verify.dyn as dyn
    assert not hasattr(dyn, "_extract_ssrf_port")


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
        "ssrf_canary_hit", "witness", True, ROLE_DECIDES_BOTH,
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
        "ssrf_canary_hit", "witness", True, ROLE_DECIDES_BOTH,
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
