"""A PoC that builds its payload with the seed library (a native load, allowed) whose request
then never reaches the library: not "the script acted itself" (featurebyte, #150).

featurebyte's 3 rejected attempts had `poc_client` failed with `n_violations: 0`,
`allowed_native: pyarrow` and no app exec; blame and feedback treated that as the script
causing the effect, so every retry was told "must not cause the effect itself" instead of
what the app answered.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vexds.build import feedback as fb
from vexds.build import run

SEED = SimpleNamespace(seed_id="x", cve=SimpleNamespace(location=SimpleNamespace(fq_call="ipc.open_stream")))
REJECTED_422 = ('HTTP Error 422: {"detail":[{"loc":["body"],'
                '"msg":"Either feature_clusters or feature_list_id must be set"}]}')


def _client(**evidence):
    return SimpleNamespace(measured=True, triggered=False, evidence=evidence)


def _v(client, *, effect=False, output=None):
    readings = {"poc_client": client}
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=True), v_stat=SimpleNamespace(ok=True), v_stat_required=False,
        admitted=False,
        v_dyn=SimpleNamespace(runnable=True, side_effect_observed=effect, detail="",
                              app_output=dict(output or {}), probe=lambda name: readings.get(name)))


FEATUREBYTE = dict(finished=True, n_violations=0, violations=[],
                   allowed_native=[{"native": "None", "library": "pyarrow"}], app_exec_events=[])


def test_a_payload_built_with_the_library_that_never_worked_is_told_what_the_app_said():
    v = _v(_client(**FEATUREBYTE), output={"answer": REJECTED_422})
    assert run.blame(v) == "poc"
    text = fb.retry_feedback(v, "poc", SEED)
    assert text.startswith(fb.EFFECT_DID_NOT_APPEAR)
    assert fb.POC_CAUSED_EFFECT not in text
    assert "feature_list_id" in text


@pytest.mark.parametrize("evidence", [
    dict(n_violations=1, violations=[{"event": "open", "target": "/w/x"}]),
    # a violation beside the allowed load still counts
    dict(FEATUREBYTE, n_violations=1, violations=[{"event": "os.system", "target": "touch"}]),
    # a reading recorded before n_violations existed: as before
    dict(),
])
def test_a_script_that_acted_itself_is_still_told_so(evidence):
    v = _v(_client(**evidence))
    assert run.blame(v) == "poc"
    assert fb.retry_feedback(v, "poc", SEED).startswith(fb.POC_CAUSED_EFFECT)


def test_app_side_execution_beside_the_load_stays_the_scripts():
    v = _v(_client(**dict(FEATUREBYTE, app_exec_events=[{"event": "pickle.find_class"}])))
    assert run.blame(v) == "poc"
    assert fb.retry_feedback(v, "poc", SEED).startswith(fb.POC_CAUSED_EFFECT)


def test_a_null_n_violations_does_not_crash_blame_or_feedback():
    v = _v(_client(**dict(FEATUREBYTE, n_violations=None)))
    assert run.blame(v) == "poc"
    assert fb.retry_feedback(v, "poc", SEED).startswith(fb.POC_CAUSED_EFFECT)


def test_poc_acted_itself_is_exported():
    assert "poc_acted_itself" in fb.__all__


def test_an_effect_beside_the_load_stays_the_scripts():
    # native code in the script could have written the effect without an audit event
    v = _v(_client(**FEATUREBYTE), effect=True)
    assert run.blame(v) == "poc"
    assert fb.retry_feedback(v, "poc", SEED).startswith(fb.POC_CAUSED_EFFECT)


@pytest.mark.parametrize("reading,effect,acted", [
    (None, False, False),
    (SimpleNamespace(measured=True, triggered=True, evidence={}), False, False),
    (SimpleNamespace(measured=False, triggered=False, evidence={}), False, False),
    (_client(**FEATUREBYTE), False, False),
    (_client(**FEATUREBYTE), True, True),
    (_client(n_violations=2), False, True),
    (SimpleNamespace(measured=True, triggered=False), False, True),   # no evidence attribute
    # the app ran code from the library: not a payload that never worked (#164 review)
    (_client(**dict(FEATUREBYTE, app_exec_events=[{"event": "os.system", "via_lib": True}])),
     False, True),
    # a stored null n_violations: as a missing one, no TypeError (#164 review)
    (_client(**dict(FEATUREBYTE, n_violations=None)), False, True),
])
def test_poc_acted_itself(reading, effect, acted):
    assert fb.poc_acted_itself(reading, effect) is acted
