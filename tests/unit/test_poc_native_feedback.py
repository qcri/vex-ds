"""A PoC that builds its payload with the seed library (a native load, allowed) whose request
then never reaches the library: not "the script acted itself" (featurebyte, #150).

featurebyte's 3 rejected attempts had the PoC client check failed with no action of the
script's own, the allowed native load `pyarrow` and no code execution in the app; blame and feedback treated that as the script
causing the effect, so every retry was told "must not cause the effect itself" instead of
what the app answered.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from vexds.build import feedback as fb
from vexds.build import run
from vdyn_fakes import run_obs, v_dyn as fake_v_dyn

SEED = SimpleNamespace(seed_id="x", cve=SimpleNamespace(location=SimpleNamespace(fq_call="ipc.open_stream")))
REJECTED_422 = ('HTTP Error 422: {"detail":[{"loc":["body"],'
                '"msg":"Either feature_clusters or feature_list_id must be set"}]}')
#: featurebyte: the seed library loaded native code in the PoC (allowed), and P showed no
#: code execution from it, so Client(PoC) fails with no action of the PoC's own.
NATIVE = [{"allowed_native": "None", "library": "pyarrow"}]


def _v(client: bool | None, actions=(), *, effect=False, output=None):
    x_a = run_obs("x_a", eff=["fs_region"] if effect else [], client=client, poc_actions=actions)
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=True), v_stat=SimpleNamespace(ok=True), v_stat_required=False,
        admitted=False,
        v_dyn=fake_v_dyn(ok=False, failed=[("x_a", "Exploit_poc_acted" if effect and client is False
                                             else "Exploit_no_effect")], x_a=x_a, app_output=output))


def test_a_payload_built_with_the_library_that_never_worked_is_told_what_the_app_said():
    v = _v(False, NATIVE, output={"answer": REJECTED_422})
    assert run.blame(v) == "poc"
    text = fb.retry_feedback(v, "poc", SEED)
    assert text.startswith(fb.EFFECT_DID_NOT_APPEAR)
    assert fb.POC_CAUSED_EFFECT not in text
    assert "feature_list_id" in text


@pytest.mark.parametrize("actions", [
    [{"event": "open", "target": "/w/x"}],
    # an action beside the allowed load still counts
    NATIVE + [{"event": "os.system", "target": "touch"}],
])
def test_a_script_that_acted_itself_is_still_told_so(actions):
    v = _v(False, actions)
    assert run.blame(v) == "poc"
    assert fb.retry_feedback(v, "poc", SEED).startswith(fb.POC_CAUSED_EFFECT)


def test_poc_acted_itself_is_exported():
    assert "poc_acted_itself" in fb.__all__


def test_an_effect_beside_the_load_stays_the_scripts():
    # native code in the script could have written the effect without an audit event
    v = _v(False, NATIVE, effect=True)
    assert run.blame(v) == "poc"
    assert fb.retry_feedback(v, "poc", SEED).startswith(fb.POC_CAUSED_EFFECT)


@pytest.mark.parametrize("client,actions,effect,acted", [
    (None, [], False, False),               # Client not measured
    (True, [], False, False),               # the PoC stayed a client
    (True, NATIVE, True, False),            # the load, and P ran code from Lib: Client holds
    (False, NATIVE, False, False),          # the load, no execution in P, no effect
    (False, NATIVE, True, True),            # ... with an effect: the script's
    (False, [{"event": "os.system", "target": "id"}], False, True),
])
def test_poc_acted_itself(client, actions, effect, acted):
    assert fb.poc_acted_itself(_v(client, actions, effect=effect).v_dyn) is acted
