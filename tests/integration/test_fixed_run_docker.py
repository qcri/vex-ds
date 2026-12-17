"""The fixed run (#34) for real, in Docker.

The fixture app calls `yaml.load(body, Loader=yaml.Loader)`, the documented unsafe
loader in every PyYAML version, so its exploit also fires with the library at
6.0.1. This is the PyYAML row of Cathrine's 2026-10-05 check. Since #186 the
reading is recorded only: the parent stays admitted.
"""

from __future__ import annotations

import pytest

from vexds.spec.models import load_seed
from vexds.verify import verify
from vexds.verify.gate import fixed_run, record_fixed_reading
from vexds.verify.probes import FIXED_PROBE

from pathlib import Path

SEED = Path(__file__).resolve().parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


@pytest.mark.slow
def test_a_yaml_loader_parent_still_fires_on_the_fixed_version_and_is_recorded():
    from tests.integration.test_cli_transport import (
        HTTP_POC, HTTP_VULN_APP, _mk_sandbox, http_client)
    seed = load_seed(SEED)
    seed = seed.model_copy(update={
        "library": seed.library.model_copy(update={"fixed_version": "6.0.1"})})
    with _mk_sandbox(seed) as sb:
        (sb.workdir / "poc.py").write_text(http_client(seed, HTTP_POC))
        res = verify(sb, seed, HTTP_VULN_APP, expect_affected=True)
        assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)
        reading = fixed_run(sb, seed)
    assert reading.name == FIXED_PROBE and reading.measured, reading
    assert reading.triggered is False and reading.evidence["effect_seen"] is True, reading
    record_fixed_reading(res, reading)
    assert res.admitted and "also appears with the library at 6.0.1" in res.v_dyn.detail
