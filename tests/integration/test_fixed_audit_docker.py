"""The fixed-release audit (#186, `vexds audit fixed`) for real, in Docker.

The PyYAML fixture seed (CVE-2020-14343, affected 5.3.1, api_c `yaml.load`), fixed release
6.0.1, two consumers built as a dataset folder:

- `yaml.load(body, Loader=yaml.Loader)`, the documented unsafe loader in every PyYAML
  version: step 1 passes with the same answer on both images, the attack reproduces its
  effect on 5.3.1 in the same audit run, and still works on 6.0.1, so the outcome is
  `effect_persists` (the PoC's input reached api_c).
- `yaml.load(body)`, #186's example: PyYAML 6.0 made `Loader` a required argument, so the
  consumer answers every request with a 500 on 6.0.1. Step 1 stops: `program_broken`,
  with no attack run, where the old fixed run read "clean".
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds.spec.models import load_seed
from vexds.verify import audit

SEED = Path(__file__).resolve().parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def _need_docker():
    from vexds.sandbox.docker import docker_available
    if not docker_available():
        pytest.skip("Docker-only sandbox; docker not available")


def _dataset(tmp_path: Path, app: str) -> Path:
    from tests.integration.test_cli_transport import HTTP_POC, http_client
    seed = load_seed(SEED)
    seed = seed.model_copy(update={"library": seed.library.model_copy(update={"fixed_version": "6.0.1"})})
    d = tmp_path / "built" / seed.seed_id
    (d / "D" / "synth" / "code").mkdir(parents=True)
    (d / "shared").mkdir()
    (d / "seed.json").write_text(seed.model_dump_json(indent=2))
    (d / "D" / "synth" / "code" / "app.py").write_text(app)
    (d / "shared" / "poc.py").write_text(http_client(seed, HTTP_POC))
    (d / "D" / "synth" / "sample.json").write_text(json.dumps({
        "sample_id": "s-1", "vex": {"statements": [{"status": "affected"}]}}))
    return d / "D" / "synth"


@pytest.mark.slow
def test_the_unsafe_loader_keeps_its_effect_on_the_fixed_release(tmp_path):
    from tests.integration.test_cli_transport import HTTP_VULN_APP
    _need_docker()
    row = audit.audit_one(_dataset(tmp_path, HTTP_VULN_APP))
    ev = row["evidence"]
    assert ev["affected_harmless"]["ok"] is True and ev["fixed_harmless"]["ok"] is True, row
    assert ev["same_answer"] is True, row
    assert (row["outcome"], row["cause"]) == ("effect_persists", None), row
    assert ev["affected_attack"]["exploit"] is True and ev["affected_attack"]["api_c_executed"], row
    assert ev["attack"]["eff"] is True and ev["attack"]["api_c_executed"] is True, row
    # Args at every chain level recorded for every run (RQ4)
    assert set(ev["runs"]) == {"vuln_x_h", "vuln_x_a", "fix_x_h", "fix_x_a"}, row
    assert ev["runs"]["fix_x_a"]["args"]["yaml.load"]["calls"], row


@pytest.mark.slow
def test_pyyaml_601_without_a_loader_is_program_broken(tmp_path):
    from tests.integration.test_cli_transport import HTTP_VULN_APP
    _need_docker()
    app = HTTP_VULN_APP.replace("yaml.load(body, Loader=yaml.Loader)", "yaml.load(body)")
    assert app != HTTP_VULN_APP
    row = audit.audit_one(_dataset(tmp_path, app))
    ev = row["evidence"]
    assert (row["outcome"], row["cause"], row["stopped_at"]) == (None, "program_broken", "step 1"), row
    assert ev["affected_harmless"]["ok"] is True, row
    assert ev["fixed_harmless"]["ok"] is False and 500 in ev["fixed_harmless"]["statuses"], row
    assert "attack" not in ev and "answer_differs" in row["flags"], row
