"""The rule a V_stat result is recorded under, for every engine (#58 follow-up): the
Docker path used to record `bandit_rule`, None for semgrep and codeql seeds."""

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.spec.models import Seed
from vexds.verify.stat import rule_label

REPO = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("engine, bandit_rule, fq_call, label", [
    ("bandit", "B506", "yaml.load", "B506"),
    ("semgrep", None, "yaml.full_load", "semgrep:yaml.full_load(...)"),
    ("codeql", "B506", "yaml.full_load", "codeql:VstatTaint(yaml.full_load)"),
    ("semgrep", None, None, "semgrep:?"),
])
def test_each_engine_records_its_own_rule(engine, bandit_rule, fq_call, label):
    assert rule_label(engine, bandit_rule, fq_call) == label


def test_the_docker_path_records_the_engines_rule(monkeypatch, tmp_path):
    from vexds.sandbox import docker as dockersandbox
    from vexds.verify import gate
    seed = Seed.model_validate(yaml.safe_load(
        (REPO / "datasets/paper10-direct/spec/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
    assert seed.verification.v_stat.engine == "semgrep"
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: {"docker_error": "run timed out"})
    v = gate.verify(SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img"),
                    seed, "x = 1\n", expect_affected=True)
    assert v.v_stat.rule == "semgrep:yaml.full_load(...)"
