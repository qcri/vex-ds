"""The rule a V_stat result is recorded under, for every engine (#58 follow-up): the
Docker path used to record `bandit_rule`, None for semgrep and codeql seeds. A semgrep
or codeql seed runs CodeQL and Pysa (#78)."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.spec.models import load_seed
from vexds.verify.stat import rule_label

REPO = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("engine, bandit_rule, fq_call, label", [
    ("bandit", "B506", "yaml.load", "B506"),
    ("semgrep", None, "yaml.full_load", "codeql+pysa:yaml.full_load"),
    ("codeql", "B506", "yaml.full_load", "codeql+pysa:yaml.full_load"),
    ("semgrep", None, None, "codeql+pysa:?"),
])
def test_each_engine_records_its_own_rule(engine, bandit_rule, fq_call, label):
    assert rule_label(engine, bandit_rule, fq_call) == label


def test_the_docker_path_records_the_engines_rule(monkeypatch, tmp_path):
    from vexds.sandbox import docker as dockersandbox
    from vexds.verify import gate
    seed = load_seed(REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343")
    assert seed.verification.v_stat.engine == "semgrep"
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: {"docker_error": "run timed out"})
    v = gate.verify(SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img"),
                    seed, "x = 1\n", expect_affected=True)
    assert v.v_stat.rule == "codeql+pysa:yaml.full_load"
