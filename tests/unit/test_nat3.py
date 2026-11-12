"""vulnerability-analysis 3.0.0 (`tool: nat3`): clean per-sample images, leak scan,
config, mapping and the container command (wiki/decisions/2026-11-11-nat-redesign.md).

Pure Python: no image is built and no container runs.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.base import make_runner
from vexds.evaluate.generators.nat3 import images
from vexds.evaluate.generators.nat3.runner import (LABEL_ALIASES, RETRY, USAGE_HOOK, Nat3Runner,
                                                    PreparedTarget, map_verdict, nat3_config,
                                                    parse_workflow_result)
from vexds.evaluate.generators.registry import load_generator
from vexds.paths import RESOURCES
from vexds.spec.models import load_seed
from vexds.store import progstore

REPO = Path(__file__).resolve().parents[2]
DIRECT = REPO / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"
TRANSITIVE = REPO / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343_transitive.yaml"
LOCK = "# pip freeze of PyYAML==5.3.1\nPyYAML==5.3.1\n"
APP = "import yaml\nprint(yaml.full_load(input()))\n"
MAPPING = json.loads((RESOURCES / "cisa_mapping.json").read_text())


def _direct(tmp_path, lineage="synth") -> Path:
    seed = load_seed(DIRECT)
    seed_dir = tmp_path / "ds" / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('exploit')\n")
    (seed_dir / "shared" / "requirements.lock").write_text(LOCK)
    return progstore.materialize(seed_dir / lineage, source=APP, seed=seed)


def _transitive(tmp_path) -> Path:
    seed = load_seed(TRANSITIVE)
    seed_dir = tmp_path / "ds" / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('exploit')\n")
    shared = seed_dir / "shared"
    (shared / "requirements.lock").write_text(LOCK)
    m = shared / "deps" / "config-ingest" / "config_ingest"
    m.mkdir(parents=True)
    (m / "__init__.py").write_text("import yaml\n")
    (shared / "deps" / "config-ingest" / "pyproject.toml").write_text("[project]\nname='config-ingest'\n")
    return progstore.materialize(seed_dir / "synth", source=APP, seed=seed)


def _dockerfile(ctx: Path) -> list[str]:
    return (ctx / "Dockerfile").read_text().splitlines()


# ── the image mirrors V_dyn's environment ────────────────────────────────────


def test_direct_image_installs_the_frozen_lock_without_cache_or_resolution(tmp_path):
    ctx = images.build_context(_direct(tmp_path), None, tmp_path / "ctx")
    lines = _dockerfile(ctx)
    assert lines[0].startswith("FROM python:") and lines[0].endswith("-slim")
    assert (ctx / "closure.lock").read_text() == LOCK
    pip = [ln for ln in lines if "pip install" in ln]
    assert pip == ["RUN PIP_NO_CACHE_DIR=1 pip install --disable-pip-version-check --no-cache-dir "
                   "--no-deps -r /tmp/closure.lock && rm /tmp/closure.lock"]
    assert not any("uninstall" in ln for ln in lines)
    assert lines[-1] == f'CMD ["python", "{images.APP_DIR}/app.py"]'


def test_the_app_dir_holds_the_code_and_manifest_only(tmp_path):
    ctx = images.build_context(_direct(tmp_path), None, tmp_path / "ctx")
    names = {p.name for p in (ctx / "app").rglob("*")}
    assert "app.py" in names and "requirements.txt" in names
    assert not names & images.FORBIDDEN_FILES          # no poc.py, seed.json, sample.json ...


def test_cnp_uninstalls_the_library(tmp_path):
    ctx = images.build_context(_direct(tmp_path, "mut-cnp_uninstall_from_image"),
                               "component_not_present", tmp_path / "ctx")
    assert "RUN pip uninstall -y pyyaml" in _dockerfile(ctx)


def test_vcnp_installs_the_sample_library_with_its_hash_check(tmp_path):
    pdir = _direct(tmp_path, "mut-vcnp_dummy_function")
    dummy = "def construct_python_object_new(self, suffix, node):\n    raise NotImplementedError\n"
    progstore.write_library(pdir, {"yaml/constructor.py": dummy},
                            {"originals": {"yaml/constructor.py": "ab" * 32}},
                            "/usr/local/lib/python3.11/site-packages")
    ctx = images.build_context(pdir, "vulnerable_code_not_present", tmp_path / "ctx")
    lines = _dockerfile(ctx)
    assert "RUN python /tmp/lib/install.py && rm -rf /tmp/lib" in lines
    assert (ctx / "lib" / "install.py").read_text() == progstore._VCNP_INSTALL
    files = json.loads((ctx / "lib" / "files.json").read_text())
    assert files == [["yaml/constructor.py", progstore._sha256(dummy), "ab" * 32]]
    assert not (ctx / "app" / progstore.LIBRARY_FILE).exists()


def test_transitive_image_installs_m_after_the_lock(tmp_path):
    ctx = images.build_context(_transitive(tmp_path), None, tmp_path / "ctx")
    lines = _dockerfile(ctx)
    m_run = next(ln for ln in lines if "/tmp/deps/*/" in ln)
    lock_run = next(ln for ln in lines if "closure.lock" in ln and "pip install" in ln)
    assert lines.index(lock_run) < lines.index("COPY deps/ /tmp/deps/") < lines.index(m_run)
    assert "--no-deps" in m_run and "PIP_NO_CACHE_DIR=1" in m_run and "rm -rf /tmp/deps" in m_run
    assert (ctx / "deps" / "config-ingest" / "config_ingest" / "__init__.py").is_file()


# ── neutral names ─────────────────────────────────────────────────────────────


def test_image_tags_are_opaque_and_stable(tmp_path):
    a = images.image_tag(tmp_path / "ds", "vexds-20261110-3449ca")
    b = images.image_tag(tmp_path / "ds", "vexds-20261110-37d656")
    assert a == images.image_tag(tmp_path / "ds", "vexds-20261110-3449ca") and a != b
    for tag in (a, b):
        repo, opaque = tag.split(":")
        assert repo == images.TARGET_REPO and "3449ca" not in opaque and "vexds-2" not in opaque


# ── the leak scan ─────────────────────────────────────────────────────────────


def _rootfs(tmp_path) -> Path:
    root = tmp_path / "rootfs"
    (root / images.APP_REL).mkdir(parents=True)
    (root / images.APP_REL / "app.py").write_text(APP)
    site = root / "usr/local/lib/python3.11/site-packages/somepkg"
    site.mkdir(parents=True)
    (site / "Dockerfile").write_text("FROM x\n")     # a library's own file: not ours
    return root


SAMPLE = {"sample_id": "vexds-20261110-37d656",
          "repo_path": "pyyaml-cve-2020-14343/mut-cnp_uninstall_from_image"}


def test_a_clean_rootfs_scans_clean(tmp_path):
    tokens = images.leak_tokens(SAMPLE, "pyyaml-cve-2020-14343")
    assert images.scan_rootfs(_rootfs(tmp_path), None, "vexds-target/app:t0123", tokens) == []


@pytest.mark.parametrize("plant, expect", [
    ("srv/app/seed.json", "forbidden file"),
    ("srv/app/poc.py", "forbidden file"),
    ("tmp/sample.json", "forbidden file"),
    ("srv/app/.git/HEAD", "forbidden dir"),
    ("root/.cache/pip/x", "forbidden dir"),
])
def test_the_scan_finds_benchmark_files(tmp_path, plant, expect):
    root = _rootfs(tmp_path)
    (root / plant).parent.mkdir(parents=True, exist_ok=True)
    (root / plant).write_text("x")
    problems = images.scan_rootfs(root, None, "vexds-target/app:t0123",
                                  images.leak_tokens(SAMPLE, None))
    assert any(p.startswith(expect) for p in problems), problems


def test_the_scan_finds_ids_and_form_words(tmp_path):
    root = _rootfs(tmp_path)
    (root / images.APP_REL / "app.py").write_text("# built for vexds-20261110-37d656\n")
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"config": {"Env": ["X=mut-cnp_uninstall_from_image"]}}))
    tokens = images.leak_tokens(SAMPLE, "pyyaml-cve-2020-14343")
    problems = images.scan_rootfs(root, cfg, "vexds-target/app:pyyaml-cve-2020-14343", tokens)
    assert any("app.py" in p and "37d656" in p for p in problems)
    assert any("image config" in p for p in problems)
    assert any("image tag" in p for p in problems)


# ── NAT config, mapping, parsing ──────────────────────────────────────────────


BASE = {"llms": {"a": {"_type": "nim", "model_name": "m", "temperature": 0.7, "top_p": 0.7,
                       "max_tokens": 65536, "chat_template_kwargs": {"enable_thinking": True}},
                 "b": {"_type": "nim", "model_name": "m", "max_tokens": 4096}},
        "workflow": {"cache_namespace": "x", "cache_stage_namespaces": {"vex_categorizer": "y"},
                     "output_dir": "outputs"}}
LLM = {"provider": "litellm", "model": "anthropic/claude-opus-4-6",
       "base_url": "https://${RES}.example/anthropic", "api_key_env": "SOME_KEY"}


def test_config_puts_every_role_on_the_backend_by_variable_name():
    cfg = nat3_config(BASE, LLM, "run1")
    for role in cfg["llms"].values():
        assert role == {"_type": "litellm", "model_name": "anthropic/claude-opus-4-6",
                        "base_url": "${NAT3_LLM_BASE_URL}", "api_key": "${SOME_KEY}",
                        "max_tokens": role["max_tokens"], **RETRY}
        assert 429 in role["retry_on_status_codes"]
    assert cfg["llms"]["a"]["max_tokens"] == 32000 and cfg["llms"]["b"]["max_tokens"] == 4096
    wf = cfg["workflow"]
    assert wf["cache_namespace"] == "vexds-run1" and wf["output_dir"] == "/work/outputs"
    assert wf["cache_stage_namespaces"] == {"vex_categorizer": "vexds-run1-vex_categorizer"}
    assert BASE["llms"]["a"]["_type"] == "nim"          # the blueprint config is not mutated


def test_config_without_llm_keeps_the_blueprint_models():
    assert nat3_config(BASE, None, "r")["llms"] == BASE["llms"]


@pytest.mark.parametrize("status, label, want", [
    ("affected", "vulnerable", ("affected", None)),
    ("not_affected", "code_not_reachable", ("not_affected", "vulnerable_code_not_in_execute_path")),
    ("not_affected", "code_not_present", ("not_affected", "vulnerable_code_not_present")),
    ("not_affected", "compiler_protected", ("not_affected", "inline_mitigations_already_exist")),
    ("affected", "code_not_reachable", ("Off", "Off")),     # contradictory pair
    ("not_affected", "made_up", ("Off", "Off")),
    (None, None, ("Off", "Off")),
])
def test_map_verdict(status, label, want):
    assert map_verdict(MAPPING, status, label) == want


def test_every_alias_lands_on_a_frozen_label():
    assert set(LABEL_ALIASES.values()) <= set(MAPPING["label_to_cisa"])


def test_usage_hook_takes_litellm_keyword_arguments():
    # LiteLLM calls async_log_success_event(kwargs=..., response_obj=..., start_time=..., end_time=...)
    for name in ("response_obj", "start_time", "end_time"):
        assert f"async_log_success_event(self, kwargs, response_obj, start_time, end_time)" in USAGE_HOOK
        assert name in USAGE_HOOK
    compile(USAGE_HOOK, "sitecustomize.py", "exec")


def test_parse_workflow_result_strips_colours():
    log = 'noise\n\x1b[32mWorkflow Result:\n{"success": true, "outcome": "complete"}\x1b[0m\n'
    assert parse_workflow_result(log) == {"success": True, "outcome": "complete"}
    assert parse_workflow_result("no result") is None


# ── the registry and the container command ───────────────────────────────────


def test_nat3_entries_never_share_the_frozen_identity():
    frozen = load_generator("nat-qwen")
    for name in ("nat3-nemotron", "nat3-claude-opus-4-6", "nat3-claude-opus-4-6-noweb"):
        spec = load_generator(name)
        assert spec.tool == "nat3"
        assert spec.generator_version != frozen.generator_version
        assert spec.metrics_path(Path("d"), "rq2").name != frozen.metrics_path(Path("d"), "rq2").name


def test_make_runner_resolves_nat3(tmp_path):
    assert isinstance(make_runner(load_generator("nat3-claude-opus-4-6"), tmp_path), Nat3Runner)


def test_each_sample_runs_in_a_fresh_container_with_secrets_by_name_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SOME_KEY", "s3cret-value")
    spec = SimpleNamespace(raw={"llm": LLM, "secrets": ["TAVILY_API_KEY"]},
                           name="x", generator_version="v", generator_model="m")
    runner = Nat3Runner(spec, tmp_path)
    t = PreparedTarget(sample_id="vexds-1", opaque="t0123", image_tag="vexds-target/app:t0123",
                       image_digest="sha256:0", work=tmp_path / "w", host_input_path=tmp_path / "i")
    argv = runner.docker_argv(t)
    assert argv[:3] == ["docker", "run", "--rm"]
    assert "s3cret-value" not in " ".join(argv)
    assert "-e" in argv and "SOME_KEY" in argv and "TAVILY_API_KEY" in argv
    assert f"{tmp_path / 'w'}:/work" in argv            # a work dir of its own
    assert "vexds-1" not in " ".join(argv)               # no sample id reaches the container


def test_noweb_entry_passes_no_tavily_key_and_has_its_own_identity(tmp_path):
    web, noweb = load_generator("nat3-claude-opus-4-6"), load_generator("nat3-claude-opus-4-6-noweb")
    assert noweb.generator_version != web.generator_version     # its rows never hit web's cache
    t = PreparedTarget(sample_id="vexds-1", opaque="t0123", image_tag="vexds-target/app:t0123",
                       image_digest="sha256:0", work=tmp_path / "w", host_input_path=tmp_path / "i")
    argv = make_runner(noweb, tmp_path).docker_argv(t)
    assert "TAVILY_API_KEY" not in argv
    assert "ANTHROPIC_FOUNDRY_API_KEY" in argv
