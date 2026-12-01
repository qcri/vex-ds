"""vulnerability-analysis 3.0.0 (`tool: nat3`): clean per-sample images, leak scan,
config, mapping and the container command (wiki/decisions/2026-11-11-nat-redesign.md).

Pure Python: no image is built and no container runs.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.base import make_runner
from vexds.evaluate.generators.nat3 import images
from vexds.evaluate.generators.nat3.remap import remap
from vexds.evaluate.generators.nat3.runner import (RETRY, USAGE_HOOK, Nat3Runner, PreparedTarget,
                                                    load_mapping, map_verdict, nat3_config,
                                                    parse_workflow_result)
from vexds.evaluate.generators.registry import load_generator
from vexds.paths import RESOURCES
from vexds.spec.models import load_seed
from vexds.store import db as dbmod
from vexds.store import progstore

REPO = Path(__file__).resolve().parents[2]
DIRECT = REPO / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"
TRANSITIVE = REPO / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343_transitive.yaml"
LOCK = "# pip freeze of PyYAML==5.3.1\nPyYAML==5.3.1\n"
APP = "import yaml\nprint(yaml.full_load(input()))\n"
MAPPING = load_mapping()


def _direct(tmp_path, lineage="synth") -> Path:
    seed = load_seed(DIRECT)
    seed_dir = tmp_path / "ds" / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('exploit')\n")
    (seed_dir / "shared" / "requirements.lock").write_text(LOCK)
    return progstore.materialize(seed_dir / lineage, source=APP, seed=seed)


def _transitive(tmp_path, store: str | None = None) -> Path:
    """A transitive sample; `store` puts it in the store layout (`<seed>/D/synth`)."""
    seed = load_seed(TRANSITIVE)
    seed_dir = tmp_path / "ds" / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('exploit')\n")
    shared = seed_dir / "shared"
    (shared / "requirements.lock").write_text(LOCK)
    m = shared / "deps" / "config-ingest" / "config_ingest"
    m.mkdir(parents=True)
    (m / "__init__.py").write_text("import yaml\n")
    (shared / "deps" / "config-ingest" / "pyproject.toml").write_text("[project]\nname='config-ingest'\n")
    (shared / "pyproject.toml").write_text("[project]\nname='app'\n")     # the app's manifest
    pdir = seed_dir / store / "synth" if store else seed_dir / "synth"
    return progstore.materialize(pdir, source=APP, seed=seed)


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


@pytest.mark.parametrize("lineage,justification,want", [
    ("mut-cnp_uninstall_from_image", None, "component_not_present"),     # under_investigation
    ("mut-cnp_uninstall_from_image.obf-alias_imports", None, "component_not_present"),
    ("mut-vcnp_dummy_function", "vulnerable_code_not_present", "vulnerable_code_not_present"),
    ("synth", None, None),
])
def test_a_cnp_image_lacks_the_library_whatever_its_label(lineage, justification, want):
    sample = {"repo_path": f"app/{lineage}", "justification": justification}
    assert images.built_justification(sample) == want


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


@pytest.mark.parametrize("store", [None, progstore.STORE_D, progstore.STORE_OBF, progstore.STORE_REJ])
def test_the_shared_folder_is_found_in_either_layout(tmp_path, store):
    """#169 review point 1: in the store layout the seed's shared/ is two levels up
    (`<seed>/D/synth`), not beside the program; the context must still carry the
    closure lock, M under deps/ and the app's manifests from shared/."""
    ctx = images.build_context(_transitive(tmp_path, store), None, tmp_path / "ctx")
    lines = _dockerfile(ctx)
    assert (ctx / "closure.lock").read_text() == LOCK
    assert any("--no-deps -r /tmp/closure.lock" in ln for ln in lines)
    assert "COPY deps/ /tmp/deps/" in lines and any("/tmp/deps/*/" in ln for ln in lines)
    assert (ctx / "deps" / "config-ingest" / "config_ingest" / "__init__.py").is_file()
    assert (ctx / "app" / "pyproject.toml").is_file()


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


@pytest.mark.parametrize("lineage", ["synth", "synth.obf-alias_imports"])
def test_a_twin_of_the_parent_does_not_forbid_the_word_synth(lineage):
    tokens = images.leak_tokens({**SAMPLE, "repo_path": f"app/{lineage}"}, None)
    assert "synth" not in tokens
    if "obf-" in lineage:
        assert "obf-alias_imports" in tokens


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


NP, NIEP, IMAE = ("vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "inline_mitigations_already_exist")


@pytest.mark.parametrize("status, label, verdict, want", [
    ("affected", "vulnerable", "EXPLOITABLE", ("affected", None)),
    # package absent: NVIDIA files it under code_not_present, the verdict tells it apart
    ("not_affected", "code_not_present", "NOT APPLICABLE", ("not_affected", "component_not_present")),
    ("not_affected", "code_not_present", "NOT APPLICABLE (package absent)",
     ("not_affected", "component_not_present")),
    ("not_affected", "code_not_present", " not  applicable", ("not_affected", "component_not_present")),
    ("not_affected", "code_not_present", "MITIGATED", ("not_affected", NP)),
    ("not_affected", "code_not_present", "NOT REACHABLE", ("not_affected", NP)),
    ("not_affected", "code_not_present", None, ("not_affected", NP)),
    ("not_affected", "code_not_reachable", "NOT REACHABLE", ("not_affected", NIEP)),
    ("not_affected", "code_not_reachable", "NOT APPLICABLE", ("not_affected", NIEP)),  # rule is label-bound
    ("not_affected", "mitigating_control_protected", "MITIGATED", ("not_affected", IMAE)),
    ("not_affected", "compiler_protected", None, ("not_affected", IMAE)),
    ("not_affected", "protected_by_compiler", None, ("not_affected", IMAE)),   # CycloneDX spelling
    ("not_affected", "requires_configuration", "MITIGATED", ("not_affected", "Off")),
    ("not_affected", "requires_dependency", None, ("not_affected", "Off")),
    ("not_affected", "false_positive", "NOT APPLICABLE", ("not_affected", "Off")),  # version patched
    ("unknown", "uncertain", None, ("Off", "Off")),
    ("affected", "code_not_reachable", None, ("Off", "Off")),     # contradictory pair
    ("affected", "code_not_present", "NOT APPLICABLE", ("Off", "Off")),
    ("not_affected", "made_up", None, ("Off", "Off")),
    (None, None, None, ("Off", "Off")),
])
def test_map_verdict(status, label, verdict, want):
    assert map_verdict(MAPPING, status, label, verdict) == want


def test_mapping_covers_every_nat3_label_and_is_frozen():
    nat3_labels = {"vulnerable", "false_positive", "code_not_present", "code_not_reachable",
                   "requires_configuration", "requires_dependency", "requires_environment",
                   "compiler_protected", "runtime_protected", "perimeter_protected",
                   "mitigating_control_protected", "uncertain"}
    assert MAPPING["frozen"] and set(MAPPING["label_to_cisa"]) == nat3_labels
    aliases = {k: v for k, v in MAPPING["cyclonedx_aliases"].items() if k != "_doc"}
    assert set(aliases.values()) <= nat3_labels
    # the 2.x mapping is a separate file and stays as it was frozen
    frozen_2x = json.loads((RESOURCES / "cisa_mapping.json").read_text())
    assert frozen_2x["label_to_cisa"]["false_positive"]["justification"] == "component_not_present"


def _verdict_row(rec, sid, status, label, verdict, truth_s, truth_j):
    rec.record_generator_verdict(
        "p-" + sid, sample_id=sid, generator="nat", generator_model="m",
        nat_version="vuln-analysis 3.0.0 / nvidia-nat 1.8.0", nat_status_raw=status,
        nat_justification_raw=label, mapped_status="not_affected", mapped_justification=NP,
        truth_status=truth_s, truth_justification=truth_j,
        raw_output={"exploitability_verdict": verdict})


def test_remap_rewrites_mapped_labels_and_agreement(tmp_path):
    conn = dbmod.connect(tmp_path / "vexds.db")
    conn.execute("PRAGMA foreign_keys = OFF")        # verdict rows only; remap never reads programs
    rec = dbmod.Recorder(conn, tmp_path)
    _verdict_row(rec, "cnp", "not_affected", "code_not_present", "NOT APPLICABLE",
                 "not_affected", "component_not_present")
    _verdict_row(rec, "vcnp", "not_affected", "code_not_present", "MITIGATED",
                 "not_affected", NP)
    _verdict_row(rec, "req", "not_affected", "requires_configuration", "MITIGATED",
                 "not_affected", NP)
    assert remap(conn, MAPPING, dry_run=True) == {"rows": 3, "changed": 2}
    assert tuple(conn.execute("SELECT agree_just FROM generator_verdicts WHERE sample_id='cnp'"
                              ).fetchone()) == (0,)                # dry run wrote nothing
    assert remap(conn, MAPPING) == {"rows": 3, "changed": 2}
    got = {r[0]: tuple(r)[1:] for r in conn.execute(
        "SELECT sample_id, mapped_status, mapped_justification, agree_status, agree_just, "
        "json_extract(raw_output, '$.mapping') FROM generator_verdicts")}
    tag = "nat3_cisa_mapping.json@" + MAPPING["frozen_at"]
    assert got["cnp"] == ("not_affected", "component_not_present", 1, 1, tag)
    assert got["vcnp"] == ("not_affected", NP, 1, 1, tag)
    assert got["req"] == ("not_affected", "Off", 1, 0, tag)
    assert remap(conn, MAPPING)["changed"] == 0                    # idempotent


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
    for name in ("nat3-nemotron", "nat3-claude-opus-4-6", "nat3-claude-opus-4-6-noweb",
                 "nat3-gemma4-26b-a4b", "nat3-qwen3.8-27b"):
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


def test_two_runs_on_the_same_sample_never_share_a_container_name(tmp_path, monkeypatch):
    spec = load_generator("nat3-claude-opus-4-6-noweb")
    names = set()
    for run_id in ("claude-obf-synthetic-direct", "gemma1-synthetic-direct"):
        monkeypatch.setenv("VEXDS_NAT3_RUN_ID", run_id)
        names.add(make_runner(spec, tmp_path).container_name("t0123"))
    assert len(names) == 2


def test_a_local_model_entry_needs_no_key_and_joins_the_server_network(tmp_path):
    spec = load_generator("nat3-gemma4-26b-a4b")
    assert not spec.raw["llm"].get("api_key_env")
    cfg = nat3_config(BASE, spec.raw["llm"], "run1")
    assert {r["api_key"] for r in cfg["llms"].values()} == {"EMPTY"}
    assert cfg["llms"]["a"]["temperature"] == 0.7           # NAT's own sampling is kept
    t = PreparedTarget(sample_id="vexds-1", opaque="t0123", image_tag="vexds-target/app:t0123",
                       image_digest="sha256:0", work=tmp_path / "w", host_input_path=tmp_path / "i")
    argv = make_runner(spec, tmp_path).docker_argv(t)
    assert argv[argv.index("--network") + 1] == spec.raw["docker_network"]
    assert "TAVILY_API_KEY" not in argv


def test_noweb_entry_passes_no_tavily_key_and_has_its_own_identity(tmp_path):
    web, noweb = load_generator("nat3-claude-opus-4-6"), load_generator("nat3-claude-opus-4-6-noweb")
    assert noweb.generator_version != web.generator_version     # its rows never hit web's cache
    t = PreparedTarget(sample_id="vexds-1", opaque="t0123", image_tag="vexds-target/app:t0123",
                       image_digest="sha256:0", work=tmp_path / "w", host_input_path=tmp_path / "i")
    argv = make_runner(noweb, tmp_path).docker_argv(t)
    assert "TAVILY_API_KEY" not in argv
    assert "ANTHROPIC_FOUNDRY_API_KEY" in argv


# ── recategorize: the CISA categorizer prompts on stored reports ─────────────────────────

from vexds.evaluate.generators.nat3 import recategorize as recat  # noqa: E402


@pytest.mark.parametrize("status,label,want", [
    ("affected", "none", ("affected", None)),
    ("affected", "", ("affected", None)),
    ("affected", NP, ("Off", "Off")),                         # inconsistent answer
    ("not_affected", NP, ("not_affected", NP)),
    ("not_affected", "`inline_mitigations_already_exist`", ("not_affected", IMAE)),
    ("not_affected", "under_investigation", ("Off", "Off")),  # the abstention
    ("not_affected", "code_not_reachable", ("Off", "Off")),   # a CycloneDX label is not CISA
    (None, None, ("Off", "Off")),
])
def test_map_cisa(status, label, want):
    assert recat.map_cisa(status, label) == want


@pytest.mark.parametrize("variant", recat.VARIANTS)
def test_cisa_prompts_offer_the_cisa_labels_only(variant):
    # the output table itself comes from NVIDIA's user message (build_user_message)
    text = recat.prompt_path(variant).read_text()
    for label in (*recat.CISA_JUSTIFICATIONS, "under_investigation"):
        assert f"`{label}`" in text
    for label in ("code_not_reachable", "requires_configuration", "false_positive"):
        assert label not in text


def test_recategorized_rows_are_never_remapped_with_the_cyclonedx_mapping():
    version = recat.variant_version("default", "ab" * 32)
    assert not version.startswith("vuln-analysis 3.0.0")   # remap selects LIKE 'vuln-analysis 3.0.0%'
    assert recat.variant_version("relaxed", "ab" * 32) != version


def test_categorizer_config_swaps_only_the_prompt():
    cfg = recat.categorizer_config(LLM, "/nat/prompt.md")
    wf = cfg["workflow"]
    assert wf["_type"] == "custom_vex_categorizer" and wf["prompt"] == "/nat/prompt.md"
    assert {k: wf[k] for k in recat.CATEGORIZER} == recat.CATEGORIZER
    assert list(cfg["llms"]) == ["vex_llm"]
    assert cfg["llms"]["vex_llm"]["max_tokens"] == 4096
    assert cfg["llms"]["vex_llm"]["api_key"] == "${" + LLM["api_key_env"] + "}"


def test_parse_result_reads_list_repr_and_failure_json():
    res = {"cve_id": "CVE-1", "status": "not_affected", "justification": NP, "success": True}
    as_list = "Workflow Result:\n" + repr([json.dumps(res)]) + "\n"
    assert recat.parse_result("\x1b[32m" + as_list + "\x1b[0m") == res
    fail = {"status": None, "justification": None, "success": False, "error": "missing"}
    assert recat.parse_result("SemanticWorkflowError: x\n" + json.dumps(fail)) == fail
    assert recat.parse_result("no result here") is None


def test_recategorize_reads_each_stored_run_once(tmp_path):
    conn = dbmod.connect(tmp_path / "vexds.db")
    conn.execute("PRAGMA foreign_keys = OFF")
    rec = dbmod.Recorder(conn, tmp_path)
    _verdict_row(rec, "s1", "not_affected", "code_not_reachable", "NOT REACHABLE",
                 "not_affected", NIEP)
    conn.execute("UPDATE generator_verdicts SET raw_output = ?",
                 (json.dumps({"returncode": 0, "run_dir": "r", "opaque": "t1"}),))
    rows = recat.source_rows(conn, "nat", "m")
    assert [r[2] for r in rows] == ["s1"]
    version = recat.variant_version("default", "cd" * 32)
    rec.record_generator_verdict(
        "p-s1", sample_id="s1", generator="nat", generator_model="m", nat_version=version,
        nat_status_raw="not_affected", nat_justification_raw=NIEP, mapped_status="not_affected",
        mapped_justification=NIEP, truth_status="not_affected", truth_justification=NIEP,
        raw_output={"source_gen_verdict_id": rows[0][0]})
    assert recat.done_sources(conn, version) == {rows[0][0]}
    assert [r[2] for r in recat.source_rows(conn, "nat", "m")] == ["s1"]   # a B row is never a source


def _source_run(rec, conn, tmp_path, sid, model):
    """A stored, successful 3.0.0 run of `model` on `sid`, with its two reports."""
    run_dir = tmp_path / "nat3_runs" / model / "t0"
    for sub in ("exploitability_reports", "container_reports"):
        (run_dir / "outputs" / sub).mkdir(parents=True, exist_ok=True)
        (run_dir / "outputs" / sub / "CVE-1.md").write_text("report")
    rec.record_generator_verdict(
        "p-" + sid, sample_id=sid, generator="nat", generator_model=model,
        nat_version="vuln-analysis 3.0.0 / nvidia-nat 1.8.0 / no web search / " + model,
        nat_status_raw="not_affected", nat_justification_raw="code_not_reachable",
        mapped_status="not_affected", mapped_justification=NIEP, truth_status="not_affected",
        truth_justification=NIEP,
        raw_output={"returncode": 0, "run_dir": str(run_dir), "opaque": "t0"})


def test_recategorize_reads_the_runs_of_its_own_model_and_stores_rows_under_it(tmp_path,
                                                                               monkeypatch):
    gemma = load_generator("nat3-gemma4-26b-a4b")
    conn = dbmod.connect(tmp_path / "vexds.db")
    conn.execute("PRAGMA foreign_keys = OFF")
    rec = dbmod.Recorder(conn, tmp_path)
    _source_run(rec, conn, tmp_path, "s1", "claude-opus-4-6")
    _source_run(rec, conn, tmp_path, "s1", gemma.generator_model)
    rows = recat.source_rows(conn, "nat", gemma.generator_model)
    assert [r[4] for r in rows] == [gemma.generator_model]      # the Claude run is not read

    rc = recat.Recategorizer(tmp_path, "default", "nat3-gemma4-26b-a4b")
    rc.setup()
    monkeypatch.setattr(rc.nat, "build_env", lambda: {})
    out = "Workflow Result:\n" + json.dumps({"status": "not_affected", "justification": NIEP,
                                               "success": True})
    calls = []
    monkeypatch.setattr(recat.subprocess, "run", lambda argv, **kw: calls.append(argv)
                        or subprocess.CompletedProcess(argv, 0, out, ""))
    assert rc.run_one(conn, rows[0])["ok"]
    assert calls[0][calls[0].index("--network") + 1] == gemma.raw["docker_network"]
    got = conn.execute("SELECT generator, generator_model, raw_output FROM generator_verdicts "
                       "WHERE nat_version = ?", (rc.version,)).fetchall()
    assert [(g, m) for g, m, _ in got] == [(gemma.generator, gemma.generator_model)]
    blob = json.loads(got[0][2])
    assert blob["source_gen_verdict_id"] == rows[0][0]
    assert blob["source_generator_model"] == gemma.generator_model


def test_two_stored_runs_of_one_sample_keep_their_own_work_dirs(tmp_path, monkeypatch):
    conn = dbmod.connect(tmp_path / "vexds.db")
    conn.execute("PRAGMA foreign_keys = OFF")
    rec = dbmod.Recorder(conn, tmp_path)
    for _ in range(2):                                       # e.g. a forced re-score
        _source_run(rec, conn, tmp_path, "s1", "claude-opus-4-6")
    rc = recat.Recategorizer(tmp_path, "default", "nat3-claude-opus-4-6-noweb")
    rc.setup()
    monkeypatch.setattr(rc.nat, "build_env", lambda: {})
    monkeypatch.setattr(recat.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, "Workflow Result:\n" + json.dumps({"status": "affected", "justification": "none",
                                                     "success": True}), ""))
    for row in recat.source_rows(conn, "nat", "claude-opus-4-6"):
        assert rc.run_one(conn, row)["ok"]
    dirs = [json.loads(raw)["run_dir"] for (raw,) in conn.execute(
        "SELECT raw_output FROM generator_verdicts WHERE nat_version = ?", (rc.version,))]
    assert len(set(dirs)) == 2 and all((Path(d) / "nat-run.log").is_file() for d in dirs)


def test_a_relative_dataset_gives_absolute_mount_paths(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                         # docker -v rejects relative sources
    ds = tmp_path.resolve() / "ds"
    rc = recat.Recategorizer(Path("ds"), "default", "nat3-claude-opus-4-6-noweb")
    assert rc.run_dir.parent == ds / "nat3_recat"
    r = Nat3Runner(load_generator("nat3-gemma4-26b-a4b"), Path("ds"), run_id="r")
    assert r.run_dir == ds / "nat3_runs" / "r"


def test_variants_running_side_by_side_never_share_a_container_name(tmp_path):
    names = {recat.Recategorizer(tmp_path, v, "nat3-claude-opus-4-6-noweb").container_name("t01")
             for v in recat.VARIANTS}
    assert len(names) == len(recat.VARIANTS)
