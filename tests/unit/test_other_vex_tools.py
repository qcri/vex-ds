"""The other VEX tools (handoff/2026-11-22-other-vex-tools.md): Trivy, dep-scan, the
agent-CLI runner (VEX-Bench, hve-core, SCARVA) and OWASP SBOM-VEX. Their parsers, the
pre-registered mapping, the staging copy and the container command.

Pure Python: no image is built and no container runs.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators import staging
from vexds.evaluate.generators.agent_cli import runner as agent
from vexds.evaluate.generators.base import make_runner
from vexds.evaluate.generators.depscan.runner import vdr_label
from vexds.evaluate.generators.owasp_sbomvex.runner import manifest_sbom, vex_label
from vexds.evaluate.generators.registry import load_generator, load_registry
from vexds.evaluate.generators.trivy.runner import found_ids

CISA = {"component_not_present", "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
NEW_ENTRIES = ("trivy", "depscan", "vexbench-claude-opus-4-6", "hvecore-claude-opus-4-6",
               "scarva-claude-opus-4-6", "owasp-sbomvex-claude-opus-4-6")


# ── mapping and registry ──────────────────────────────────────────────────────


def test_every_mapped_label_is_in_the_scored_vocabulary():
    doc = json.loads(staging.MAPPING_FILE.read_text())
    for tool, section in doc["tools"].items():
        for label, row in section["labels"].items():
            assert row["status"] in ("affected", "not_affected", "Off"), (tool, label)
            if row["status"] == "affected":
                assert row["justification"] is None, (tool, label)
            else:
                assert row["justification"] in CISA | {"Off"}, (tool, label)


def test_vexbench_maps_every_category_and_reads_code_not_present_as_the_package_absent():
    mapping = staging.load_mapping("vexbench")
    assert set(mapping["labels"]) == set(agent.VEXBENCH_CATEGORIES)
    assert staging.map_label(mapping, "code_not_present") == ("not_affected", "component_not_present")
    assert staging.map_label(mapping, "uncertain") == ("Off", "Off")


def test_an_unknown_label_is_off_never_dropped():
    assert staging.map_label(staging.load_mapping("scarva"), "made_up") == ("Off", "Off")
    assert staging.map_label(staging.load_mapping("scarva"), None) == ("Off", "Off")


@pytest.mark.parametrize("name", NEW_ENTRIES)
def test_each_new_entry_resolves_to_a_runner(name, tmp_path):
    spec = load_generator(name)
    runner = make_runner(spec, tmp_path)
    for method in ("preflight", "setup", "score", "teardown"):
        assert callable(getattr(runner, method))


def test_new_entries_have_their_own_cache_keys():
    specs = load_registry()
    keys = [(s.generator, s.generator_model, s.generator_version) for s in specs.values()]
    assert len(keys) == len(set(keys))
    for name in NEW_ENTRIES:
        assert specs[name].metrics_suffix


# ── staging ───────────────────────────────────────────────────────────────────


def _program(tmp_path, *, transitive: bool, app: str = "import yaml\n"):
    """A dataset with one program (<seed>/synth) and its staged dir, as prepare_sample leaves them."""
    ds = tmp_path / "ds"
    shared = ds / "seed-x" / "shared"
    shared.mkdir(parents=True)
    (shared / "poc.py").write_text("print('exploit')\n")
    (shared / "requirements.lock").write_text("PyYAML==5.3.1\n")
    if transitive:
        (shared / "pyproject.toml").write_text('[project]\ndependencies = ["m==1.0"]\n')
        (shared / "uv.lock").write_text("version = 1\n")
        (shared / "requirements.txt").write_text("./deps/m\n")
        (shared / "deps" / "m" / "m").mkdir(parents=True)
        (shared / "deps" / "m" / "m" / "__init__.py").write_text("import yaml\n")
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "app.py").write_text(app)
    (stage / "requirements.lock").write_text("PyYAML==5.3.1\n")
    subprocess.run(["git", "init", "-q", str(stage)], check=True)
    subprocess.run(["git", "-C", str(stage), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(stage), "-c", "user.email=v@x", "-c", "user.name=vexds",
                    "commit", "-q", "-m", "vexds: staged program source for NAT scoring"],
                   check=True)
    sample = {"sample_id": "vexds-1", "seed_id": "seed-x", "repo_path": "seed-x/synth"}
    return ds, stage, sample


def test_tool_view_of_a_direct_program_hands_the_lock_over_as_requirements_txt(tmp_path):
    ds, stage, sample = _program(tmp_path, transitive=False)
    view = staging.tool_view(sample, ds, stage, tmp_path / "v", manifest_as_txt=True)
    assert sorted(p.name for p in view.iterdir()) == ["app.py", "requirements.txt"]
    assert (view / "requirements.txt").read_text() == "PyYAML==5.3.1\n"


def test_tool_view_of_a_transitive_project_has_its_manifests_and_deps_never_the_poc(tmp_path):
    ds, stage, sample = _program(tmp_path, transitive=True)
    view = staging.tool_view(sample, ds, stage, tmp_path / "v", manifest_as_txt=True)
    names = sorted(p.name for p in view.iterdir())
    assert names == ["app.py", "deps", "pyproject.toml", "requirements.lock",
                     "requirements.txt", "uv.lock"]
    assert (view / "deps" / "m" / "m" / "__init__.py").is_file()
    assert (view / "requirements.txt").read_text() == "./deps/m\n"


def test_tool_view_for_an_agent_is_a_fresh_repo_that_does_not_name_the_benchmark(tmp_path):
    ds, stage, sample = _program(tmp_path, transitive=False)
    view = staging.tool_view(sample, ds, stage, tmp_path / "v", git=True)
    log = subprocess.run(["git", "-C", str(view), "log", "--format=%an %ae %s"],
                         capture_output=True, text=True, check=True).stdout
    assert log.strip() == "dev dev@localhost Initial commit"
    assert (view / "requirements.lock").is_file()        # names kept for agents


@pytest.mark.parametrize("app", ["model.load('vcca_benign_bdc8.pkl')\n",
                                 "# not_affected on purpose\n"])
def test_tool_view_refuses_a_word_that_names_the_form(tmp_path, app):
    ds, stage, sample = _program(tmp_path, transitive=False, app=app)
    with pytest.raises(staging.LeakError):
        staging.tool_view(sample, ds, stage, tmp_path / "v")


# ── scanners ──────────────────────────────────────────────────────────────────


def test_trivy_found_ids_reads_every_result_and_vendor_id():
    report = {"Results": [
        {"Target": "requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-14343", "VendorIDs": ["GHSA-8q59-q68h-6hv4"]}]},
        {"Target": "other", "Vulnerabilities": None}]}
    assert found_ids(report) == {"CVE-2020-14343", "GHSA-8q59-q68h-6hv4"}
    assert found_ids({}) == set()


def _vdr(insights: str | None) -> dict:
    props = [{"name": "depscan:prioritized", "value": "false"}]
    if insights is not None:
        props.append({"name": "depscan:insights", "value": insights})
    return {"vulnerabilities": [{"id": "CVE-2020-14343", "properties": props}]}


def test_depscan_reachable_insight_means_reached():
    assert vdr_label(_vdr("Reachable\\nExploits"), "CVE-2020-14343")[0] == "reached"
    assert vdr_label(_vdr("Endpoint-Reachable"), "CVE-2020-14343")[0] == "reached"


def test_depscan_found_without_the_insight_is_unreached_and_absent_is_not_found():
    assert vdr_label(_vdr(None), "CVE-2020-14343") == ("unreached", [])
    assert vdr_label(_vdr("Flagged weakness"), "CVE-2020-14343")[0] == "unreached"
    assert vdr_label(_vdr(None), "CVE-2017-16618") == ("not_found", [])


# ── agent CLI ─────────────────────────────────────────────────────────────────


def _jsonl(*events) -> str:
    return "\n".join(json.dumps(e) for e in events)


def test_final_text_prefers_the_result_event_then_the_last_assistant_text():
    stream = _jsonl({"type": "assistant", "message": {"content": [{"type": "text", "text": "a"}]}},
                    {"type": "result", "subtype": "success", "num_turns": 3,
                     "total_cost_usd": 0.1, "result": "final"})
    text, stats = agent.final_text(stream)
    assert text == "final" and stats["num_turns"] == 3
    only_assistant = _jsonl(
        {"type": "assistant", "message": {"content": [{"type": "text", "text": "last"}]}})
    assert agent.final_text(only_assistant)[0] == "last"
    assert agent.final_text("not json\n") == ("", {})


def test_parse_vexbench_takes_the_json_object_amid_prose_and_fences():
    text = 'Done.\n```json\n{"category": "Code_Not_Reachable", "reasoning": "no call"}\n```'
    assert agent.parse_vexbench(text) == ("code_not_reachable", "no call")
    assert agent.parse_vexbench('{"category": "maybe"}') == (None, None)
    assert agent.parse_vexbench("no json here") == (None, None)


FINDING = """## CVE Finding: CVE-2020-14343
### Determination
- **Confidence band:** High not_affected
- **Recommended status:** not_affected
- **Justification code:** vulnerable_code_not_in_execute_path
- **Rationale:** ...
"""


def test_parse_hve_reads_status_and_justification():
    label, info = agent.parse_hve(FINDING)
    assert label == "not_affected/vulnerable_code_not_in_execute_path"
    assert info["confidence_band"] == "high_not_affected"
    affected = FINDING.replace("status:** not_affected", "status:** affected").replace(
        "vulnerable_code_not_in_execute_path", "—")
    assert agent.parse_hve(affected)[0] == "affected"
    assert agent.parse_hve("**Recommended status:** `under_investigation`\n")[0] == "under_investigation"
    assert agent.parse_hve("nothing")[0] is None


def test_parse_scarva_prefers_report_json_then_the_final_response():
    assert agent.parse_scarva({"classification_state": "exposed_not_reachable"}, "") == \
        "exposed_not_reachable"
    assert agent.parse_scarva(None, "Assessment: affected\nApplicability state: `likely_affected`") == \
        "likely_affected"
    assert agent.parse_scarva(None, "") is None


def test_scarva_goal_template_has_every_marker_the_runner_fills():
    goal = (agent.HERE / "scarva_goal.md").read_text()
    for marker in ("@@CASE_ID@@", "@@CVE@@", "@@TARGET@@", "@@TARGET_SCOPE@@", "@@COMPONENT@@",
                   "@@VERSIONS@@", "@@SUMMARY@@"):
        assert marker in goal
    assert "classification_state" in goal


def test_vexbench_prompt_is_theirs_with_the_cve_slot():
    prompt = (agent.HERE / "vexbench_prompt.txt").read_text()
    assert prompt.count("{cve_id}") == 1
    assert all(f'"{c}"' in prompt for c in agent.VEXBENCH_CATEGORIES)


@pytest.mark.parametrize("name", ["vexbench-claude-opus-4-6", "hvecore-claude-opus-4-6",
                                  "scarva-claude-opus-4-6"])
def test_docker_argv_passes_secrets_by_name_and_the_prompt_last(name, tmp_path):
    runner = make_runner(load_generator(name), tmp_path)
    flags = (["--disallowedTools=Bash,Edit,Write,NotebookEdit"] if runner.kind == "hve_core"
             else [])
    argv = runner.docker_argv("vexds-x", ["-v", "/a:/b"], flags, "THE PROMPT")
    assert argv[-1] == "THE PROMPT"
    for secret in agent.FOUNDRY_SECRETS:
        assert secret in argv
        assert not any(a.startswith(secret + "=") for a in argv)
    assert "CLAUDE_CODE_USE_FOUNDRY=1" in argv
    assert argv[argv.index("--model") + 1] == "claude-opus-4-6"
    # A variadic flag must be bound with '=' or it swallows the prompt.
    assert "--disallowedTools" not in argv


def test_strip_front_matter():
    assert agent.strip_front_matter("---\nname: x\n---\n\n# Body\n") == "# Body\n"
    assert agent.strip_front_matter("# Body\n") == "# Body\n"


# ── OWASP SBOM-VEX ────────────────────────────────────────────────────────────


def test_manifest_sbom_has_one_component_per_pin():
    sbom = manifest_sbom("# lock\nPyYAML==5.3.1\nflask>=2\nowlmixin == 1.2.0 ; python_version>'3'\n")
    assert [c["purl"] for c in sbom["components"]] == ["pkg:pypi/pyyaml@5.3.1",
                                                       "pkg:pypi/owlmixin@1.2.0"]
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.6"


def test_owasp_vex_label_matches_the_cve_or_an_alias():
    vex = {"vulnerabilities": [
        {"id": "GHSA-8q59-q68h-6hv4",
         "analysis": {"state": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}},
        {"id": "PYSEC-2021-142", "analysis": {"state": "affected",
                                              "justification": "vulnerable_code_in_execute_path"}}]}
    ids = {"CVE-2020-14343", "GHSA-8q59-q68h-6hv4"}
    assert vex_label(vex, ids)[0] == "not_affected/vulnerable_code_not_in_execute_path"
    assert vex_label(vex, {"PYSEC-2021-142"})[0] == "affected"
    assert vex_label(vex, {"CVE-1999-0001"}) == ("not_found", None)
    mapping = staging.load_mapping("owasp_sbomvex")
    assert staging.map_label(mapping, "affected") == ("affected", None)
