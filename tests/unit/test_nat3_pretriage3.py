"""The patched blueprint (configs/nat/pretriage3/) and its entry nat3-cisa-gemma4-26b-a4b-pretriage3.

One patch on 501a448, `git diff 501a448 d2856e1 -- src` of the fork branch pr218-vexds-fixes
(JK-code505/vulnerability-analysis), carries six fixes, one fork commit each (NVIDIA PRs
#221-#226): PEP 503 names and reverse dependencies in pre-triage, container paths in the file
tools, the input's package hint in pre-triage, list_python_packages on a site-packages dir, and
no NOT APPLICABLE early exit on fixed versions only the CVE report states.

The entry is the paper's "fixes" generator (runs cisa-pretriage3-nosearch-1 and -obf): these
tests pin its identity as those runs recorded it, so a rerun from main stores comparable rows.

Pure Python: no image is built (tests/integration/test_nat3_pretriage3_docker.py runs each
fixed function in the released and the -pretriage3 image).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.nat3 import runner as nat3
from vexds.evaluate.generators.nat3.runner import Nat3Runner
from vexds.evaluate.generators.registry import load_generator, load_registry
from vexds.paths import REPO_ROOT

DIR = REPO_ROOT / "configs" / "nat" / "pretriage3"
PATCH = DIR / "pre-triage-tool-fixes.patch"
SHA = "47614f7812d062bed635c8242af8d6a4e411bbb5bf1c005ba2398ba8ff06524d"
COMMIT = "501a448952525bceb01e36e71c162196b3261903"
IMAGE = "vuln-analysis:pr218-501a448-pretriage3"
NAME = "nat3-cisa-gemma4-26b-a4b-pretriage3"
BASE = "nat3-cisa-gemma4-26b-a4b"           # the released blueprint, no web search
#: generator_version as the paper's runs recorded it (RUN.txt of cisa-pretriage3-nosearch-1,
#: vexds commit e0f34fee): stored rows resume and join on it.
PAPER_VERSION = (
    "vuln-analysis develop@501a448 (PR #218, CISA vocabulary) + pre-triage/tool fixes: PEP 503 "
    "names, reverse deps, rootfs paths, package hint, site-packages listing, fixed-version early "
    "exit (fork commits 501a448..d2856e1, vexds patch sha256:47614f78) / nvidia-nat 1.8.0 / no "
    "web search / gemma-4-26b-a4b-it-fp8")
RELEASED_VERSION = ("vuln-analysis develop@501a448 (PR #218, CISA vocabulary) / nvidia-nat 1.8.0 / "
                    "no web search / gemma-4-26b-a4b-it-fp8")
FIXES = (" + pre-triage/tool fixes: PEP 503 names, reverse deps, rootfs paths, package hint, "
         "site-packages listing, fixed-version early exit (fork commits 501a448..d2856e1, vexds "
         "patch sha256:47614f78)")


def _added(path) -> str:
    return "\n".join(line[1:] for line in path.read_text().splitlines()
                     if line.startswith("+") and not line.startswith("+++"))


# ── the patch ───────────────────────────────────────────────────────────────


def test_the_patch_is_the_one_the_paper_ran():
    assert hashlib.sha256(PATCH.read_bytes()).hexdigest() == SHA


def test_the_patch_touches_the_six_fixes_files_only():
    files = re.findall(r"^diff --git a/(\S+)", PATCH.read_text(), re.MULTILINE)
    assert files == ["src/vuln_analysis/data_models/exploitability_analyzer.py",
                     "src/vuln_analysis/pipeline/exploitability.py",
                     "src/vuln_analysis/standalone_inputs.py",
                     "src/vuln_analysis/tools/filesystem_tools.py",
                     "src/vuln_analysis/tools/package_tools.py",
                     "src/vuln_analysis/utils/pre_triage.py"]
    assert re.search(r"^index 36f799a\.\.", PATCH.read_text(), re.MULTILINE)  # 501a448's pre_triage.py


@pytest.mark.parametrize("needle", [
    "def _normalize_dist_name(name: str) -> str:",                              # 1. PEP 503
    'site_packages_rel = os.path.dirname(primary.location.rstrip("/"))',       # 2. reverse deps
    "_EXTRA_MARKER_RE = re.compile(",
    "def map_into_filesystem_root(path: str | Path, root: Path) -> Path:",      # 3. paths
    "mapped = map_into_filesystem_root(path_str, fs_root).resolve()",
    "def _add_package_hint(",                                                  # 4. hint
    "package_hint: str | None = None",
    "package_hint=package_hint,",
    '[search_root] if search_root.name == "site-packages" else []',            # 5. listing
    "def _defer_report_only_patched_status(",                                  # 6. early exit
    'inst.assessment.version_reason = "report_fixed_version_unverified"',
])
def test_the_patch_carries_each_fix(needle):
    assert needle in _added(PATCH)


def test_the_dockerfile_applies_the_patch_on_the_released_image():
    df = (DIR / "Dockerfile").read_text()
    assert f"ARG BASE={load_generator(BASE).raw['image']}" in df
    assert "git apply" in df and PATCH.name in df and "compileall" in df


# ── the registry entry ──────────────────────────────────────────────────────


def test_the_released_entry_is_unchanged():
    spec = load_generator(BASE)
    assert spec.generator_version == RELEASED_VERSION
    assert spec.raw["image"] == "vuln-analysis:pr218-501a448"
    assert "blueprint_patch" not in spec.raw


def test_the_entry_has_the_identity_of_the_papers_fixes_runs():
    spec = load_generator(NAME)
    assert spec.enabled and spec.tool == "nat3"
    assert spec.generator_version == PAPER_VERSION
    assert spec.raw["image"] == IMAGE and spec.raw["metrics_suffix"] == NAME
    assert spec.raw["skip_web_research"] is True and spec.raw["secrets"] == []
    assert "env" not in spec.raw and "requires_containers" not in spec.raw


def test_the_entry_is_the_released_entry_on_the_patched_image():
    spec, base = load_generator(NAME), load_generator(BASE)
    differ = {"image", "generator_version", "metrics_suffix", "blueprint_patch", "provenance"}
    for k in set(spec.raw) | set(base.raw):
        if k not in differ:
            assert spec.raw.get(k) == base.raw.get(k), k
    for k, v in base.provenance.items():
        if k != "note":
            assert spec.provenance[k] == v, k
    assert "pr218-vexds-fixes" in spec.provenance["blueprint_patch"]
    assert spec.generator_version.replace(FIXES, "") == base.generator_version


def test_every_generator_version_is_distinct():
    versions = [s.generator_version for s in load_registry().values()]
    for name in (NAME, BASE):
        assert versions.count(load_generator(name).generator_version) == 1, name


def test_the_entry_pins_the_committed_patch():
    patch = load_generator(NAME).raw["blueprint_patch"]
    assert REPO_ROOT / patch["file"] == PATCH
    assert hashlib.sha256(PATCH.read_bytes()).hexdigest() == patch["sha256"] == SHA


# ── preflight: the image must carry the patch ───────────────────────────────


def _fake_labels(patch: str):
    def run(argv, **kw):
        if argv[:3] == ["docker", "image", "inspect"]:
            out = patch if nat3.PATCH_LABEL in argv[4] else COMMIT
            return SimpleNamespace(returncode=0, stdout=out + "\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    return run


@pytest.mark.parametrize("patch_label,ok", [
    (SHA, True),
    ("fe7b91eba2269dd8a24fd1f12dfda87f1e3b7fd006a0a774943fa143f3f2c17b", False),  # 2 fixes only
    ("<no value>", False)])                                                       # released image
def test_preflight_wants_the_image_built_with_the_patch(tmp_path, monkeypatch, patch_label, ok):
    (tmp_path / "vexds.db").touch()
    monkeypatch.setattr(nat3.subprocess, "run", _fake_labels(patch_label))
    r = Nat3Runner(load_generator(NAME), tmp_path, run_id="x")
    if ok:
        r.preflight()
    else:
        with pytest.raises(SystemExit, match="rebuild it with configs/nat/pretriage3/"):
            r.preflight()


def test_preflight_refuses_a_changed_patch_file(tmp_path, monkeypatch):
    (tmp_path / "vexds.db").touch()
    monkeypatch.setattr(nat3.subprocess, "run", _fake_labels(SHA))
    spec = load_generator(NAME)
    spec.raw["blueprint_patch"] = {**spec.raw["blueprint_patch"], "sha256": "1" * 64}
    with pytest.raises(SystemExit, match="a changed patch needs a new entry"):
        Nat3Runner(spec, tmp_path, run_id="x").preflight()


def test_an_entry_without_a_patch_does_not_check_the_patch_label(tmp_path, monkeypatch):
    (tmp_path / "vexds.db").touch()
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=COMMIT + "\n", stderr="")
    monkeypatch.setattr(nat3.subprocess, "run", run)
    Nat3Runner(load_generator(BASE), tmp_path, run_id="x").preflight()
    assert not any(nat3.PATCH_LABEL in " ".join(a) for a in calls)


def test_a_scored_row_records_the_patch(tmp_path, monkeypatch):
    r = Nat3Runner(load_generator(NAME), tmp_path, run_id="x")
    r.vocabulary = "cisa"
    work = tmp_path / "w"
    (work / "outputs" / "vex_results").mkdir(parents=True)
    (work / "outputs" / "vex_results" / "CVE-1.json").write_text(
        json.dumps({"status": "affected", "justification": "none"}))
    monkeypatch.setattr(nat3.subprocess, "run",
                        lambda argv, **kw: SimpleNamespace(returncode=0, stdout="", stderr=""))
    t = nat3.PreparedTarget(sample_id="s", opaque="t0", image_tag="vexds-target/app:t0",
                            image_digest="sha256:0", work=work, host_input_path=work / "i")
    res = r.score({"sample_id": "s"}, t)
    assert res.raw_blob["blueprint_patch"]["sha256"] == SHA
    assert Path(res.raw_blob["blueprint_patch"]["file"]).name == PATCH.name
