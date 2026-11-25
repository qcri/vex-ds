"""The pre-triage PEP 503 name fix (configs/nat/pep503/) and its `*-pep503` registry entries.

The blueprint's pre-triage looked up a Python package with `sp.glob(f"{name}*.dist-info")`
on the raw PyPI name, so `flask-reuploaded` never matched `Flask_Reuploaded-1.4.0.dist-info`.
The patch matches on the PEP 503 / wheel-normalised name. Its new helper is taken from
the patch file itself, so these tests check the code that goes into the image.

Pure Python: no image is built (the patched image is exercised by
tests/integration/test_nat3_pep503_docker.py).
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.nat3 import runner as nat3
from vexds.evaluate.generators.nat3.runner import Nat3Runner
from vexds.evaluate.generators.registry import load_generator, load_registry
from vexds.paths import REPO_ROOT

PEP503_DIR = REPO_ROOT / "configs" / "nat" / "pep503"
PATCH = PEP503_DIR / "pre-triage-pep503.patch"
BASES = {"nat3-cisa-gemma4-26b-a4b-pep503": "nat3-cisa-gemma4-26b-a4b",
         "nat3-cisa-gemma4-26b-a4b-searxng-pep503": "nat3-cisa-gemma4-26b-a4b-searxng"}
#: The released-tool entries' identities, as their stored rows carry them: never changed.
RELEASED = {
    "nat3-cisa-gemma4-26b-a4b": "vuln-analysis develop@501a448 (PR #218, CISA vocabulary) / "
        "nvidia-nat 1.8.0 / no web search / gemma-4-26b-a4b-it-fp8",
    "nat3-cisa-gemma4-26b-a4b-searxng": "vuln-analysis develop@501a448 (PR #218, CISA "
        "vocabulary) / nvidia-nat 1.8.0 / web search: SearXNG 2026.11.9-57ff753ad via vexds "
        "tavily_shim v1 (40 searches + 40 extracts per sample) / gemma-4-26b-a4b-it-fp8",
}


def _patched_normalize():
    """`_normalize_dist_name` as the patch adds it (its added lines, exec'd)."""
    text = PATCH.read_text()
    m = re.search(r"^\+def _normalize_dist_name\(.*?(?=^\+\n)", text, re.MULTILINE | re.DOTALL)
    assert m, "the patch no longer adds _normalize_dist_name"
    src = "\n".join(line[1:] for line in m.group(0).splitlines())
    ns = {"re": re}
    exec(src, ns)                                     # noqa: S102 (our own patch file)
    return ns["_normalize_dist_name"]


normalize = _patched_normalize()


# ── the normalisation ───────────────────────────────────────────────────────


@pytest.mark.parametrize("name,want", [
    ("flask-reuploaded", "flask_reuploaded"),        # hyphen
    ("redshift_connector", "redshift_connector"),    # underscore
    ("zope.interface", "zope_interface"),            # dot
    ("Flask-Reuploaded", "flask_reuploaded"),        # case
    ("PyYAML", "pyyaml"),
    ("a-_.b", "a_b"),                                # a run is one separator
    ("Flask_Reuploaded-1.4.0.dist-info", "flask_reuploaded_1_4_0_dist_info"),
])
def test_names_are_normalised_per_pep_503(name, want):
    assert normalize(name) == want


#: (search name as resolve_package_names gives it: lower case, as in the report; the
#: dist-info dir as pip installs it)
INSTALLED = [
    ("flask-reuploaded", "Flask_Reuploaded-1.4.0.dist-info"),
    ("utcp-cli", "utcp_cli-1.0.1.dist-info"),
    ("redshift-connector", "redshift_connector-2.1.0.dist-info"),
    ("linuxfabrik-lib", "linuxfabrik_lib-1.9.0.dist-info"),
    ("zope.interface", "zope_interface-6.0.dist-info"),
    ("pyyaml", "PyYAML-5.3.1.dist-info"),
]


@pytest.mark.parametrize("name,dist_info", INSTALLED)
def test_the_patched_lookup_finds_what_the_old_glob_missed(name, dist_info):
    assert not fnmatch.fnmatchcase(dist_info, f"{name}*.dist-info")       # 501a448: missed
    assert normalize(dist_info).startswith(normalize(name))               # patched: found


@pytest.mark.parametrize("name,dist_info", [("requests", "requests-2.31.0.dist-info"),
                                            ("jinja2", "jinja2-3.1.2.dist-info")])
def test_names_the_old_glob_found_are_still_found(name, dist_info):
    assert fnmatch.fnmatchcase(dist_info, f"{name}*.dist-info")
    assert normalize(dist_info).startswith(normalize(name))


def test_the_patch_touches_only_the_python_lookup_and_names_match():
    text = PATCH.read_text()
    assert re.findall(r"^diff --git a/(\S+)", text, re.MULTILINE) == [
        "src/vuln_analysis/utils/pre_triage.py"]
    removed = [line for line in text.splitlines()
               if line.startswith("-") and not line.startswith("---")]
    assert removed == [
        '-            for dist_info in sp.glob(f"{name}*.dist-info"):',
        '-    normalized_found = found.lower().replace("-", "_").replace(".", "_")',
        '-        normalized_sn = sn.lower().replace("-", "_").replace(".", "_")']


def test_the_dockerfile_applies_the_patch_on_the_released_image():
    df = (PEP503_DIR / "Dockerfile").read_text()
    assert f"ARG BASE={load_generator('nat3-cisa-gemma4-26b-a4b').raw['image']}" in df
    assert "git apply" in df and PATCH.name in df


# ── the registry entries ────────────────────────────────────────────────────


def test_the_released_tool_entries_are_unchanged():
    for name, version in RELEASED.items():
        spec = load_generator(name)
        assert spec.generator_version == version, name
        assert spec.raw["image"] == "vuln-analysis:pr218-501a448"
        assert "blueprint_patch" not in spec.raw


@pytest.mark.parametrize("name", sorted(BASES))
def test_a_pep503_entry_is_its_base_on_the_patched_image(name):
    spec, base = load_generator(name), load_generator(BASES[name])
    assert spec.enabled and spec.tool == "nat3"
    assert spec.raw["image"] == "vuln-analysis:pr218-501a448-pep503"
    differ = {"image", "generator_version", "metrics_suffix", "blueprint_patch", "provenance"}
    for k in set(spec.raw) | set(base.raw):
        if k not in differ:
            assert spec.raw.get(k) == base.raw.get(k), k
    for k, v in base.provenance.items():
        if k != "note":
            assert spec.provenance[k] == v, k
    assert "pep503" in spec.provenance["blueprint_patch"]
    assert spec.raw["metrics_suffix"] == name
    # its own identity: the base's version + the fix, so its rows never mix with the base's
    assert "PEP 503 name fix (vexds patch sha256:" + spec.raw["blueprint_patch"]["sha256"][:8] \
        in spec.generator_version
    assert spec.generator_version.replace(
        " + pre-triage PEP 503 name fix (vexds patch sha256:f8359a70)", "") == base.generator_version


def test_every_generator_version_is_distinct():
    versions = [s.generator_version for s in load_registry().values()]
    pep = [v for v in versions if "PEP 503 name fix" in v]   # not the *-pretriage2 ones
    assert len(pep) == 2 and len(set(pep)) == 2
    for v in pep:
        assert versions.count(v) == 1


@pytest.mark.parametrize("name", sorted(BASES))
def test_the_entry_pins_the_committed_patch(name):
    patch = load_generator(name).raw["blueprint_patch"]
    assert REPO_ROOT / patch["file"] == PATCH
    assert hashlib.sha256(PATCH.read_bytes()).hexdigest() == patch["sha256"]


# ── preflight: the image must carry the patch ───────────────────────────────


def _fake_labels(commit: str, patch: str):
    def run(argv, **kw):
        if argv[:3] == ["docker", "image", "inspect"]:
            out = patch if nat3.PATCH_LABEL in argv[4] else commit
            return SimpleNamespace(returncode=0, stdout=out + "\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="true\n", stderr="")   # containers up
    return run


COMMIT = "501a448952525bceb01e36e71c162196b3261903"
SHA = "f8359a705b64aa535db8e58029fc6f7eca61c4d7f2718997f8fad4eaebeac9a0"


@pytest.mark.parametrize("patch_label,ok", [(SHA, True), ("<no value>", False), ("0" * 64, False)])
def test_preflight_wants_the_image_built_with_the_patch(tmp_path, monkeypatch, patch_label, ok):
    (tmp_path / "vexds.db").touch()
    monkeypatch.setattr(nat3.subprocess, "run", _fake_labels(COMMIT, patch_label))
    r = Nat3Runner(load_generator("nat3-cisa-gemma4-26b-a4b-searxng-pep503"), tmp_path, run_id="x")
    if ok:
        r.preflight()
    else:
        with pytest.raises(SystemExit, match="rebuild it with configs/nat/pep503/"):
            r.preflight()


def test_preflight_refuses_a_changed_patch_file(tmp_path, monkeypatch):
    (tmp_path / "vexds.db").touch()
    monkeypatch.setattr(nat3.subprocess, "run", _fake_labels(COMMIT, SHA))
    spec = load_generator("nat3-cisa-gemma4-26b-a4b-pep503")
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
    Nat3Runner(load_generator("nat3-cisa-gemma4-26b-a4b"), tmp_path, run_id="x").preflight()
    assert not any(nat3.PATCH_LABEL in " ".join(a) for a in calls)


def test_a_scored_row_records_the_patch(tmp_path, monkeypatch):
    import json
    r = Nat3Runner(load_generator("nat3-cisa-gemma4-26b-a4b-pep503"), tmp_path, run_id="x")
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
