"""The combined pre-triage patch (configs/nat/pretriage2/) and its `*-pretriage2` entries.

One patch on 501a448 carries two fixes to src/vuln_analysis/utils/pre_triage.py:
1. the PEP 503 name fix, the same hunks as configs/nat/pep503/;
2. `_compute_reverse_dependencies` took `dirname(dirname(location))` where `location` is the
   dist-info dir, so it listed `python3.X/` and always returned []; patched, it lists the
   dist-info dir's parent (site-packages) and matches `Requires-Dist` on the exact
   normalised name, skipping extras-only lines.
The regexes and lines under test are taken from the patch file itself, so these tests check
the code that goes into the image. The -pep503 entries and their image stay as they are.

Pure Python: no image is built (tests/integration/test_nat3_pretriage2_docker.py runs the
blueprint's own code in the three images).
"""

from __future__ import annotations

import hashlib
import os
import re
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.nat3 import runner as nat3
from vexds.evaluate.generators.nat3.runner import Nat3Runner
from vexds.evaluate.generators.registry import load_generator, load_registry
from vexds.paths import REPO_ROOT

DIR = REPO_ROOT / "configs" / "nat" / "pretriage2"
PATCH = DIR / "pre-triage-fixes.patch"
PEP503_PATCH = REPO_ROOT / "configs" / "nat" / "pep503" / "pre-triage-pep503.patch"
SHA = "fe7b91eba2269dd8a24fd1f12dfda87f1e3b7fd006a0a774943fa143f3f2c17b"
IMAGE = "vuln-analysis:pr218-501a448-pretriage2"
#: new entry -> the -pep503 entry it extends (same settings, one more fix)
BASES = {"nat3-cisa-gemma4-26b-a4b-pretriage2": "nat3-cisa-gemma4-26b-a4b-pep503",
         "nat3-cisa-gemma4-26b-a4b-searxng-pretriage2": "nat3-cisa-gemma4-26b-a4b-searxng-pep503"}
#: The -pep503 entries' identities, as their stored rows (run tag cisa-pep503-1) carry them.
PEP503 = {
    "nat3-cisa-gemma4-26b-a4b-pep503": "vuln-analysis develop@501a448 (PR #218, CISA "
        "vocabulary) + pre-triage PEP 503 name fix (vexds patch sha256:f8359a70) / nvidia-nat "
        "1.8.0 / no web search / gemma-4-26b-a4b-it-fp8",
    "nat3-cisa-gemma4-26b-a4b-searxng-pep503": "vuln-analysis develop@501a448 (PR #218, CISA "
        "vocabulary) + pre-triage PEP 503 name fix (vexds patch sha256:f8359a70) / nvidia-nat "
        "1.8.0 / web search: SearXNG 2026.11.9-57ff753ad via vexds tavily_shim v1 (40 searches "
        "+ 40 extracts per sample) / gemma-4-26b-a4b-it-fp8",
}


def _hunks(path) -> list[str]:
    """The patch's hunk bodies (from each "@@" line to the next), header lines dropped."""
    text = path.read_text()
    return [h.split("\n", 1)[1] for h in re.split(r"^@@[^\n]*@@", text, flags=re.MULTILINE)[1:]]


def _new_side(hunk: str) -> str:
    """The patched text of one hunk: context and added lines."""
    return "\n".join(line[1:] for line in hunk.splitlines() if line[:1] in (" ", "+"))


def _patched_ns() -> dict:
    """`_normalize_dist_name`, `_REQUIRES_DIST_NAME_RE` and `_EXTRA_MARKER_RE` as patched."""
    new = "\n".join(_new_side(h) for h in _hunks(PATCH))
    ns = {"re": re}
    m = re.search(r"^def _normalize_dist_name\(.*?(?=^\n)", new, re.MULTILINE | re.DOTALL)
    exec(m.group(0), ns)                                  # noqa: S102 (our own patch file)
    m = re.search(r"^_REQUIRES_DIST_NAME_RE = .*?^_EXTRA_MARKER_RE = [^\n]*", new,
                  re.MULTILINE | re.DOTALL)
    exec(m.group(0), ns)                                  # noqa: S102
    return ns


NS = _patched_ns()


def reverse_dependency(metadata: str, search_names: list[str]) -> bool:
    """The patched match: does this METADATA require one of `search_names`?"""
    norm = NS["_normalize_dist_name"]
    wanted = {norm(n) for n in search_names if n}
    return any(norm(name) in wanted and not NS["_EXTRA_MARKER_RE"].search(rest)
               for name, rest in NS["_REQUIRES_DIST_NAME_RE"].findall(metadata))


# ── the patch ───────────────────────────────────────────────────────────────


def test_the_patch_is_the_pep503_fix_plus_the_reverse_dependency_fix():
    text = PATCH.read_text()
    assert re.findall(r"^diff --git a/(\S+)", text, re.MULTILINE) == [
        "src/vuln_analysis/utils/pre_triage.py"]
    assert re.search(r"^index 36f799a\.\.", text, re.MULTILINE)     # 501a448's pre_triage.py
    # the PEP 503 hunks, unchanged
    assert _hunks(PATCH)[:2] == _hunks(PEP503_PATCH)
    removed = [line for line in text.splitlines()
               if line.startswith("-") and not line.startswith("---")]
    assert removed == [
        '-            for dist_info in sp.glob(f"{name}*.dist-info"):',
        '-    normalized_found = found.lower().replace("-", "_").replace(".", "_")',
        '-        normalized_sn = sn.lower().replace("-", "_").replace(".", "_")',
        '-    r"^Requires-Dist:\\s*([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)",',
        '-    site_packages_rel = os.path.dirname(os.path.dirname(primary.location))',
        '-        matched = False',
        '-        for dep_name_tuple in dep_names:',
        '-            dep_name = dep_name_tuple[0] if isinstance(dep_name_tuple, tuple) else dep_name_tuple',
        '-            if _names_match(dep_name, search_names):',
        '-                matched = True',
        '-                break']


def test_the_reverse_dependency_scan_lists_site_packages_not_its_parent():
    """`location` is the dist-info dir (pre_triage.py:757); 501a448 took dirname twice."""
    loc = "usr/local/lib/python3.11/site-packages/monai-1.4.0.dist-info"
    primary = SimpleNamespace(location=loc)
    old = os.path.dirname(os.path.dirname(primary.location))
    assert old == "usr/local/lib/python3.11"                     # 501a448: no dist-info here
    line, = [x[1:].strip() for x in PATCH.read_text().splitlines()
             if x.startswith("+") and "site_packages_rel =" in x]
    ns = {"os": os, "primary": primary}
    exec(line, ns)                                                # noqa: S102
    assert ns["site_packages_rel"] == "usr/local/lib/python3.11/site-packages"


@pytest.mark.parametrize("metadata,names,want", [
    ("Name: med-pipeline\nRequires-Dist: monai>=1.3\n", ["monai"], True),
    ("Requires-Dist: MONAI (>=1.3)\n", ["monai"], True),                     # case
    ("Requires-Dist: flask_reuploaded>=1.4\n", ["flask-reuploaded"], True),  # _ vs -
    ("Requires-Dist: Flask-Reuploaded\n", ["flask-reuploaded"], True),
    ("Requires-Dist: zope.interface\n", ["zope-interface"], True),           # . vs -
    ("Requires-Dist: requests[socks]>=2\n", ["requests"], True),             # extras of L
    ('Requires-Dist: pyyaml ; python_version >= "3.8"\n', ["pyyaml"], True),  # a non-extra marker
    ("Requires-Dist: numpy\nRequires-Dist: pyyaml\n", ["pyyaml"], True),      # not the first line
    ("Requires-Dist: pyarrow-hotfix\n", ["pyarrow"], False),                 # prefix only
    ('Requires-Dist: pyarrow<3 ; extra == "all"\n', ["pyarrow"], False),     # extras-only
    ("Requires-Dist: numpy\n", ["monai"], False),
    ("Name: monai\nVersion: 1.4.0\n", ["monai"], False),
])
def test_requires_dist_is_matched_on_the_exact_normalised_name(metadata, names, want):
    assert reverse_dependency(metadata, names) is want


# ── the image and the registry entries ──────────────────────────────────────


def test_the_dockerfile_applies_the_patch_on_the_released_image():
    df = (DIR / "Dockerfile").read_text()
    assert f"ARG BASE={load_generator('nat3-cisa-gemma4-26b-a4b').raw['image']}" in df
    assert "git apply" in df and PATCH.name in df


def test_the_pep503_entries_are_unchanged():
    for name, version in PEP503.items():
        spec = load_generator(name)
        assert spec.generator_version == version, name
        assert spec.raw["image"] == "vuln-analysis:pr218-501a448-pep503"
        assert spec.raw["blueprint_patch"]["file"] == "configs/nat/pep503/pre-triage-pep503.patch"


@pytest.mark.parametrize("name", sorted(BASES))
def test_a_pretriage2_entry_is_its_pep503_entry_on_the_new_image(name):
    spec, base = load_generator(name), load_generator(BASES[name])
    assert spec.enabled and spec.tool == "nat3"
    assert spec.raw["image"] == IMAGE
    differ = {"image", "generator_version", "metrics_suffix", "blueprint_patch", "provenance"}
    for k in set(spec.raw) | set(base.raw):
        if k not in differ:
            assert spec.raw.get(k) == base.raw.get(k), k
    for k, v in base.provenance.items():
        if k not in ("note", "blueprint_patch"):
            assert spec.provenance[k] == v, k
    assert "pretriage2" in spec.provenance["blueprint_patch"]
    assert spec.raw["metrics_suffix"] == name
    fix = " + pre-triage fixes: PEP 503 names, reverse dependencies (vexds patch sha256:fe7b91eb)"
    assert SHA.startswith(spec.generator_version.split("sha256:")[1][:8])
    assert spec.generator_version.replace(fix, " + pre-triage PEP 503 name fix (vexds patch "
                                          "sha256:f8359a70)") == base.generator_version


def test_every_generator_version_is_distinct():
    versions = [s.generator_version for s in load_registry().values()]
    for name in list(BASES) + list(BASES.values()):
        assert versions.count(load_generator(name).generator_version) == 1, name


@pytest.mark.parametrize("name", sorted(BASES))
def test_the_entry_pins_the_committed_patch(name):
    patch = load_generator(name).raw["blueprint_patch"]
    assert REPO_ROOT / patch["file"] == PATCH
    assert hashlib.sha256(PATCH.read_bytes()).hexdigest() == patch["sha256"] == SHA


def _fake_labels(patch: str):
    def run(argv, **kw):
        if argv[:3] == ["docker", "image", "inspect"]:
            out = patch if nat3.PATCH_LABEL in argv[4] else "501a448952525bceb01e36e71c162196b3261903"
            return SimpleNamespace(returncode=0, stdout=out + "\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="true\n", stderr="")   # containers up
    return run


@pytest.mark.parametrize("patch_label,ok", [
    (SHA, True),
    ("f8359a705b64aa535db8e58029fc6f7eca61c4d7f2718997f8fad4eaebeac9a0", False),  # -pep503 image
    ("<no value>", False)])
def test_preflight_wants_the_image_built_with_the_combined_patch(tmp_path, monkeypatch,
                                                                 patch_label, ok):
    (tmp_path / "vexds.db").touch()
    monkeypatch.setattr(nat3.subprocess, "run", _fake_labels(patch_label))
    r = Nat3Runner(load_generator("nat3-cisa-gemma4-26b-a4b-searxng-pretriage2"), tmp_path,
                   run_id="x")
    if ok:
        r.preflight()
    else:
        with pytest.raises(SystemExit, match="rebuild it with configs/nat/pretriage2/"):
            r.preflight()
