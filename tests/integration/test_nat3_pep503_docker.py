"""The pre-triage PEP 503 name fix, for real, in the blueprint images.

The blueprint's own `verify_package` runs on a small site-packages tree, in the released
image (vuln-analysis:pr218-501a448: a hyphenated package is never found) and in the
patched one (vuln-analysis:pr218-501a448-pep503: found, with its version). Skipped when an
image is not built (src/vexds/evaluate/generators/nat3/README.md).
"""

from __future__ import annotations

import json
import subprocess

import pytest

RELEASED, PATCHED = "vuln-analysis:pr218-501a448", "vuln-analysis:pr218-501a448-pep503"

#: (name in the CVE report, dist-info dir as installed, METADATA Name)
TREE = [("flask-reuploaded", "Flask_Reuploaded-1.4.0.dist-info", "Flask-Reuploaded"),
        ("utcp-cli", "utcp_cli-1.0.1.dist-info", "utcp-cli"),
        ("PyYAML", "PyYAML-5.3.1.dist-info", "PyYAML"),
        ("requests", "requests-2.31.0.dist-info", "requests")]

SCRIPT = """
import json, sys
from vuln_analysis.utils.pre_triage import (
    discover_filesystem_layout, resolve_package_names, verify_package)
out = {}
for name in json.loads(sys.argv[1]):
    layout = discover_filesystem_layout("/fs")
    names, eco = resolve_package_names(name, None)
    r = verify_package("/fs", names, eco, layout, None)
    out[name] = [r.found, [i.version for i in r.installations]]
print("RESULT " + json.dumps(out))
"""


def _have(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True).returncode == 0


def _lookup(image: str, root, names: list[str]) -> dict:
    cp = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{root}:/fs:ro",
                         "--entrypoint", "python", image, "-c", SCRIPT, json.dumps(names)],
                        capture_output=True, text=True, timeout=300)
    line, = [x for x in cp.stdout.splitlines() if x.startswith("RESULT ")]
    return json.loads(line[len("RESULT "):])


@pytest.fixture
def site_packages(tmp_path):
    sp = tmp_path / "usr" / "local" / "lib" / "python3.12" / "site-packages"
    for _name, dist_info, meta_name in TREE:
        d = sp / dist_info
        d.mkdir(parents=True)
        version = dist_info[: -len(".dist-info")].rsplit("-", 1)[1]
        (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {meta_name}\n"
                                    f"Version: {version}\n")
    return tmp_path


@pytest.mark.slow
@pytest.mark.parametrize("image,hyphen_found", [(RELEASED, False), (PATCHED, True)])
def test_pre_triage_finds_a_hyphenated_package_only_when_patched(site_packages, image,
                                                                 hyphen_found):
    if not _have(image):
        pytest.skip(f"{image} not built (nat3 README)")
    got = _lookup(image, site_packages, [n for n, _, _ in TREE] + ["absent-pkg"])
    assert got["flask-reuploaded"][0] is hyphen_found
    assert got["utcp-cli"][0] is hyphen_found
    assert got["PyYAML"][0] is hyphen_found               # case: PyYAML-*.dist-info vs "pyyaml"
    assert got["requests"] == [True, ["2.31.0"]]          # already found before the fix
    assert got["absent-pkg"] == [False, []]               # CNP: still not found
    if hyphen_found:
        assert got["flask-reuploaded"][1] == ["1.4.0"] and got["utcp-cli"][1] == ["1.0.1"]
