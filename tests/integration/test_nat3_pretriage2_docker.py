"""The pre-triage reverse-dependency fix (configs/nat/pretriage2/), for real, in the images.

The blueprint's own `verify_package` + `_compute_reverse_dependencies` run on a small
site-packages tree where M's METADATA says `Requires-Dist: <L>`, in the released image
(vuln-analysis:pr218-501a448), the PEP 503 one (-pep503) and the combined one (-pretriage2).
At 501a448 the scan looks in the parent of site-packages (dirname twice of the dist-info
dir) and always returns []; patched, it lists M. Skipped when an image is not built
(src/vexds/evaluate/generators/nat3/README.md).
"""

from __future__ import annotations

import json
import subprocess

import pytest

RELEASED = "vuln-analysis:pr218-501a448"
PEP503 = "vuln-analysis:pr218-501a448-pep503"
PRETRIAGE2 = "vuln-analysis:pr218-501a448-pretriage2"

#: dist-info dir -> METADATA (Name, Version, Requires-Dist lines)
TREE = {
    "monai-1.4.0.dist-info": ("monai", "1.4.0", ["numpy>=1.24"]),
    "Flask_Reuploaded-1.4.0.dist-info": ("Flask-Reuploaded", "1.4.0", ["Flask>=1.0.4"]),
    # M: the app's way in to L (transitive samples)
    "med_pipeline-0.3.1.dist-info": ("med-pipeline", "0.3.1", ["MONAI (>=1.3)", "numpy"]),
    "upload_kit-2.0.0.dist-info": ("upload-kit", "2.0.0", ["flask_reuploaded>=1.4"]),
    # not reverse dependencies: a prefix-only name, an extras-only requirement
    "monai_extras-0.1.dist-info": ("monai-extras", "0.1", ["monai-weights"]),
    "viewer-1.0.dist-info": ("viewer", "1.0", ['monai ; extra == "medical"']),
    "numpy-1.26.4.dist-info": ("numpy", "1.26.4", []),
}

SCRIPT = """
import json, sys
from vuln_analysis.utils.pre_triage import (
    _compute_reverse_dependencies, discover_filesystem_layout, resolve_package_names,
    verify_package)
out = {}
for name in json.loads(sys.argv[1]):
    layout = discover_filesystem_layout("/fs")
    names, eco = resolve_package_names(name, None)
    r = verify_package("/fs", names, eco, layout, None)
    out[name] = [r.found, _compute_reverse_dependencies("/fs", r, names)]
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
    for dist_info, (name, version, requires) in TREE.items():
        d = sp / dist_info
        d.mkdir(parents=True)
        lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
        lines += [f"Requires-Dist: {r}" for r in requires]
        (d / "METADATA").write_text("\n".join(lines) + "\n")
    return tmp_path


@pytest.mark.slow
@pytest.mark.parametrize("image,want", [
    # 501a448: monai found but no reverse deps; flask-reuploaded not even found
    (RELEASED, {"monai": [True, []], "flask-reuploaded": [False, []]}),
    # PEP 503 fix alone: flask-reuploaded found, reverse deps still []
    (PEP503, {"monai": [True, []], "flask-reuploaded": [True, []]}),
    # both fixes: M listed (case and "-"/"_" normalised), not the prefix or extras-only ones
    (PRETRIAGE2, {"monai": [True, ["med-pipeline==0.3.1"]],
                  "flask-reuploaded": [True, ["upload-kit==2.0.0"]]}),
])
def test_reverse_dependencies_list_m_only_in_the_pretriage2_image(site_packages, image, want):
    if not _have(image):
        pytest.skip(f"{image} not built (nat3 README)")
    assert _lookup(image, site_packages, sorted(want)) == want
