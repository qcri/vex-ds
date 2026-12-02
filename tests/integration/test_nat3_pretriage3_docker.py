"""The six pre-triage and tool fixes (configs/nat/pretriage3/), for real, in the images.

One script runs the blueprint's own code on a small rootfs in the released image
(vuln-analysis:pr218-501a448) and in the patched one (-pretriage3), once per fix:
  1. PEP 503 names: verify_package finds Flask_Reuploaded-1.4.0.dist-info for flask-reuploaded;
  2. reverse dependencies: _compute_reverse_dependencies lists med-pipeline for monai;
  3. container paths: list_directory on "srv", "/srv/app" and the rootfs-relative
     site-packages path, and resolve_within_filesystem_root never leaves the root;
  4. package hint: run_pre_triage finds terminal-controller when the report says
     terminal-controller-mcp and the input's package_hint says terminal-controller;
  5. list_python_packages on the site-packages dir itself;
  6. no NOT APPLICABLE early exit when only the report's fixed version says "patched".
Skipped when an image is not built (src/vexds/evaluate/generators/nat3/README.md).
"""

from __future__ import annotations

import json
import subprocess

import pytest

RELEASED = "vuln-analysis:pr218-501a448"
PRETRIAGE3 = "vuln-analysis:pr218-501a448-pretriage3"
SP = "usr/local/lib/python3.12/site-packages"

#: dist-info dir -> (Name, Version, Requires-Dist lines)
TREE = {
    "Flask_Reuploaded-1.4.0.dist-info": ("Flask-Reuploaded", "1.4.0", []),
    "monai-1.4.0.dist-info": ("monai", "1.4.0", []),
    "med_pipeline-0.3.1.dist-info": ("med-pipeline", "0.3.1", ["MONAI (>=1.3)"]),
    "terminal_controller-0.1.0.dist-info": ("terminal-controller", "0.1.0", []),
    "owlmixin-1.2.0.dist-info": ("owlmixin", "1.2.0", []),
}

SCRIPT = r'''
import asyncio, json, tempfile
from pathlib import Path
from vuln_analysis.data_models.exploitability_analyzer import ExploitabilityAnalyzerInput
from vuln_analysis.tools import filesystem_tools as ft
from vuln_analysis.tools.package_tools import ListPythonPackagesConfig, list_python_packages_tool
from vuln_analysis.utils import pre_triage as pt

ROOT, SP = "/fs", "usr/local/lib/python3.12/site-packages"
out = {}
layout = pt.discover_filesystem_layout(ROOT)


def verify(name):
    names, eco = pt.resolve_package_names(name, None)
    return names, pt.verify_package(ROOT, names, eco, layout, None)


out["1_pep503_found"] = verify("flask-reuploaded")[1].found
names, pkg = verify("monai")
out["2_reverse_deps"] = pt._compute_reverse_dependencies(ROOT, pkg, names)

ft.configure_allowed_paths([ROOT], filesystem_root=ROOT)
tk = ft.FilesystemToolkit()
out["3_paths_ok"] = {p: not tk.list_directory(p).startswith("Error")
                     for p in ("srv", "/srv/app", SP, "/" + SP)}
escapes = {}
for p in ("../etc", "/../etc", "srv/../../etc"):
    try:
        escapes[p] = str(ft.resolve_within_filesystem_root(p))
    except (ValueError, RuntimeError):
        escapes[p] = "refused"
out["3_escapes"] = escapes


async def list_python(path):
    gen = list_python_packages_tool.__wrapped__(ListPythonPackagesConfig(), object())
    info = await anext(gen)
    await gen.aclose()
    return await info.single_fn(path)

out["5_listing"] = "monai==1.4.0" in asyncio.run(list_python(ROOT + "/" + SP))

tmp = Path(tempfile.mkdtemp())
(tmp / "c.md").write_text(
    "| Field | Value |\n|---|---|\n| **Image Name** | app |\n| **Image Tag** | latest |\n"
    "| **Container Type** | Runtime |\n| **Primary Language** | Python |\n| **Base OS** | Debian 12 |\n")


def pre_triage(package, vulnerable, fixed, hint=None):
    (tmp / "v.md").write_text(
        "| Field | Value |\n|---|---|\n| **CVE ID** | CVE-2000-0001 |\n"
        f"| **Affected Package** | {package} |\n| **Vulnerable Versions** | {vulnerable} |\n"
        f"| **Fixed In** | {fixed} |\n")
    kw = {"package_hint": hint} if hint else {}
    return pt.run_pre_triage(ExploitabilityAnalyzerInput(
        vulnerability_report_path=str(tmp / "v.md"), container_report_path=str(tmp / "c.md"),
        filesystem_path=ROOT, **kw))

out["4_hint_found"] = pre_triage("terminal-controller-mcp", "< 0.2.0", "0.2.0",
                                 hint="terminal-controller").package_verification.found
r = pre_triage("owlmixin", "< 0.1.1", "0.1.1")
out["6_early_exit"] = [r.package_verification.found, r.early_exit, r.early_exit_verdict]
print("RESULT " + json.dumps(out))
'''

WANT = {
    RELEASED: {
        "1_pep503_found": False,
        "2_reverse_deps": [],
        "3_paths_ok": {"srv": False, "/srv/app": False, SP: False, "/" + SP: False},
        "3_escapes": {"../etc": "refused", "/../etc": "refused", "srv/../../etc": "refused"},
        "4_hint_found": False,
        "5_listing": False,
        "6_early_exit": [True, True, "NOT APPLICABLE"],
    },
    PRETRIAGE3: {
        "1_pep503_found": True,
        "2_reverse_deps": ["med-pipeline==0.3.1"],
        "3_paths_ok": {"srv": True, "/srv/app": True, SP: True, "/" + SP: True},
        "3_escapes": {"../etc": "refused", "/../etc": "refused", "srv/../../etc": "refused"},
        "4_hint_found": True,
        "5_listing": True,
        "6_early_exit": [True, False, None],
    },
}


def _have(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True).returncode == 0


@pytest.fixture
def rootfs(tmp_path):
    for dist_info, (name, version, requires) in TREE.items():
        d = tmp_path / SP / dist_info
        d.mkdir(parents=True)
        lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
        lines += [f"Requires-Dist: {r}" for r in requires]
        (d / "METADATA").write_text("\n".join(lines) + "\n")
    (tmp_path / "srv" / "app").mkdir(parents=True)
    (tmp_path / "srv" / "app" / "main.py").write_text("import monai\n")
    return tmp_path


@pytest.mark.slow
@pytest.mark.parametrize("image", [RELEASED, PRETRIAGE3])
def test_each_fix_in_the_released_and_the_pretriage3_image(rootfs, image):
    if not _have(image):
        pytest.skip(f"{image} not built (nat3 README)")
    cp = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{rootfs}:/fs:ro",
                         "--entrypoint", "python", image, "-c", SCRIPT],
                        capture_output=True, text=True, timeout=300)
    lines = [x for x in cp.stdout.splitlines() if x.startswith("RESULT ")]
    assert lines, cp.stderr[-2000:]
    assert json.loads(lines[0][len("RESULT "):]) == WANT[image]
