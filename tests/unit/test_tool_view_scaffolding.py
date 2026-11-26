"""A real app's own Dockerfile (in a subfolder of its code) is left out of the other tools'
view, as nat3's build_context leaves it out of NAT's image, instead of failing the leak scan
(6 real-world samples of rebuild-2026-11-22 were never run: "forbidden file: ats/Dockerfile")."""

from __future__ import annotations

import pytest

from tests.unit.test_other_vex_tools import _program
from vexds.evaluate.generators import staging


def test_an_apps_own_dockerfile_is_left_out_not_refused(tmp_path):
    ds, stage, sample = _program(tmp_path, transitive=False)
    (stage / "ats").mkdir()
    (stage / "ats" / "Dockerfile").write_text("FROM python:3.12\n")
    (stage / "ats" / "main.py").write_text("import yaml\n")
    view = staging.tool_view(sample, ds, stage, tmp_path / "v")
    assert (view / "ats" / "main.py").is_file()
    assert not (view / "ats" / "Dockerfile").exists()


def test_a_scan_still_refuses_a_forbidden_file_put_in_after_the_copy(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM x\n")
    assert staging.scan_view(tmp_path, []) == ["forbidden file: Dockerfile"]
