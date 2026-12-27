"""A witness the harvester guessed is a draft: valid seed, listed as unverified."""
import shutil

import yaml

from vexds.harvest import emit_v2
from vexds.paths import REPO_ROOT

PLY = REPO_ROOT / "tests" / "fixtures" / "seeds_v2" / "ply-cve-2025-56005"


def _verif(tmp_path, edit):
    d = tmp_path / "s"
    shutil.copytree(PLY, d)
    v = yaml.safe_load((d / "verification.yaml").read_text())
    edit(v)
    (d / "verification.yaml").write_text(yaml.safe_dump(v, sort_keys=False))
    return emit_v2.check(d)


def test_a_guessed_witness_is_a_listed_draft(tmp_path):
    # 7 of the 190 seeds harvested 12-17 were invalid: the harvester listed a
    # guessed witness as unverified and the schema refused the listing.
    def guessed(v, by, listed):
        v["provenance"]["v_dyn.witness"] = {"by": by, "source": "filesystem, GUESSED (check it)"}
        if listed:
            v["unverified"] = list(v.get("unverified") or []) + ["v_dyn.witness"]
    ok = _verif(tmp_path / "a", lambda v: guessed(v, "auto", True))
    assert ok["valid"] and not ok["buildable"], ok["errors"]
    bad = _verif(tmp_path / "b", lambda v: guessed(v, "auto", False))
    assert not bad["valid"] and "drafted (by: auto)" in " ".join(bad["errors"])
    bad = _verif(tmp_path / "c", lambda v: guessed(v, "derived", True))
    assert not bad["valid"] and "not a draft" in " ".join(bad["errors"])

