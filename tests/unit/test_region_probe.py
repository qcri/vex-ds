"""The watched-directory probe and the effect line the synth prompt reads.

Decisions 5, 8, 9 and 12 of wiki/decisions/2026-09-30-synth-targets.md: the
filesystem witness is a dedicated directory V_dyn empties before each run,
`fs_marker` is kept as a recorded-only probe beside it, and each effect probe
carries the one `effect:` line the prompt uses -- naming the effect's target,
never a file name and never how the check works.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from vexds.spec.models import Seed, load_seed, seed_paths
from vexds.verify.probes import (
    ROLE_DECIDES_BOTH,
    ROLE_RECORDED,
    DirNewFileProbe,
    effect_for,
    load_catalogue,
    probes_for,
)

REPO = Path(__file__).resolve().parents[2]
SEED_DIRS = [
    REPO / "datasets" / "paper10-direct" / "spec" / "seeds",
    REPO / "datasets" / "paper10" / "spec" / "seeds",
    REPO / "tests" / "fixtures" / "seeds",
]


def _seeds():
    for d in SEED_DIRS:
        for f in seed_paths(d):
            yield f, load_seed(f)


def _probe(tmp_path: Path) -> DirNewFileProbe:
    return DirNewFileProbe("fs_region", "witness", role=ROLE_DECIDES_BOTH,
                           params={"watch_dir": str(tmp_path / "watch")})


# --------------------------------------------------------------------------
# The probe
# --------------------------------------------------------------------------


def test_prepare_creates_the_directory_empty(tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    (watch / "stale").write_text("left over from an earlier program")
    p = _probe(tmp_path)
    p.prepare(None)
    assert watch.is_dir() and list(watch.iterdir()) == []


def test_a_new_file_triggers_and_is_recorded(tmp_path):
    p = _probe(tmp_path)
    p.prepare(None)
    (tmp_path / "watch" / "anything.txt").write_text("hello")
    r = p.check(None)
    assert r.triggered and r.measured
    assert r.evidence["files"] == ["anything.txt"]
    assert r.evidence["n_files"] == 1 and r.evidence["content"] == "hello"


def test_a_file_in_a_subdirectory_counts(tmp_path):
    p = _probe(tmp_path)
    p.prepare(None)
    (tmp_path / "watch" / "sub").mkdir()
    (tmp_path / "watch" / "sub" / "f").write_text("")
    assert p.check(None).triggered


def test_an_empty_directory_does_not_trigger(tmp_path):
    # The stated effect is a FILE in the watched region. A bare directory (a
    # live-run builder reached for os.makedirs) is not the effect and must not
    # admit; the builder is steered to a file-creating payload instead (the
    # no-spawn rule is client-only now, wiki decision 19).
    p = _probe(tmp_path)
    p.prepare(None)
    (tmp_path / "watch" / "only_a_dir").mkdir()
    r = p.check(None)
    assert not r.triggered and r.measured


def test_check_leaves_the_directory_empty_for_the_next_program(tmp_path):
    p = _probe(tmp_path)
    p.prepare(None)
    (tmp_path / "watch" / "f").write_text("x")
    p.check(None)
    assert list((tmp_path / "watch").iterdir()) == []


def test_a_directory_that_cannot_be_created_is_unmeasured(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("a file where the directory's parent should be")
    p = DirNewFileProbe("fs_region", "witness", role=ROLE_DECIDES_BOTH,
                        params={"watch_dir": str(blocker / "watch")})
    p.prepare(None)
    r = p.check(None)
    assert not r.triggered and not r.measured


def test_check_without_prepare_is_unmeasured(tmp_path):
    assert not _probe(tmp_path).check(None).measured


# --------------------------------------------------------------------------
# Selection
# --------------------------------------------------------------------------


def test_filesystem_seeds_require_the_region_and_fs_marker_is_retired():
    """P5 of the alignment review: fs_marker read the seed's old named file,
    which new PoCs are never told about, so it carried no information."""
    seen = 0
    for path, seed in _seeds():
        if seed.verification.v_dyn.witness != "filesystem":
            continue
        roles = {p.name: p.role for p in probes_for(seed)}
        assert roles.get("fs_region") == ROLE_DECIDES_BOTH, path.name
        assert "fs_marker" not in roles, path.name
        seen += 1
    assert seen >= 18
    assert "fs_marker" not in load_catalogue()["probes"]


def test_every_seed_has_only_its_own_witness():
    """An SSRF or file-read seed gets no filesystem witness beside its own, and the
    other way round (no committed seed is SSRF since pyjwt moved to file_read, #98)."""
    cat = load_catalogue()
    for path, seed in _seeds():
        names = [p.name for p in probes_for(seed)]
        witnesses = [n for n in names if cat["probes"][n]["family"] == "witness"]
        assert witnesses == [cat["witness_probes"][seed.verification.v_dyn.witness]], path.name
        assert "fs_marker" not in names, path.name


# --------------------------------------------------------------------------
# The effect line
# --------------------------------------------------------------------------


def test_every_witness_probe_declares_an_effect():
    cat = load_catalogue()
    for witness, name in cat["witness_probes"].items():
        assert cat["probes"][name].get("effect"), f"{name} ({witness}) has no effect line"


def test_every_seed_gets_a_filled_effect_line():
    for path, seed in _seeds():
        line = effect_for(seed)
        assert line and "{" not in line and "}" not in line, (path.name, line)


def test_the_effect_line_names_the_target():
    for path, seed in _seeds():
        line = effect_for(seed)
        spec = seed.verification.v_dyn
        if spec.witness == "filesystem":
            assert "/tmp/vexds_watch/" in line, path.name
        elif spec.witness == "file_read":
            assert load_catalogue()["probes"]["file_read_canary"]["params"]["path"] in line, path.name
        else:
            port = load_catalogue()["probes"]["ssrf_canary_hit"]["params"]["port"]
            assert f"127.0.0.1:{port}" in line, path.name


def test_the_effect_line_never_names_the_old_marker():
    """Decision 8: the prompt names the effect's target, never the check. The
    old per-seed marker path is exactly what the PoC must not be told."""
    marker = load_catalogue()["probes"]["ssrf_canary_hit"]["params"]["marker_path"]
    for path, seed in _seeds():
        line = effect_for(seed)
        assert marker not in line and "vexds_pwned" not in line, path.name
