"""The effect channels (collector ② of V_dyn, src/vexds/verify/chain/effects.py) and the
effect line the PoC prompt reads.

Decisions 5, 8, 9 and 12 of wiki/decisions/2026-09-30-synth-targets.md: the filesystem
witness is a dedicated directory V_dyn empties before each run, and each witness has one
effect line naming the effect's target, never a file name and never how it is checked.
Each event carries the time it occurred (decision 2026-12-21-vdyn-chain-observations).
"""

from __future__ import annotations

import os
import time
import urllib.request
from pathlib import Path

import pytest

from vexds.spec.models import load_seed, seed_paths
from vexds.verify.chain import effects as E
from vexds.verify.chain.record import EffectEvent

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


# ---- the watched directory --------------------------------------------------------

def test_prepare_creates_the_directory_empty(tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    (watch / "stale").write_text("left over from an earlier program")
    w = E.WatchedDir(str(watch))
    w.prepare()
    try:
        assert watch.is_dir() and list(watch.iterdir()) == []
    finally:
        w.stop()


def test_a_new_file_is_an_event_at_the_time_it_was_written(tmp_path):
    w = E.WatchedDir(str(tmp_path / "watch"))
    w.prepare()
    t0 = time.time_ns()
    (tmp_path / "watch" / "anything.txt").write_text("hello")
    time.sleep(0.05)
    w.stop()
    (ev,) = w.events(None)
    assert ev.channel == E.FS_REGION and ev.detail["file"] == "anything.txt"
    assert ev.detail["content"] == "hello" and ev.t >= t0
    assert list((tmp_path / "watch").iterdir()) == []          # emptied for the next run


def test_a_backdated_file_keeps_the_time_it_was_written(tmp_path):
    """An extraction (tarfile) or `touch -d` sets st_mtime in the past: the watcher's time
    (or ctime, which cannot be backdated) is the event's, never the stamped mtime."""
    w = E.WatchedDir(str(tmp_path / "watch"))
    w.prepare()
    t0 = time.time_ns()
    f = tmp_path / "watch" / "old.txt"
    f.write_text("x")
    os.utime(f, (0, 0))
    time.sleep(0.05)
    w.stop()
    (ev,) = w.events(None)
    assert ev.t >= t0 - 10_000_000


def test_a_file_that_cannot_be_read_back_is_still_an_event(tmp_path, monkeypatch):
    """Copilot review (#189): a file the reader cannot open (mode 000, as root it still
    could, hence the stub) was dropped, so no effect was reported. It is still a file P
    created: the event stays, only its content preview is empty."""
    w = E.WatchedDir(str(tmp_path / "watch"))
    w.prepare()
    f = tmp_path / "watch" / "locked"
    f.write_text("secret")
    f.chmod(0o000)
    real = Path.read_text

    def read_text(self, *a, **k):
        if self.name == "locked":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", read_text)
    time.sleep(0.05)
    w.stop()
    try:
        (ev,) = w.events(None)
    finally:
        if f.exists():
            f.chmod(0o600)
    assert ev.detail["file"] == "locked" and ev.detail["content"] == ""


def test_a_file_in_a_subdirectory_counts(tmp_path):
    w = E.WatchedDir(str(tmp_path / "watch"))
    w.prepare()
    (tmp_path / "watch" / "a" / "b").mkdir(parents=True)
    (tmp_path / "watch" / "a" / "b" / "deep").write_text("x")
    time.sleep(0.05)
    w.stop()
    events = {e.detail["file"]: e.detail["kind"] for e in w.events(None)}
    assert events == {"a": "dir", "a/b": "dir", "a/b/deep": "file"}


# ---- paths the scan alone missed (Catherine's #189 review, point 4) ----------------

def _watched(tmp_path):
    w = E.WatchedDir(str(tmp_path / "watch"))
    w.prepare()
    return w, tmp_path / "watch"


def _read(w):
    time.sleep(0.05)
    w.stop()
    return {e.detail["file"]: e for e in w.events(None)}


def test_a_new_empty_directory_is_an_event(tmp_path):
    w, watch = _watched(tmp_path)
    t0 = time.time_ns()
    (watch / "empty").mkdir()
    (ev,) = _read(w).values()
    assert (ev.detail["file"], ev.detail["kind"], ev.detail["content"]) == ("empty", "dir", "")
    assert ev.t >= t0 and ev.detail["time"] == "inotify"


def test_a_file_created_then_deleted_during_the_run_is_an_event(tmp_path):
    w, watch = _watched(tmp_path)
    t0 = time.time_ns()
    (watch / "brief.txt").write_text("x")
    time.sleep(0.05)
    (watch / "brief.txt").unlink()
    (ev,) = _read(w).values()
    assert (ev.detail["file"], ev.detail["kind"], ev.detail["content"]) == ("brief.txt", "gone", "")
    assert ev.t >= t0 and ev.detail["time"] == "inotify"


def test_a_file_in_a_subdirectory_made_unreadable_is_an_event(tmp_path):
    w, watch = _watched(tmp_path)
    (watch / "sub").mkdir()
    time.sleep(0.05)                                   # the watch on sub/ is set
    (watch / "sub" / "evil.txt").write_text("pwned")
    (watch / "sub").chmod(0o000)
    events = _read(w)
    assert set(events) == {"sub", "sub/evil.txt"}
    assert events["sub/evil.txt"].detail["kind"] == "file"
    assert list(watch.iterdir()) == []                 # emptied for the next run


def test_a_file_in_the_watched_directory_made_unreadable_by_p_is_an_event(tmp_path):
    w, watch = _watched(tmp_path)
    (watch / "evil.txt").write_text("pwned")
    watch.chmod(0o000)
    try:
        events = _read(w)
    finally:
        watch.chmod(0o777)
    assert set(events) == {"evil.txt"} and events["evil.txt"].detail["time"] == "inotify"
    w.prepare()                                        # the next run starts empty and readable
    try:
        assert w._ready and list(watch.iterdir()) == []
    finally:
        w.stop()


def test_a_reset_that_cannot_empty_the_directory_gives_no_reading(tmp_path, monkeypatch):
    watch = tmp_path / "watch"
    watch.mkdir()
    (watch / "stale").write_text("left over")
    monkeypatch.setattr(E.shutil, "rmtree", lambda *a, **k: None)
    w = E.WatchedDir(str(watch))
    w.prepare()
    w.stop()
    assert w.events(None) is None


def test_an_empty_directory_is_a_reading_with_no_event(tmp_path):
    w = E.WatchedDir(str(tmp_path / "watch"))
    w.prepare()
    w.stop()
    assert w.events(None) == []


def test_a_directory_that_cannot_be_created_gives_no_reading(tmp_path):
    (tmp_path / "file").write_text("x")
    w = E.WatchedDir(str(tmp_path / "file" / "watch"))
    w.prepare()
    w.stop()
    assert w.events(None) is None


# ---- the SSRF canary --------------------------------------------------------------

def _free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_a_request_to_the_canary_is_an_event_at_its_receive_time():
    c = E.SsrfCanary(_free_port())
    c.prepare()
    try:
        t0 = time.time_ns()
        urllib.request.urlopen(f"http://127.0.0.1:{c.port}/x?y=1", timeout=5).read()
    finally:
        c.stop()
    (ev,) = c.events(None)
    assert ev.channel == E.SSRF_CANARY and ev.t >= t0 and ev.detail == {"method": "GET", "path": "/x?y=1"}


def test_a_canary_that_could_not_bind_gives_no_reading():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        c = E.SsrfCanary(s.getsockname()[1])
        c.prepare()
        c.stop()
    assert c.events(None) is None


# ---- the file-read canary ---------------------------------------------------------

def test_the_read_canary_is_planted_readable_by_another_user(tmp_path):
    f = tmp_path / "read" / "secret.txt"
    c = E.ReadCanary(str(f))
    c.prepare()
    assert f.read_text().startswith("vexds-read-canary ") and (f.stat().st_mode & 0o004)


def test_a_read_from_inside_lib_is_the_event_the_apps_own_is_not(tmp_path):
    c = E.ReadCanary(str(tmp_path / "secret.txt"))
    c.prepare()
    chain = [{"ev": "audit", "t": 5, "event": "open", "args": "/x/secret.txt", "via_lib": False, "canary": True},
             {"ev": "audit", "t": 9, "event": "open", "args": "../secret.txt", "via_lib": True, "canary": True},
             {"ev": "audit", "t": 7, "event": "open", "args": "/lib/x.py", "via_lib": True}]
    assert c.events(chain) == [EffectEvent(E.FILE_READ_CANARY, 9, {"target": "../secret.txt"})]
    assert c.events(None) is None                     # no chain trace: no reading


# ---- per seed: the channel, the prompt's line, the PoC's limits --------------------

def test_every_seed_gets_its_witnesss_channel():
    kinds = {"filesystem": E.WatchedDir, "ssrf_canary": E.SsrfCanary, "file_read": E.ReadCanary}
    seen = 0
    for path, seed in _seeds():
        assert type(E.channel_for(seed)) is kinds[seed.verification.v_dyn.witness], path.name
        seen += 1
    assert seen >= 18


def test_the_effect_line_names_the_target_and_never_how_it_is_checked():
    for path, seed in _seeds():
        line = E.effect_text(seed)
        witness = seed.verification.v_dyn.witness
        assert line and "{" not in line, path.name
        assert {"filesystem": E.WATCH_DIR + "/", "file_read": E.READ_CANARY,
                "ssrf_canary": f"127.0.0.1:{E.CANARY_PORT}"}[witness] in line, path.name
        assert "vexds_ssrf_canary.hit" not in line and "vexds_pwned" not in line, path.name


def test_the_poc_may_not_touch_the_canaries():
    for path, seed in _seeds():
        witness = seed.verification.v_dyn.witness
        assert E.poc_forbidden_ports(seed) == ([E.CANARY_PORT] if witness == "ssrf_canary" else [])
        assert E.read_canary_paths(seed) == ([E.READ_CANARY] if witness == "file_read" else [])


def test_an_app_on_the_canarys_port_is_refused():
    seed = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    vd = seed.verification.v_dyn.model_copy(update={"witness": "ssrf_canary"})
    seed = seed.model_copy(update={"verification": seed.verification.model_copy(update={"v_dyn": vd}),
                                   "synth": seed.synth.model_copy(update={"expected_port": E.CANARY_PORT})})
    with pytest.raises(E.EffectChannelError, match="canary"):
        E.poc_forbidden_ports(seed)
