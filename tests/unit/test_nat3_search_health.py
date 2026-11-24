"""Search health for the *-searxng entries: `vexds nat3 search-health` and the per-sample gate
in `vexds nat3 run`. The shim runs in-process (tavily_shim.make_handler) with SearXNG faked.
"""

from __future__ import annotations

import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.nat3 import run as nrun
from vexds.evaluate.generators.nat3 import search_health as sh
from vexds.evaluate.generators.nat3 import tavily_shim as ts
from vexds.evaluate.generators.registry import load_generator, load_registry
from vexds.store import db as dbmod

DOWN = {"results": [], "unresponsive_engines": [["brave", "Suspended: too many requests"]]}
UP = {"results": [{"title": "t", "url": "https://e.org/1", "content": "c", "score": 1.0}]}


def _usage(**search):
    st = {"searches": 20, "empty": 2, "engine_failure_empty": 0, "degraded": False,
          "consecutive_engine_failures": 0,
          "recent": {"window": 50, "searches": 20, "empty": 2, "zero_rate": 0.1},
          "unresponsive_engines": {}}
    st.update(search)
    return {"shim": "2", "caps": {}, "search": st}


@pytest.mark.parametrize("name,want", [
    ("nat3-cisa-gemma4-26b-a4b-searxng", "1"),
    ("nat3-cisa-gemma4-26b-a4b-searxng-pretriage2", "1"),
    ("nat3-cisa-gemma4-26b-a4b-searxng-pretriage3", "2"),
    ("nat3-cisa-gemma4-26b-a4b-pretriage3", None),
])
def test_the_shim_version_is_read_from_the_generator_version(name, want):
    spec = load_generator(name)
    assert sh.shim_version_of(spec.generator_version) == want
    assert sh.uses_shim(spec) is (want is not None)


def test_every_shim_entry_names_its_shim_version():
    for spec in load_registry().values():
        if sh.uses_shim(spec):
            assert sh.shim_version_of(spec.generator_version), spec.name


def test_healthy_usage_has_no_problems():
    assert sh.problems(_usage(), "2") == []


@pytest.mark.parametrize("usage,want,match", [
    (_usage(), "1", "the shim is v2, the entry names tavily_shim v1"),
    ({"shim": "1", "caps": {}}, None, "no search statistics"),
    (_usage(degraded=True, consecutive_engine_failures=5, unresponsive_engines={"brave": 9}),
     "2", r"search degraded: 5 searches in a row .*brave x9"),
    (_usage(recent={"window": 50, "searches": 20, "empty": 15, "zero_rate": 0.75}), "2",
     r"15 of the last 20 searches returned no results \(zero rate 0.75 > 0.5"),
])
def test_problems(usage, want, match):
    bad = sh.problems(usage, want)
    assert len(bad) == 1 and __import__("re").search(match, bad[0]), bad


def test_a_high_zero_rate_needs_enough_searches():
    few = _usage(recent={"window": 50, "searches": 4, "empty": 4, "zero_rate": 1.0})
    assert sh.problems(few, "2") == []
    assert sh.problems(few, "2", min_searches=4)


@pytest.fixture
def shim(tmp_path):
    docs = [UP]
    s = ts.Shim("http://searx:8080", str(tmp_path / "q.jsonl"), min_interval=0.0,
                get=lambda url, t, m: ("application/json", json.dumps(docs[0]).encode()),
                public_check=lambda url: None, sleep=lambda s: None, empty_retries=0,
                max_engine_failures=3)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ts.make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield SimpleNamespace(shim=s, docs=docs, url=f"http://127.0.0.1:{httpd.server_address[1]}")
    httpd.shutdown()


def test_check_and_the_command_against_a_live_shim(shim, capsys):
    shim.shim.search("k", {"query": "q"})
    ok, line = sh.check(shim.url, "2")
    assert ok and "shim v2: 1 searches, 0 empty" in line
    assert sh.main(["--url", shim.url, "--generator", "nat3-cisa-gemma4-26b-a4b-searxng-pretriage3"]) == 0
    assert capsys.readouterr().out.startswith("SEARCH-OK shim v2")
    shim.docs[0] = DOWN
    for _ in range(3):
        shim.shim.search("k", {"query": "q"})
    ok, line = sh.check(shim.url, "2")
    assert not ok and "search degraded: 3 searches in a row" in line and "brave x3" in line
    assert sh.main(["--url", shim.url]) == 1
    assert capsys.readouterr().out.startswith("SEARCH-UNHEALTHY search degraded")


def test_check_fails_when_the_shim_is_down():
    ok, line = sh.check("http://127.0.0.1:9", "2")
    assert not ok and "does not answer" in line


# ── the gate in `vexds nat3 run` ─────────────────────────────────────────────

SEARXNG = "nat3-cisa-gemma4-26b-a4b-searxng-pretriage3"


class FakeRunner:
    def __init__(self, spec, dataset, run_id=None):
        self.spec, self.dataset, self.run_id = spec, Path(dataset), run_id
        self.run_dir = self.dataset / "nat3_runs" / run_id
        self.image = "vuln-analysis:test"

    def preflight(self):
        pass

    def setup(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)

    def teardown(self):
        pass

    def prepare(self, s):
        return s["sample_id"]

    def score(self, s, prepared):
        return ScoreResult("affected", "none", "affected", None, 0, 3.0, {})


def _db(path: Path):
    conn = dbmod.connect(path / "vexds.db")
    conn.execute("INSERT INTO seeds (seed_id, library_purl, library_version, cve_id)"
                 " VALUES ('aaa', 'pkg:pypi/pyyaml@5.3.1', '5.3.1', 'CVE-2020-14343')")
    conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('r', 'aaa')")
    for sid in ("s1", "s2", "s3"):
        conn.execute("INSERT INTO programs (program_id, run_id, repo_path) VALUES (?, 'r', ?)",
                     (f"p-{sid}", f"aaa/{sid}"))
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, held_out) "
                     "VALUES (?, ?, 'affected', 0)", (sid, f"p-{sid}"))
    conn.commit()
    conn.close()


def test_the_run_stops_before_the_first_sample_scored_without_search(tmp_path, monkeypatch, capsys):
    _db(tmp_path)
    monkeypatch.setattr(nrun, "Nat3Runner", FakeRunner)
    answers = iter([(True, "ok"), (False, "search degraded: 5 searches in a row")])
    calls = []

    def fake_check(url=None, want_version=None, **kw):
        calls.append(want_version)
        return next(answers)
    monkeypatch.setattr(sh, "check", fake_check)
    rc = nrun.main(["--dataset", str(tmp_path), "--generator", SEARXNG, "--run-tag", "x"])
    out = capsys.readouterr().out
    assert rc == 3 and calls == ["2", "2"]
    assert out.count("START ") == 1 and out.count("DONE ") == 1
    assert "SEARCH-UNHEALTHY " + tmp_path.name + " before s2 [2/3]" in out and "STOPPED " in out
    conn = dbmod.connect(tmp_path / "vexds.db")
    assert [r[0] for r in conn.execute("SELECT sample_id FROM generator_verdicts")] == ["s1"]
    run_txt = (tmp_path / "nat3_runs" / f"x-{tmp_path.name}" / "RUN.txt").read_text()
    assert "stopped: search unhealthy" in run_txt


def test_an_entry_without_search_is_never_gated(tmp_path, monkeypatch):
    _db(tmp_path)
    monkeypatch.setattr(nrun, "Nat3Runner", FakeRunner)
    monkeypatch.setattr(sh, "check", lambda *a, **k: pytest.fail("no search, no check"))
    assert nrun.main(["--dataset", str(tmp_path), "--generator", "nat3-cisa-gemma4-26b-a4b-pretriage3",
                      "--run-tag", "x"]) == 0
