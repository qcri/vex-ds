"""The Tavily-compatible shim over SearXNG (nat3 *-searxng entries); SearXNG is mocked."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from vexds.evaluate.generators.nat3 import tavily_shim as ts

SEARX = {"results": [{"title": f"t{i}", "url": f"https://e.org/{i}", "content": f"snippet {i}",
                      "score": 4.0 - i} for i in range(8)]}
PAGE = (b"<html><head><style>p{}</style><script>var x=1;</script></head>"
        b"<body><h1>CVE-2020-14343</h1><p>full_load &amp; FullLoader</p></body></html>")


class FakeGet:
    """Stands in for http_get: SearXNG JSON for /search URLs, a page for everything else."""

    def __init__(self, pages=None):
        self.calls, self.pages = [], pages or {}

    def __call__(self, url, timeout, max_bytes):
        self.calls.append(url)
        if "/search?" in url:
            return "application/json", json.dumps(SEARX).encode()
        ctype, body = self.pages.get(url, ("text/html; charset=utf-8", PAGE))
        return ctype, body[:max_bytes]


def _shim(tmp_path, **kw):
    kw.setdefault("min_interval", 0.0)
    kw.setdefault("get", FakeGet())
    kw.setdefault("public_check", lambda url: None)
    return ts.Shim("http://searx:8080/", str(tmp_path / "q.jsonl"), **kw)


def _log(tmp_path):
    return [json.loads(line) for line in (tmp_path / "q.jsonl").read_text().splitlines()]


def test_search_maps_searxng_json_to_tavily_results(tmp_path):
    shim = _shim(tmp_path)
    status, doc = shim.search("k1", {"query": "CVE-2020-14343 pyyaml", "max_results": 5,
                                     "search_depth": "advanced"})
    assert status == 200 and len(doc["results"]) == 5
    r0 = doc["results"][0]
    assert (r0["title"], r0["url"], r0["content"], r0["score"]) == ("t0", "https://e.org/0", "snippet 0", 1.0)
    assert all(0 <= r["score"] <= 1 for r in doc["results"])
    assert shim.get.calls == ["http://searx:8080/search?q=CVE-2020-14343+pyyaml&format=json"]
    rec, = _log(tmp_path)
    assert (rec["key"], rec["endpoint"], rec["query"], rec["n_results"], rec["status"]) == \
        ("k1", "search", "CVE-2020-14343 pyyaml", 5, 200)
    assert rec["ts"] and len(rec["urls"]) == 5


def test_results_without_a_host_are_dropped(tmp_path, monkeypatch):
    monkeypatch.setitem(SEARX, "results", [{"url": "http:///go/v1/AbC", "title": "x", "content": "redirect"}]
                        + SEARX["results"][:2])
    urls = [r["url"] for r in _shim(tmp_path).search("k", {"query": "q"})[1]["results"]]
    assert urls == ["https://e.org/0", "https://e.org/1"]


def test_max_results_is_clamped_to_tavilys_range(tmp_path):
    shim = _shim(tmp_path)
    assert len(shim.search("k", {"query": "q", "max_results": 1})[1]["results"]) == 1
    assert len(shim.search("k", {"query": "q"})[1]["results"]) == 5          # Tavily's default
    assert len(shim.search("k", {"query": "q", "max_results": 50})[1]["results"]) == 8  # all SearXNG had


def test_the_cap_is_per_key_and_refused_calls_are_logged(tmp_path):
    shim = _shim(tmp_path, max_searches=2)
    assert [shim.search("a", {"query": "q"})[0] for _ in range(3)] == [200, 200, 429]
    assert shim.search("b", {"query": "q"})[0] == 200          # another sample has its own budget
    assert len(shim.get.calls) == 3                            # the refused call never went upstream
    assert [r["status"] for r in _log(tmp_path)] == [200, 200, 429, 200]
    status, doc = shim.search("a", {"query": "q"})
    assert status == 429 and "cap of 2" in doc["detail"]["error"]


def test_upstream_searches_are_paced_globally(tmp_path):
    shim = _shim(tmp_path, min_interval=0.15)
    t0 = time.monotonic()
    for key in ("a", "b", "c"):
        shim.search(key, {"query": "q"})
    assert time.monotonic() - t0 >= 0.29


def test_a_searxng_failure_is_a_502_and_is_logged(tmp_path):
    def boom(url, timeout, max_bytes):
        raise OSError("connection refused")
    status, doc = _shim(tmp_path, get=boom).search("k", {"query": "q"})
    assert status == 502 and "connection refused" in doc["detail"]["error"]
    assert _log(tmp_path)[0]["status"] == 502


def test_extract_returns_plain_text_within_the_size_limit(tmp_path):
    shim = _shim(tmp_path, max_chars=30)
    status, doc = shim.extract("k", {"urls": ["https://nvd.nist.gov/vuln/detail/CVE-2020-14343"]})
    assert status == 200 and not doc["failed_results"]
    text = doc["results"][0]["raw_content"]
    assert "<" not in text and "var x" not in text and "p{}" not in text
    assert text.startswith("CVE-2020-14343") and len(text) <= 30
    full = _shim(tmp_path).extract("k", {"urls": "https://e.org/x"})[1]["results"][0]["raw_content"]
    assert "full_load & FullLoader" in full                    # a single URL string works too


def test_extract_fails_binary_and_non_public_urls_alone(tmp_path):
    def public(url):
        if "10.0.0.1" in url:
            raise ValueError("10.0.0.1 is not a public host")
    get = FakeGet({"https://e.org/a.pdf": ("application/pdf", b"%PDF-1.7")})
    shim = _shim(tmp_path, get=get, public_check=public)
    status, doc = shim.extract("k", {"urls": ["https://e.org/a.pdf", "http://10.0.0.1/", "https://e.org/ok"]})
    assert status == 200
    assert [r["url"] for r in doc["results"]] == ["https://e.org/ok"]
    assert {f["url"] for f in doc["failed_results"]} == {"https://e.org/a.pdf", "http://10.0.0.1/"}
    assert "http://10.0.0.1/" not in get.calls                 # refused before any request
    assert _log(tmp_path)[0]["n_results"] == 1


def test_extract_has_its_own_cap(tmp_path):
    shim = _shim(tmp_path, max_extracts=1)
    assert shim.extract("k", {"urls": ["https://e.org/1"]})[0] == 200
    assert shim.extract("k", {"urls": ["https://e.org/2"]})[0] == 429
    assert shim.search("k", {"query": "q"})[0] == 200


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://127.0.0.1:8090/v1/models",
                                 "http://localhost/", "http://169.254.169.254/latest/meta-data"])
def test_check_public_refuses_local_targets(url):
    with pytest.raises(ValueError):
        ts.check_public(url)


def test_strip_html_decodes_entities_and_drops_scripts():
    assert ts.strip_html("<p>a &lt;b&gt;</p>\n\n<script>evil()</script><div>c</div>") == "a <b>\nc"


@pytest.fixture
def server(tmp_path):
    shim = _shim(tmp_path, max_searches=1)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ts.make_handler(shim))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _post(url, body, key="tvly-dummy"):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read())


def test_http_endpoints_speak_the_tavily_client_protocol(server, tmp_path):
    status, doc = _post(server + "/search", {"query": "q", "search_depth": "advanced", "max_results": 5})
    assert status == 200 and len(doc["results"]) == 5
    with pytest.raises(urllib.error.HTTPError) as e:          # TavilyClient maps 429 to UsageLimitExceeded
        _post(server + "/search", {"query": "q"})
    assert e.value.code == 429 and "cap" in json.loads(e.value.read())["detail"]["error"]
    status, doc = _post(server + "/extract", {"urls": ["https://e.org/x"], "timeout": 30})
    assert status == 200 and doc["results"][0]["raw_content"]
    with urllib.request.urlopen(server + "/usage", timeout=5) as r:
        assert json.loads(r.read())["shim"] == ts.VERSION
    assert {r["key"] for r in _log(tmp_path)} == {"tvly-dummy"}


# ── v2: engine failures are retried, counted, and end in a 503 ────────────────────────────

DOWN = {"results": [], "unresponsive_engines": [["brave", "Suspended: too many requests"],
                                                ["duckduckgo", "timeout"]]}
NONE = {"results": [], "unresponsive_engines": []}          # the engines answered: nothing found


class SeqGet:
    """SearXNG answers from a list, one per /search call (the last one repeats)."""

    def __init__(self, *docs):
        self.docs, self.calls = list(docs), []

    def __call__(self, url, timeout, max_bytes):
        self.calls.append(url)
        doc = self.docs.pop(0) if len(self.docs) > 1 else self.docs[0]
        return "application/json", json.dumps(doc).encode()


def test_empty_results_with_unresponsive_engines_are_retried_with_backoff(tmp_path):
    slept = []
    shim = _shim(tmp_path, get=SeqGet(DOWN, DOWN, SEARX), sleep=slept.append, retry_backoff=2.0)
    status, doc = shim.search("k", {"query": "CVE-2020-14343"})
    assert status == 200 and len(doc["results"]) == 5
    assert len(shim.get.calls) == 3 and slept == [2.0, 4.0]
    rec, = _log(tmp_path)
    assert rec["attempts"] == 3 and rec["unresponsive"] == []
    st = shim.stats()
    assert (st["searches"], st["empty"], st["engine_failure_empty"], st["retries"]) == (1, 0, 0, 2)
    assert st["unresponsive_engines"] == {"brave": 2, "duckduckgo": 2}


def test_a_genuine_empty_result_is_not_retried(tmp_path):
    shim = _shim(tmp_path, get=SeqGet(NONE), sleep=lambda s: pytest.fail("no retry"))
    status, doc = shim.search("k", {"query": "nothing matches this"})
    assert status == 200 and doc["results"] == []
    st = shim.stats()
    assert (st["empty"], st["engine_failure_empty"], st["consecutive_engine_failures"]) == (1, 0, 0)


def test_engine_failure_empties_are_logged_and_counted(tmp_path):
    shim = _shim(tmp_path, get=SeqGet(DOWN), sleep=lambda s: None, empty_retries=1)
    status, doc = shim.search("k", {"query": "q"})
    assert status == 200 and doc["results"] == []            # below the limit: still a 200
    rec, = _log(tmp_path)
    assert rec["n_results"] == 0 and rec["attempts"] == 2
    assert rec["unresponsive"] == DOWN["unresponsive_engines"]
    st = shim.stats()
    assert (st["empty"], st["engine_failure_empty"], st["consecutive_engine_failures"]) == (1, 1, 1)
    assert st["recent"] == {"window": 50, "searches": 1, "empty": 1, "zero_rate": 1.0}


def test_after_n_engine_failures_in_a_row_search_answers_503_until_it_recovers(tmp_path):
    get = SeqGet(DOWN)
    shim = _shim(tmp_path, get=get, sleep=lambda s: None, empty_retries=0, max_engine_failures=3)
    assert [shim.search(k, {"query": "q"})[0] for k in "abc"] == [200, 200, 503]
    status, doc = shim.search("d", {"query": "q"})
    assert status == 503 and "4 searches in a row" in doc["detail"]["error"]
    assert "brave: Suspended: too many requests" in doc["detail"]["error"]
    assert shim.stats()["degraded"] is True
    get.docs = [SEARX]                                        # the engines are back
    assert shim.search("e", {"query": "q"})[0] == 200
    st = shim.stats()
    assert st["degraded"] is False and st["consecutive_engine_failures"] == 0
    assert st["recent"]["searches"] == 5 and st["recent"]["empty"] == 4
    assert [r["status"] for r in _log(tmp_path)] == [200, 200, 503, 503, 200]


def test_a_searxng_error_counts_as_an_engine_failure(tmp_path):
    def boom(url, timeout, max_bytes):
        raise OSError("connection refused")
    shim = _shim(tmp_path, get=boom, max_engine_failures=2)
    assert [shim.search("k", {"query": "q"})[0] for _ in range(2)] == [502, 502]
    st = shim.stats()
    assert st["errors"] == 2 and st["degraded"] is True


def test_the_recent_window_keeps_the_last_searches_only(tmp_path):
    shim = _shim(tmp_path, get=SeqGet(NONE, NONE, SEARX), recent_window=2)
    for _ in range(3):
        shim.search("k", {"query": "q"})
    assert shim.stats()["recent"] == {"window": 2, "searches": 2, "empty": 1, "zero_rate": 0.5}
    assert shim.stats()["searches"] == 3


def test_usage_reports_search_health(server):
    with urllib.request.urlopen(server + "/usage", timeout=5) as r:
        doc = json.loads(r.read())
    assert doc["shim"] == "2"
    assert {"searches", "empty", "engine_failure_empty", "degraded", "recent",
            "unresponsive_engines"} <= set(doc["search"])
