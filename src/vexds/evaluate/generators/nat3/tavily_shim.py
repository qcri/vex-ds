#!/usr/bin/env python3
"""Tavily-compatible shim over a self-hosted SearXNG (stdlib only, runs in a python image).

NAT's web tools call Tavily through `TavilyClient(api_key, api_base_url)`; pointing
TAVILY_API_BASE_URL here gives them `/search` (SearXNG `format=json`) and `/extract`
(fetch + strip HTML) with no paid key. Any API key is accepted, and the key names the
caller: the nat3 runner sets one per sample, so the call caps below are per sample.
Every call, refused or not, is logged as one JSON line (timestamp, key, query or URLs,
number of results) for leak checks. Settings: the SHIM_* environment variables below.
Started by configs/nat/searxng/compose.yml; see src/vexds/evaluate/generators/nat3/README.md.
"""

import datetime as dt
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1"
ENV = os.environ.get
FETCH_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; vexds-tavily-shim/" + VERSION + ")"}


def strip_html(raw: str) -> str:
    raw = re.sub(r"<(script|style|noscript)[^>]*>.*?</\1>", " ", raw, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", raw)
    for a, b in (("&nbsp;", " "), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&#39;", "'"), ("&amp;", "&")):
        text = text.replace(a, b)
    return re.sub(r"\s*\n\s*", "\n", re.sub(r"[ \t\r\f\v]+", " ", text)).strip()


def check_public(url: str) -> None:
    """Refuse non-HTTP URLs and hosts that resolve to private, loopback or link-local IPs."""
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("only public http(s) URLs")
    for info in socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError(f"{u.hostname} is not a public host")


class _Recheck(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_public(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url: str, timeout: float, max_bytes: int) -> tuple[str, bytes]:
    """GET url -> (content type, at most max_bytes of body)."""
    opener = urllib.request.build_opener(_Recheck)
    with opener.open(urllib.request.Request(url, headers=FETCH_HEADERS), timeout=timeout) as r:
        return r.headers.get("Content-Type", ""), r.read(max_bytes)


class Shim:
    def __init__(self, searxng: str, log_path: str, max_searches: int = 40, max_extracts: int = 40,
                 min_interval: float = 1.0, fetch_timeout: float = 15.0, max_bytes: int = 2_000_000,
                 max_chars: int = 100_000, get=http_get, public_check=check_public):
        self.searxng, self.log_path = searxng.rstrip("/"), log_path
        self.caps = {"search": max_searches, "extract": max_extracts}
        self.min_interval, self.fetch_timeout = min_interval, fetch_timeout
        self.max_bytes, self.max_chars, self.get, self.public_check = max_bytes, max_chars, get, public_check
        self.counts: dict[tuple[str, str], int] = {}
        self.lock, self.pace, self.last = threading.Lock(), threading.Lock(), 0.0

    def log(self, **rec) -> None:
        rec = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"), **rec}
        with self.lock, open(self.log_path, "a") as f:
            f.write(json.dumps(rec) + "\n")

    def take(self, key: str, endpoint: str) -> bool:
        """Count one call against the key's cap; False when the cap is reached."""
        with self.lock:
            n = self.counts.get((key, endpoint), 0)
            if n >= self.caps[endpoint]:
                return False
            self.counts[(key, endpoint)] = n + 1
            return True

    def search(self, key: str, body: dict) -> tuple[int, dict]:
        query = str(body.get("query", ""))
        if not self.take(key, "search"):
            self.log(key=key, endpoint="search", query=query, n_results=0, status=429)
            return 429, {"detail": {"error": f"search cap of {self.caps['search']} calls reached for this analysis"}}
        with self.pace:                       # global rate limit on the upstream engines
            time.sleep(max(0.0, self.last + self.min_interval - time.monotonic()))
            self.last = time.monotonic()
        t0, n = time.monotonic(), max(1, min(int(body.get("max_results") or 5), 20))
        url = self.searxng + "/search?" + urllib.parse.urlencode({"q": query, "format": "json"})
        try:
            hits = json.loads(self.get(url, self.fetch_timeout, self.max_bytes)[1]).get("results", [])
            hits = [h for h in hits if urllib.parse.urlsplit(h.get("url") or "").netloc][:n]  # no host: useless
        except Exception as exc:              # noqa: BLE001 - reported to the caller as a 502
            self.log(key=key, endpoint="search", query=query, n_results=0, status=502, error=str(exc)[:200])
            return 502, {"detail": {"error": f"SearXNG failed: {exc}"}}
        top = max([float(h.get("score") or 0) for h in hits] + [1e-9])
        results = [{"title": h.get("title", ""), "url": h.get("url", ""), "content": h.get("content") or "",
                    "score": round(float(h.get("score") or 0) / top, 4), "raw_content": None} for h in hits]
        self.log(key=key, endpoint="search", query=query, n_results=len(results), status=200,
                 urls=[r["url"] for r in results])
        return 200, {"query": query, "answer": None, "images": [], "follow_up_questions": None,
                     "results": results, "response_time": round(time.monotonic() - t0, 2)}

    def extract(self, key: str, body: dict) -> tuple[int, dict]:
        urls = body.get("urls") or []
        urls = [urls] if isinstance(urls, str) else list(urls)[:20]
        if not self.take(key, "extract"):
            self.log(key=key, endpoint="extract", urls=urls, n_results=0, status=429)
            return 429, {"detail": {"error": f"extract cap of {self.caps['extract']} calls reached for this analysis"}}
        t0, ok, failed = time.monotonic(), [], []
        timeout = min(float(body.get("timeout") or self.fetch_timeout), self.fetch_timeout)
        for url in urls:
            try:
                self.public_check(url)
                ctype, data = self.get(url, timeout, self.max_bytes)
                if not re.search(r"text/|json|xml", ctype or "text/html"):
                    raise ValueError(f"unsupported content type {ctype}")
                text = data.decode("utf-8", errors="ignore")
                text = strip_html(text) if "html" in (ctype or "html") else text
                ok.append({"url": url, "raw_content": text[: self.max_chars], "images": []})
            except Exception as exc:          # noqa: BLE001 - one bad URL fails alone
                failed.append({"url": url, "error": str(exc)[:200]})
        self.log(key=key, endpoint="extract", urls=urls, n_results=len(ok), status=200)
        return 200, {"results": ok, "failed_results": failed, "response_time": round(time.monotonic() - t0, 2)}


def make_handler(shim: Shim):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, doc: dict) -> None:
            body = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):                     # noqa: N802 - /usage is what Tavily's preflight probes
            if self.path in ("/usage", "/healthz"):
                return self._send(200, {"shim": VERSION, "caps": shim.caps})
            self._send(404, {"detail": {"error": "not found"}})

        def do_POST(self):                    # noqa: N802
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            except ValueError:
                return self._send(400, {"detail": {"error": "body is not JSON"}})
            auth = self.headers.get("Authorization", "")
            key = auth.removeprefix("Bearer ").strip() or str(body.get("api_key") or "-")
            route = {"/search": shim.search, "/extract": shim.extract}.get(self.path.rstrip("/"))
            if route is None:
                return self._send(404, {"detail": {"error": "not found"}})
            self._send(*route(key, body))

        def log_message(self, fmt, *args):    # the JSON query log is the record; keep stderr quiet
            pass
    return Handler


def main() -> None:
    shim = Shim(ENV("SHIM_SEARXNG_URL", "http://vexds-searxng:8080"), ENV("SHIM_LOG", "/logs/queries.jsonl"),
                int(ENV("SHIM_MAX_SEARCHES_PER_KEY", "40")), int(ENV("SHIM_MAX_EXTRACTS_PER_KEY", "40")),
                float(ENV("SHIM_MIN_INTERVAL_S", "1.0")), float(ENV("SHIM_FETCH_TIMEOUT_S", "15")))
    port = int(ENV("SHIM_PORT", "8000"))
    print(f"vexds tavily shim v{VERSION} on :{port} -> {shim.searxng}, caps {shim.caps}, log {shim.log_path}",
          flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(shim)).serve_forever()


if __name__ == "__main__":
    main()
