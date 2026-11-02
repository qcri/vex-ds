"""`vexds crawl locks`: stage 2 of the transitive crawl, lockfile-first
(wiki/suggestions/transitive-crawl.md).

For each library L among the most downloaded with an observable-CWE advisory
(stage 1's `advisories_ranked.json`), take its newest affected releases, search
GitHub for lockfiles that hold L at one of them, read each lock's graph, and keep
whether the app asks for L itself (direct) or only through another package M
(transitive). Every count is kept, so the funnel is a result too.

GitHub code search sees default branches as they are now, allows about ten
queries a minute and returns at most 1,000 results a query: each query here is
one (lock kind, L, version), capped by --per-query, and the funnel records the
total GitHub reported next to what was read.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import posixpath
import time
import urllib.parse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from ..harvest import sources
from . import locks

# Every GitHub answer is kept here (a first full crawl filled 13 GB): on a cluster, point
# VEXDS_CRAWL_CACHE at local disk (/local/<you>/...) rather than the NFS home.
CACHE_DIR = Path(os.environ.get("VEXDS_CRAWL_CACHE") or Path.home() / ".cache" / "vexds-crawl")
SEARCH = "https://api.github.com/search/code?"
SEARCH_GAP_S = 6.5          # code search: 10 queries a minute


def get(url: str, headers: dict | None = None) -> tuple[int, bytes | None]:
    """`sources._get`, plus a connection dropped mid-body (IncompleteRead, a reset): retried once,
    then (0, None), so one bad download is counted as not fetched instead of ending the crawl."""
    for attempt in (1, 2):
        try:
            return sources._get(url, headers)
        except (http.client.HTTPException, OSError, ValueError):   # ValueError: a URL that will not encode
            if attempt == 2:
                return 0, None
            time.sleep(2)
    return 0, None


def _cached(url: str, fetch) -> bytes | None:
    p = CACHE_DIR / hashlib.sha256(url.encode()).hexdigest()
    if p.exists():
        return p.read_bytes()
    body = fetch(url)
    if body is not None:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
    return body


_last_search = 0.0


def search(q: str, per_query: int) -> tuple[int | None, list[dict]]:
    """(total GitHub reports, the first `per_query` items) for a code search. The total is
    None when the first page could not be fetched (rate limit, error): not checked, not 0."""
    global _last_search
    items, total = [], 0
    for page in range(1, (per_query + 99) // 100 + 1):
        url = SEARCH + urllib.parse.urlencode({"q": q, "per_page": min(100, per_query), "page": page})

        def fetch(u):
            global _last_search
            for _ in range(4):
                time.sleep(max(0.0, _last_search + SEARCH_GAP_S - time.time()))
                _last_search = time.time()
                status, body = get(u, {"Accept": "application/vnd.github+json"})
                if status == 200:
                    return body
                if status in (403, 429):
                    time.sleep(60)          # the secondary rate limit
                    continue
                return None
            return None
        body = _cached(url, fetch)
        if body is None:
            if page == 1:
                total = None
            break
        doc = json.loads(body)
        total = doc.get("total_count", 0)
        items += doc.get("items", [])
        if len(doc.get("items", [])) < 100 or len(items) >= per_query:
            break
    return total, items[:per_query]


def raw_url(item: dict, path: str | None = None) -> str:
    """The file (or a sibling `path`) at the commit the search result is from."""
    owner_repo = item["repository"]["full_name"]
    commit = item["html_url"].split("/blob/", 1)[1].split("/", 1)[0]
    return (f"https://raw.githubusercontent.com/{owner_repo}/{commit}/"
            + urllib.parse.quote(path or item["path"]))


def fetch_text(url: str) -> str | None:
    def fetch(u):
        status, body = get(u)
        return body if status == 200 else None
    body = _cached(url, fetch)
    return body.decode("utf-8", "replace") if body is not None else None


def _spec(rng: str) -> SpecifierSet | None:
    parts = []
    for p in rng.split(","):
        p = p.strip()
        if p.startswith("= "):
            p = "==" + p[2:]
        parts.append(p.replace(" ", ""))
    try:
        return SpecifierSet(",".join(parts))
    except InvalidSpecifier:
        return None


def affected_versions(pkg: str, rows: list[dict], newest: int) -> dict[str, list[str]]:
    """The `newest` releases of `pkg` some advisory covers -> those advisories."""
    doc = sources._get_json(sources.PYPI.format(name=pkg)) or {}
    released = []
    for v, files in (doc.get("releases") or {}).items():
        if files and not all(f.get("yanked") for f in files):
            try:
                released.append(Version(v))
            except InvalidVersion:
                pass
    out: dict[str, list[str]] = {}
    for v in sorted(released, reverse=True):
        if v.is_prerelease:
            continue
        hits = [r["ghsa"] for r in rows if (s := _spec(r["range"])) is not None and s.contains(v)]
        if hits:
            out[str(v)] = hits
        if len(out) >= newest:
            break
    return out


def libraries(advisories: list[dict], top: int, only: set[str] | None = None) -> dict[str, list[dict]]:
    """The `top` most downloaded packages with an observable-CWE advisory, and of
    those the ones in `only` when given."""
    by_pkg: dict[str, list[dict]] = defaultdict(list)
    for r in advisories:
        if r.get("observable") and r.get("rank"):
            by_pkg[r["pkg"]].append(r)
    ranked = sorted(by_pkg, key=lambda p: by_pkg[p][0]["rank"])[:top]
    return {p: by_pkg[p] for p in ranked if only is None or p in only}


def query(kind: str, pkg: str, version: str) -> str:
    if kind in ("poetry.lock", "uv.lock", "pdm.lock"):
        return f'filename:{kind} "name = \\"{pkg}\\"" "version = \\"{version}\\""'
    raise ValueError(kind)


def graph_of(item: dict, kind: str) -> tuple[locks.Graph | None, str]:
    """The lock's graph with the app's direct dependencies, or None and why not."""
    try:
        text = fetch_text(raw_url(item))
    except Exception as e:          # one bad file is counted, not fatal
        return None, f"lock not fetched: {type(e).__name__}"
    if text is None:
        return None, "lock not fetched"
    try:
        g = locks.parse_lock(kind, text)
    except Exception as e:          # a malformed or unexpected lock is counted, not fatal
        return None, f"lock not parsed: {type(e).__name__}"
    if g.direct is None:
        pp = posixpath.join(posixpath.dirname(item["path"]), "pyproject.toml")
        try:
            ptext = fetch_text(raw_url(item, pp))
        except Exception:
            ptext = None
        if ptext is not None:
            try:
                g.direct = locks.pyproject_direct(ptext)
            except Exception as e:
                return g, f"pyproject not parsed: {type(e).__name__}"
    return g, ""


def crawl(advisories: list[dict], *, top: int, newest: int, per_query: int,
          kinds: tuple[str, ...], only: set[str] | None = None, log=print) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    funnel: dict = {"libraries": {}, "totals": Counter()}
    pool = ThreadPoolExecutor(8)        # the lock and pyproject downloads; searches stay paced
    for pkg, advs in libraries(advisories, top, only).items():
        lib = locks.norm(pkg)
        versions = affected_versions(pkg, advs, newest)
        f = funnel["libraries"][lib] = {"rank": advs[0]["rank"], "advisories": len({a["ghsa"] for a in advs}),
                                        "versions": versions, "queries": [], "classes": Counter()}
        seen: set[tuple[str, str]] = set()
        for version, ghsas in versions.items():
            for kind in kinds:
                total, items = search(query(kind, pkg, version), per_query)
                f["queries"].append({"kind": kind, "version": version, "github_total": total, "read": len(items)})
                new = []
                for it in items:
                    key = (it["repository"]["full_name"], it["path"])
                    if key not in seen and posixpath.basename(it["path"]) == kind:
                        seen.add(key)
                        new.append(it)
                for it, (g, why) in zip(new, pool.map(lambda i: graph_of(i, kind), new)):
                    key = (it["repository"]["full_name"], it["path"])
                    if g is None:
                        cls, parents, locked = why, [], None
                    else:
                        cls, parents = g.classify(lib), g.parents(lib)
                        held = g.versions.get(locks.norm(lib), [])
                        locked = version if version in held else g.packages.get(lib)
                        if version not in held and cls != "absent":
                            cls = "other version"       # the version string was another package's
                    f["classes"][cls] += 1
                    funnel["totals"][cls] += 1
                    rows.append({
                        "lib": lib, "version": locked, "advisories": ghsas if locked == version else [],
                        "repo": key[0], "path": key[1], "kind": kind, "url": raw_url(it),
                        "class": cls, "parents": parents, "note": why})
        log(f"{lib}: {dict(f['classes'])}", flush=True)
    return rows, funnel


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds crawl locks", description=__doc__.split("\n\n")[0])
    ap.add_argument("--advisories", type=Path, required=True,
                    help="stage 1's advisories_ranked.json (wiki/raw/2026-10-20-advisory-crawl/)")
    ap.add_argument("--top", type=int, default=20, help="libraries, by downloads (default 20)")
    ap.add_argument("--newest", type=int, default=3, help="affected releases per library (default 3)")
    ap.add_argument("--per-query", type=int, default=100, help="results read per search (max 1000)")
    ap.add_argument("--kinds", default=",".join(locks.KINDS), help="lock kinds to search")
    ap.add_argument("--only", help="comma-separated libraries to keep of the top ones (the kept advisories)")
    ap.add_argument("--out", type=Path, required=True, help="directory for locks.jsonl and funnel.json")
    args = ap.parse_args(argv)
    if not os.environ.get("GITHUB_TOKEN"):
        ap.error("GitHub code search needs GITHUB_TOKEN")
    rows, funnel = crawl(json.loads(args.advisories.read_text()), top=args.top, newest=args.newest,
                         per_query=args.per_query, kinds=tuple(args.kinds.split(",")),
                         only=set(args.only.split(",")) if args.only else None)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "locks.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (args.out / "funnel.json").write_text(json.dumps(funnel, indent=1, default=dict))
    print(f"{len(rows)} lockfiles: {dict(funnel['totals'])}; written to {args.out}")
    return 0
