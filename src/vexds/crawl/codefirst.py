"""`vexds crawl codefirst`: the code-first route of the transitive crawl
(wiki/suggestions/transitive-crawl.md), with the maintained-projects filter.

Lockfile-first found apps that have the vulnerable library but never feed it
attacker data (0 of 220 for pyarrow, 2026-10-21); code-first starts from code
where an outside input meets the call that reaches the bug, then checks the
version. Each repo is also checked for being maintained (Mohannad, #23,
2026-10-21: "discard anything that isn't maintained ... by the number of
stars"). The stars, last push and archived flag of every repo are recorded, so
another bar is a re-filter of the output, not a new crawl.

A candidate here is a lead from search hits, not a label: whether the input
really reaches the call is the harmless run's question
(wiki/suggestions/real-world-labelling.md).
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from ..harvest import sources
from . import lockfiles, locks

# Per library: the advisory, its affected range, and code searches for an
# outside input in the same file as the call that reaches the bug. Read from the
# advisory and its fix (2026-10-21, Claude, for a person to check).
TARGETS: dict[str, dict] = {
    "pyarrow": {
        "advisory": "GHSA-5wvp-7f3h-6wmm", "cve": "CVE-2023-47248", "affected": ">=0.14.0,<14.0.1",
        "queries": [
            "file_uploader read_parquet language:python",
            "file_uploader read_feather language:python",
            "UploadFile read_parquet language:python",
            "UploadFile read_feather language:python",
            '"request.files" read_parquet language:python',
            '"request.files" read_feather language:python',
            "gr.File read_parquet language:python",
        ],
    },
}

DEP_FILES = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock",
             "requirements.txt", "requirements.lock", "pyproject.toml")
BAR = {"stars": 50, "pushed_within_days": 365}


def maintained(info: dict, *, stars: int, pushed_within_days: int, today: date) -> bool:
    """Mohannad's rule with a bar: enough stars, a recent push, not archived."""
    if not info or info.get("archived") or info.get("stars") is None:
        return False
    pushed = info.get("pushed_at")
    recent = pushed is not None and date.fromisoformat(pushed[:10]) >= today - timedelta(days=pushed_within_days)
    return info["stars"] >= stars and recent


def repo_info(repo: str) -> dict:
    """Stars, last push, archived and fork flags of a GitHub repo (cached)."""
    url = f"https://api.github.com/repos/{repo}"

    def get(u):
        status, body = sources._get(u, {"Accept": "application/vnd.github+json"})
        return body if status == 200 else None
    body = lockfiles._cached(url, get)
    if body is None:
        return {}
    d = json.loads(body)
    return {"stars": d.get("stargazers_count"), "pushed_at": d.get("pushed_at"),
            "archived": d.get("archived"), "fork": d.get("fork")}


def _requirements(kind: str, text: str) -> list[str]:
    """The requirement strings of a requirements file or a pyproject.toml."""
    if kind == "pyproject.toml":
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        proj = doc.get("project") or {}
        reqs = list(proj.get("dependencies") or [])
        for extra in (proj.get("optional-dependencies") or {}).values():
            reqs += extra
        for group in (doc.get("dependency-groups") or {}).values():
            reqs += [r for r in group if isinstance(r, str)]
        poetry = (doc.get("tool") or {}).get("poetry") or {}
        tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
        tables += [g.get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
        for table in tables:
            for n, v in table.items():
                v = v.get("version") if isinstance(v, dict) else v
                if isinstance(v, str) and re.fullmatch(r"[0-9][0-9A-Za-z.+!-]*", v.strip()):
                    reqs.append(f"{n}=={v.strip()}")        # poetry's bare version is an exact pin
                elif isinstance(v, str):
                    reqs.append(n)
        return reqs
    return [line.split("#", 1)[0].strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith(("#", "-"))]


def pinned(name: str, kind: str, text: str) -> tuple[str | None, str]:
    """(the exactly pinned version of `name`, how) from one dependency file; a bound
    such as `>=12` is not a pin (installing today gets the newest release)."""
    if kind in ("poetry.lock", "uv.lock", "pdm.lock"):
        try:
            g = locks.parse_lock(kind, text)
        except Exception:
            return None, "lock not parsed"
        v = g.packages.get(locks.norm(name))
        return (v, f"{kind}, required by {', '.join(g.parents(name)[:4]) or 'the app'}") if v else (None, "")
    if kind == "Pipfile.lock":
        try:
            d = json.loads(text).get("default", {})
        except ValueError:
            return None, "lock not parsed"
        v = next((p.get("version", "") for n, p in d.items() if locks.norm(n) == locks.norm(name)), "")
        return (v[2:], "Pipfile.lock") if v.startswith("==") else (None, "")
    for line in _requirements(kind, text):
        try:
            r = Requirement(line)
        except InvalidRequirement:
            continue
        if locks.norm(r.name) != locks.norm(name):
            continue
        specs = list(r.specifier)
        if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
            return specs[0].version, f"{kind}: {r}"
        return None, f"{kind}: {r} (not a pin)"
    return None, ""


def deps_of(items: list[dict], name: str) -> list[dict]:
    """Every exact pin of `name` in the dependency files at the repo root and in the
    folders of the matching files, at the commit the search saw."""
    out, it = [], items[0]
    for d in sorted({""} | {posixpath.dirname(i["path"]) for i in items}):
        for kind in DEP_FILES:
            path = posixpath.join(d, kind) if d else kind
            try:
                text = lockfiles.fetch_text(lockfiles.raw_url(it, path))
            except Exception:
                text = None
            if text:
                v, how = pinned(name, kind, text)
                if v or how:
                    out.append({"file": path, "version": v, "how": how})
    return out


def crawl(lib: str, *, per_query: int, deps_min_stars: int, log=print) -> tuple[list[dict], dict]:
    t = TARGETS[lib]
    spec = SpecifierSet(t["affected"])
    hits: dict[str, list[dict]] = {}
    funnel: dict = {"library": lib, "advisory": t["advisory"], "queries": []}
    for q in t["queries"]:
        total, items = lockfiles.search(q, per_query)
        funnel["queries"].append({"q": q, "github_total": total, "read": len(items)})
        for i in items:
            hits.setdefault(i["repository"]["full_name"], []).append(i)
        log(f"{q}: {total} files, read {len(items)}", flush=True)

    def one(repo):
        info = repo_info(repo)
        if (info.get("stars") or 0) < deps_min_stars:        # below any bar we would apply
            return {"repo": repo, **info, "files": sorted({i["path"] for i in hits[repo]}),
                    "pins": [], "vulnerable_pin": False, "deps_checked": False}
        pins = deps_of(hits[repo], lib)

        def vuln(v):
            try:
                return Version(v) in spec
            except InvalidVersion:
                return False
        return {"repo": repo, **info, "files": sorted({i["path"] for i in hits[repo]}),
                "pins": pins, "vulnerable_pin": any(p["version"] and vuln(p["version"]) for p in pins),
                "deps_checked": True}
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(one, sorted(hits)))
    funnel["repos"] = len(rows)
    funnel["deps_checked"] = {"stars_at_least": deps_min_stars, "repos": sum(1 for r in rows if r["deps_checked"])}
    funnel["with_a_pin"] = sum(1 for r in rows if any(p["version"] for p in r["pins"]))
    funnel["vulnerable_pin"] = sum(1 for r in rows if r["vulnerable_pin"])
    funnel["stars_of_vulnerable"] = sorted((r.get("stars") or 0 for r in rows if r["vulnerable_pin"]), reverse=True)
    return rows, funnel


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds crawl codefirst", description=__doc__.split("\n\n")[0])
    ap.add_argument("--library", default="pyarrow", choices=sorted(TARGETS))
    ap.add_argument("--per-query", type=int, default=1000, help="results read per search (max 1000)")
    ap.add_argument("--stars", type=int, default=BAR["stars"], help="the maintained bar: minimum stars")
    ap.add_argument("--pushed-within-days", type=int, default=BAR["pushed_within_days"],
                    help="the maintained bar: a push within this many days")
    ap.add_argument("--deps-min-stars", type=int, default=10,
                    help="read dependency files only for repos with this many stars (the bar can be "
                         "lowered later down to this without a new crawl)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--refilter", action="store_true", help="re-apply the bar to an earlier --out, no searches")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows_file, funnel_file = args.out / "codefirst.jsonl", args.out / "funnel.json"
    if args.refilter:
        rows = [json.loads(x) for x in rows_file.read_text().splitlines() if x.strip()]
        funnel = json.loads(funnel_file.read_text())
    else:
        if not os.environ.get("GITHUB_TOKEN"):
            ap.error("GitHub code search needs GITHUB_TOKEN")
        rows, funnel = crawl(args.library, per_query=args.per_query, deps_min_stars=args.deps_min_stars)
        rows_file.write_text("".join(json.dumps(r) + "\n" for r in rows))
    today = datetime.now(timezone.utc).date()
    for r in rows:
        r["maintained"] = maintained(r, stars=args.stars, pushed_within_days=args.pushed_within_days, today=today)
    kept = [r for r in rows if r["vulnerable_pin"] and r["maintained"]]
    funnel["bar"] = {"stars": args.stars, "pushed_within_days": args.pushed_within_days, "on": str(today)}
    funnel["maintained"] = sum(1 for r in rows if r["maintained"])
    funnel["vulnerable_and_maintained"] = len(kept)
    funnel_file.write_text(json.dumps(funnel, indent=1))
    (args.out / "candidates.json").write_text(json.dumps(kept, indent=1))
    if args.stars < funnel.get("deps_checked", {}).get("stars_at_least", 0):
        ap.error(f"--stars {args.stars} is below the crawl's --deps-min-stars; crawl again")
    print(json.dumps({k: funnel[k] for k in ("repos", "deps_checked", "with_a_pin", "vulnerable_pin", "maintained",
                                             "vulnerable_and_maintained", "bar")}, indent=1))
    for r in kept:
        print(f"  {r['repo']} ★{r['stars']} pushed {r['pushed_at'][:10]}: "
              + "; ".join(f"{p['version']} ({p['how']})" for p in r["pins"] if p["version"]))
    return 0
