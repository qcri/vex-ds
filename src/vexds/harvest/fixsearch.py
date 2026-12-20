"""Find a CVE's fix commits when the advisories link none (PrismVul's third source).

The advisories link a fix commit for about two thirds of the CVEs we harvest; the rest
link the repository, a pull request or an issue, or nothing. PrismVul (arXiv
2612.00291, §III-A) also takes fix commits "from repository history searches", and
keeps one only when it belongs to the project's repository and "its commit metadata or
linked review associates it with the vulnerability". The same rule here, on GitHub:

  pr        a pull request the advisory links, merged: its merge commit
  issue     an issue the advisory links: the commit that closed it, or a merged pull
            request that names it (`#N`) and is cross-referenced from it
  search    GitHub commit search in the repository for the CVE or GHSA id
  range     a commit between the affected and the fixed release whose message names
            the CVE or GHSA id, or a linked issue or pull request (`#N`)

A found commit is used only when it changes a non-test .py file. Commits found by a
security word alone in the range (`keyword`) are reported, never used: a word is not
evidence. Cherry-picked copies and commits with the same normalised message are
dropped. Needs GITHUB_TOKEN (the search API allows 10 requests a minute without one).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
from dataclasses import asdict, dataclass, field

from . import sources as S
from .sources import CACHE_DIR, MultiAdvisory, _github_repos

API = "https://api.github.com"
CACHE = CACHE_DIR / "fixsearch"
VERSION = 2
MAX_TAG_PAGES = 5
_GH = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s#?]+)/(pull|issues)/(\d+)")
_CHERRY = re.compile(r"cherry[- ]picked from commit ([0-9a-f]{7,40})", re.I)
_SECURITY = re.compile(r"\b(security|vulnerab|traversal|injection|sanitiz|escape|ssrf|rce|exploit|"
                       r"arbitrary (?:file|code|command)|unsafe|malicious)", re.I)
USED = ("pr", "issue", "search", "range")


@dataclass
class Found:
    url: str                 # https://github.com/o/r/commit/<sha>
    how: str                 # pr | issue | search | range | keyword
    evidence: str            # what ties it to the CVE
    used: bool = False
    why_not: str | None = None
    message: str = ""


@dataclass
class Search:
    vuln_id: str
    repo: str | None = None
    repo_from: str | None = None
    found: list[Found] = field(default_factory=list)
    skipped: str | None = None           # why no search ran
    version: int = VERSION

    @property
    def used(self) -> list[str]:
        return [f.url for f in self.found if f.used]


def _api(path: str, accept: str = "application/vnd.github+json"):
    return S._get_json(f"{API}{path}", {"Accept": accept})


# Repositories advisories link that are never the package's own: advisory databases and
# `github.com/advisories/GHSA-...` (which the repo pattern reads as owner "advisories").
_NOT_A_PACKAGE = {"cveproject/cvelistv5", "cveproject/cvelist", "pypa/advisory-database",
                  "github/advisory-database", "pyupio/safety-db", "ossf/malicious-packages",
                  "snyk/vulnerabilitydb", "google/osv.dev"}
_NOT_A_PACKAGE_OWNER = {"advisories", "security"}


def _package_repos(urls) -> set[str]:
    return {r for r in _github_repos(urls)
            if r not in _NOT_A_PACKAGE and r.split("/")[0] not in _NOT_A_PACKAGE_OWNER}


def choose_repo(m: MultiAdvisory) -> tuple[str | None, str | None]:
    """The package's GitHub repository: the one both PyPI's project links and the advisory
    name; else PyPI's, when it names one; else the advisory's, when it names only one. An
    advisory can link other repositories too (a reporter's PoC, a downstream user)."""
    urls = [*m.references, *m.fix_commits, *(r.split("|")[0] for r in m.git_repos)]
    adv = _package_repos(urls)
    pypi = set()
    if m.pypi_name:
        info = (S._pypi_json(m.pypi_name) or {}).get("info") or {}
        pypi = _package_repos([*(info.get("project_urls") or {}).values(), info.get("home_page"),
                              info.get("download_url")])
    if pypi & adv:
        return sorted(pypi & adv)[0], "PyPI project links and the advisory"
    if len(pypi) == 1:
        return next(iter(pypi)), "PyPI project links"
    if len(adv) == 1:
        return next(iter(adv)), "the advisory's only repository"
    if adv:
        # several: the one the advisory's own issue/PR/commit links point to most
        from collections import Counter
        n = Counter(f"{g[1]}/{g[2]}".lower() for u in urls
                    if (g := re.match(r"https?://github\.com/([^/]+)/([^/#?]+)/(?:pull|issues|commit)/", u)))
        top = [r for r, c in n.most_common() if r in adv and c == max((n[x] for x in adv), default=0)]
        if len(top) == 1 and n[top[0]] > 0:
            return top[0], "the repository the advisory's issue, PR or commit links point to most"
    return None, (f"no single repository (PyPI {sorted(pypi) or 'none'}, advisory {sorted(adv) or 'none'})")


def _ids(m: MultiAdvisory) -> list[str]:
    return sorted({i for i in [m.vuln_id, *m.aliases] if i.startswith(("CVE-", "GHSA-"))})


def _linked(m: MultiAdvisory, repo: str) -> tuple[list[int], list[int]]:
    prs, issues = set(), set()
    for u in m.references:
        g = _GH.match(u)
        if g and f"{g[1]}/{g[2]}".lower() == repo:
            (prs if g[3] == "pull" else issues).add(int(g[4]))
    return sorted(prs), sorted(issues)


def _norm_message(msg: str) -> str:
    first = (msg or "").strip().splitlines()[0] if (msg or "").strip() else ""
    first = re.sub(r"\s*\(#\d+\)\s*$", "", first)                 # squash-merge "(#123)"
    first = re.sub(r"^\[[^\]]*\]\s*", "", first)                  # "[3.x] ..."
    return re.sub(r"\s+", " ", first).strip().lower()


def _touches_python(repo: str, sha: str) -> tuple[bool, str]:
    c = _api(f"/repos/{repo}/commits/{sha}")
    if not c:
        return False, "commit not found in the repository"
    files = [f.get("filename", "") for f in c.get("files") or []]
    from .vulnfuncs import is_test_path
    py = [f for f in files if f.endswith(".py") and not is_test_path(f)]
    return (True, "") if py else (False, "changes no non-test .py file")


def _from_prs(repo: str, prs: list[int]) -> list[Found]:
    out = []
    for n in prs:
        p = _api(f"/repos/{repo}/pulls/{n}")
        if not p:
            continue
        if not p.get("merged_at") or not p.get("merge_commit_sha"):
            continue
        out.append(Found(f"https://github.com/{repo}/commit/{p['merge_commit_sha']}", "pr",
                         f"merge commit of #{n}, which the advisory links", message=p.get("title") or ""))
    return out


def _from_issues(repo: str, issues: list[int]) -> list[Found]:
    out = []
    for n in issues:
        tl = _api(f"/repos/{repo}/issues/{n}/timeline?per_page=100") or []
        for ev in tl if isinstance(tl, list) else []:
            if ev.get("event") == "closed" and ev.get("commit_id"):
                out.append(Found(f"https://github.com/{repo}/commit/{ev['commit_id']}", "issue",
                                 f"closed #{n}, which the advisory links"))
            elif ev.get("event") == "cross-referenced":
                src = (ev.get("source") or {}).get("issue") or {}
                pr = src.get("pull_request") or {}
                body = f"{src.get('title') or ''}\n{src.get('body') or ''}"
                same_repo = (src.get("repository") or {}).get("full_name", "").lower() == repo
                if pr.get("merged_at") and same_repo and re.search(rf"#{n}\b", body):
                    p = _api(f"/repos/{repo}/pulls/{src.get('number')}") or {}
                    if p.get("merge_commit_sha"):
                        out.append(Found(f"https://github.com/{repo}/commit/{p['merge_commit_sha']}", "issue",
                                         f"merged #{src.get('number')} names #{n}, which the advisory links",
                                         message=src.get("title") or ""))
    return out


def _from_search(repo: str, ids: list[str]) -> list[Found]:
    out = []
    for i in ids:
        q = urllib.parse.quote(f'repo:{repo} "{i}"')
        r = _api(f"/search/commits?q={q}&per_page=20") or {}
        for it in r.get("items") or []:
            msg = (it.get("commit") or {}).get("message") or ""
            if i.lower() in msg.lower():
                out.append(Found(f"https://github.com/{repo}/commit/{it['sha']}", "search",
                                 f"its message names {i}", message=msg))
    return out


def _release_below(name: str | None, fixed: str | None) -> str | None:
    """The PyPI release just before `fixed`: the range's start when the advisory gives no
    affected version."""
    if not (name and fixed):
        return None
    rel = list(((S._pypi_json(name) or {}).get("releases") or {}))
    below = [v for v in rel if S._is_semver(v) and S._below(v, fixed) and not S._prerelease(v)]
    return S._latest(below) if below else None


def _tag_for(repo: str, version: str | None, tags: list[str]) -> str | None:
    if not version:
        return None
    v = version.lower()
    for t in tags:
        tl = t.lower()
        if tl in (v, f"v{v}", f"release-{v}", f"release/{v}") or tl.endswith((f"-{v}", f"_{v}", f"/{v}", f"-v{v}")):
            return t
    return None


def _tags(repo: str) -> list[str]:
    out = []
    for page in range(1, MAX_TAG_PAGES + 1):
        r = _api(f"/repos/{repo}/tags?per_page=100&page={page}")
        if not r:
            break
        out += [t["name"] for t in r]
        if len(r) < 100:
            break
    return out


def _from_range(repo: str, affected: str | None, fixed: str | None, ids: list[str],
                numbers: list[int]) -> list[Found]:
    tags = _tags(repo) if affected and fixed else []
    a, b = _tag_for(repo, affected, tags), _tag_for(repo, fixed, tags)
    if not (a and b):
        return []
    r = _api(f"/repos/{repo}/compare/{urllib.parse.quote(a, safe='')}...{urllib.parse.quote(b, safe='')}") or {}
    out = []
    for c in r.get("commits") or []:
        msg = (c.get("commit") or {}).get("message") or ""
        url = f"https://github.com/{repo}/commit/{c['sha']}"
        hit = next((i for i in ids if i.lower() in msg.lower()), None) or \
            next((f"#{n}" for n in numbers if re.search(rf"#{n}\b", msg)), None)
        if hit:
            out.append(Found(url, "range", f"between {a} and {b}; its message names {hit}", message=msg))
        elif _SECURITY.search(msg):
            out.append(Found(url, "keyword", f"between {a} and {b}; a security word only: "
                             f"{_SECURITY.search(msg).group(0)!r}", message=msg,
                             why_not="a security word is not evidence"))
    return out


def _dedupe(found: list[Found]) -> list[Found]:
    """Drop repeats and cherry-picked copies of a found commit; mark a commit whose
    normalised message equals an earlier one's as a copy (a backport without a marker)."""
    shas = [f.url.rsplit("/", 1)[-1] for f in found]
    out, seen_sha, seen_msg = [], set(), set()
    for f, sha in zip(found, shas):
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        pick = _CHERRY.search(f.message or "")
        if pick and any(o != sha and o.startswith(pick.group(1)[:7]) for o in shas):
            continue
        nm = _norm_message(f.message)
        if nm and nm in seen_msg and f.how != "keyword":
            f.why_not = "same message as another found commit (a copy)"
        elif nm:
            seen_msg.add(nm)
        out.append(f)
    return out


def search(m: MultiAdvisory, affected: str | None = None, fixed: str | None = None,
           use_cache: bool = True) -> Search:
    if not os.environ.get("GITHUB_TOKEN"):
        return Search(m.vuln_id, skipped="no GITHUB_TOKEN")
    key = f"{m.vuln_id}|{affected}|{fixed}"
    cf = CACHE / (hashlib.sha1(key.encode()).hexdigest() + ".json")
    if use_cache and cf.exists():
        try:
            d = json.loads(cf.read_text())
            if d.get("version") == VERSION:
                return Search(**{**d, "found": [Found(**f) for f in d["found"]]})
        except (ValueError, TypeError, OSError):
            pass
    s = Search(m.vuln_id)
    if not os.environ.get("GITHUB_TOKEN"):
        s.skipped = "no GITHUB_TOKEN"
        return s
    s.repo, s.repo_from = choose_repo(m)
    if not s.repo:
        s.skipped, s.repo_from = s.repo_from, None
        return s
    ids = _ids(m)
    prs, issues = _linked(m, s.repo)
    found = _from_prs(s.repo, prs) + _from_issues(s.repo, issues) + _from_search(s.repo, ids)
    if not [f for f in found if f.how in USED]:
        found += _from_range(s.repo, affected or _release_below(m.pypi_name, fixed), fixed, ids, prs + issues)
    s.found = _dedupe(found)
    for f in s.found:
        if f.how in USED and f.why_not is None:
            ok, why = _touches_python(s.repo, f.url.rsplit("/", 1)[-1])
            f.used, f.why_not = ok, (None if ok else why)
    try:
        CACHE.mkdir(parents=True, exist_ok=True)
        cf.write_text(json.dumps(asdict(s)))
    except OSError:
        pass
    return s


def augment(m: MultiAdvisory, affected: str | None = None, fixed: str | None = None,
            use_cache: bool = True) -> Search | None:
    """When `m` links no fix commit, search for them and add the used ones to
    `m.fix_commits` (in memory; the advisory cache is not changed). Returns the search,
    or None when the advisory already links one."""
    if getattr(m, "fix_commits", None) or not isinstance(m, MultiAdvisory):
        return None                       # linked already, or a stand-in record (tests)
    s = search(m, affected, fixed or m.fixed or (m.fixed_versions[0] if m.fixed_versions else None), use_cache)
    for u in s.used:
        if u not in m.fix_commits:
            m.fix_commits.append(u)
    return s


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    from .sources import aggregate
    ap = argparse.ArgumentParser(prog="vexds seed fix-commits",
                                 description="Search the repository for a CVE's fix commits when the "
                                             "advisories link none (pull requests, issues, commit search, "
                                             "the release range).")
    ap.add_argument("ids", nargs="*", help="CVE or GHSA ids")
    ap.add_argument("--from-file", help="one id per line")
    ap.add_argument("--all", action="store_true", help="search even when the advisory links a fix commit")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    ids = list(a.ids) + ([x.strip() for x in open(a.from_file) if x.strip()] if a.from_file else [])
    rows = []
    for vid in ids:
        m = aggregate(vid, use_cache=not a.no_cache)
        linked = list(m.fix_commits)
        if linked and not a.all:
            rows.append({"id": vid, "linked": linked, "search": None})
            continue
        fixed = m.fixed or (m.fixed_versions[0] if m.fixed_versions else None)
        s = search(m, m.last_affected, fixed, use_cache=not a.no_cache)
        rows.append({"id": vid, "linked": linked, "search": asdict(s)})
        if not a.json:
            print(f"{vid}: repo {s.repo or '-'} ({s.repo_from or s.skipped}); "
                  f"used {len(s.used)}, found {len(s.found)}", file=sys.stderr)
            for f in s.found:
                print(f"   {'USED' if f.used else 'no  '} {f.how:8} {f.url}  [{f.evidence}]"
                      + (f"  ({f.why_not})" if f.why_not else ""), file=sys.stderr)
    if a.json:
        json.dump(rows, sys.stdout, indent=1)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
