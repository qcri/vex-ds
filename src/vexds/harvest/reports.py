"""The CVE's report text: what the reporter showed, for the entry point and the attack input.

PrismVul (arXiv 2612.00291, §III-A/B) builds its benchmark from the third-party report
in which a vulnerability was first submitted: the description and the technical
comments posted before the earliest fix. Here the same evidence is read for another
use: the code a reporter runs to show the bug names the entry point an app calls, and
its arguments are the attack input.

Sources
  advisory   the PoC / reproduction sections of the advisory texts the harvester already
             has (GitHub advisories often carry the reporter's write-up)
  issue      a GitHub issue of the package's repository that the advisory links: its body
             and the comments posted before the fix, bots left out

Bug-bounty pages (huntr) load their text by script, and Red Hat bugzilla entries are
distro trackers that restate the description; neither is read.

`mentions(report, names)` says which candidate names the reported code calls; the entry
ranking (entry.py) puts those first among the entries that reach the root cause.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from . import sources as S

API = "https://api.github.com"
_ISSUE = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s#?]+)/issues/(\d+)")
_FENCE = re.compile(r"```[^\n]*\n(.*?)```", re.S)
_POC_HEAD = re.compile(r"^\s{0,3}(?:#{1,6}\s*|\*\*)\s*(proof of concept|poc|reproduc\w*|steps to reproduce|"
                       r"exploit\w*|example|details)\b.*$", re.I | re.M)
_ANY_HEAD = re.compile(r"^\s{0,3}(?:#{1,6}\s+\S|\*\*[^*]+\*\*\s*$)", re.M)
_CALL = re.compile(r"(?<![\w.])((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\s*\(")
MAX_TEXT = 20000


@dataclass
class Piece:
    source: str             # advisory | issue | comment
    url: str
    text: str
    code: list[str] = field(default_factory=list)


@dataclass
class Report:
    pieces: list[Piece] = field(default_factory=list)
    cutoff: str | None = None          # comments at or after this time (the fix) are left out
    skipped: list[str] = field(default_factory=list)

    @property
    def code(self) -> list[str]:
        return [c for p in self.pieces for c in p.code]

    def to_dict(self):
        return asdict(self)


def _code_blocks(text: str) -> list[str]:
    return [b.strip() for b in _FENCE.findall(text or "") if b.strip()]


def poc_sections(text: str) -> str:
    """The parts of an advisory text under a PoC / reproduction / details heading."""
    out = []
    for m in _POC_HEAD.finditer(text or ""):
        nxt = _ANY_HEAD.search(text, m.end())
        out.append(text[m.start(): nxt.start() if nxt else len(text)])
    return "\n".join(out)


def _bot(user: dict | None) -> bool:
    u = user or {}
    return u.get("type") == "Bot" or (u.get("login") or "").endswith("[bot]")


def _fix_time(m: S.MultiAdvisory) -> str | None:
    """The earliest fix commit's commit time, else the first fixed release's upload time."""
    times = []
    for u in m.fix_commits:
        g = re.match(r"https?://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})", u)
        if g:
            c = S._get_json(f"{API}/repos/{g[1]}/{g[2]}/commits/{g[3]}") or {}
            t = ((c.get("commit") or {}).get("committer") or {}).get("date")
            if t:
                times.append(t)
    if times:
        return min(times)
    fixed = m.fixed or (m.fixed_versions[0] if m.fixed_versions else None)
    if m.pypi_name and fixed:
        files = ((S._pypi_json(m.pypi_name) or {}).get("releases") or {}).get(fixed) or []
        ups = [f.get("upload_time_iso_8601") for f in files if f.get("upload_time_iso_8601")]
        if ups:
            return min(ups)
    return None


def gather(m: S.MultiAdvisory, repo: str | None = None) -> Report:
    r = Report()
    for src, text in m.descriptions.items():
        sec = poc_sections(text)
        code = _code_blocks(sec or text)
        if sec or code:
            r.pieces.append(Piece("advisory", src, (sec or text)[:MAX_TEXT], code))
    issues = []
    for u in m.references:
        g = _ISSUE.match(u)
        if g and (repo is None or f"{g[1]}/{g[2]}".lower() == repo.lower()):
            issues.append((f"{g[1]}/{g[2]}", int(g[3]), u))
    if not issues:
        return r
    r.cutoff = _fix_time(m)
    for rp, n, url in issues:
        it = S._get_json(f"{API}/repos/{rp}/issues/{n}")
        if not it:
            r.skipped.append(f"{url}: not readable")
            continue
        if r.cutoff and (it.get("created_at") or "") >= r.cutoff:
            r.skipped.append(f"{url}: filed after the fix")    # may name the fixed API (#191 review)
            continue
        body = f"{it.get('title') or ''}\n\n{it.get('body') or ''}"
        r.pieces.append(Piece("issue", url, body[:MAX_TEXT], _code_blocks(body)))
        comments = S._get_json(f"{API}/repos/{rp}/issues/{n}/comments?per_page=100") or []
        for c in comments if isinstance(comments, list) else []:
            if _bot(c.get("user")):
                continue
            if r.cutoff and (c.get("created_at") or "") >= r.cutoff:
                continue                                  # after the fix: may name the fix
            text = c.get("body") or ""
            r.pieces.append(Piece("comment", c.get("html_url") or url, text[:MAX_TEXT], _code_blocks(text)))
    return r


def called(report: Report) -> set[str]:
    """Dotted names called in the report's code (`yaml.full_load`, `repo.git.clone`), and
    in its prose when it has no code."""
    texts = report.code or [p.text for p in report.pieces]
    return {m.group(1) for t in texts for m in _CALL.finditer(t)}


def mentions(report: Report, names: list[str]) -> list[str]:
    """Which of an entry's public names the report calls. A function: a call whose dotted
    name ends with it (`yaml.full_load(`). A method: a call of `Class.method(`, or of
    `.method(` when the class's name appears in the same text (`r = Reference(...)` ...
    `r.create(`). A dunder: the class is called. A bare method name alone is too common."""
    calls = called(report)
    texts = report.code or [p.text for p in report.pieces]
    out = []
    for n in names:
        parts = n.split(".")
        last, owner = parts[-1], (parts[-2] if len(parts) > 1 else "")
        is_method = owner[:1].isupper()
        if last.startswith("__"):
            hit = bool(owner) and any(c == owner or c.endswith("." + owner) for c in calls)
        elif is_method:
            hit = any(c.endswith(f"{owner}.{last}") for c in calls) or (
                any(c.endswith("." + last) for c in calls)
                and any(re.search(rf"\b{re.escape(owner)}\b", t) for t in texts))
        else:
            hit = any(c == last or c.endswith("." + last) for c in calls)
        if hit:
            out.append(n)
    return out
