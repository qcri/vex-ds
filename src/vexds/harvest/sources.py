"""Aggregate what the public advisory sources say about one vulnerability.

Sources, each skipped gracefully when unreachable:
  - CVE.org       record state (PUBLISHED / RESERVED / REJECTED), publication date
  - NVD           description, CWEs, references, publication date
  - OSV           PyPI package, version events, aliases, GIT ranges; followed
                  through GHSA-/PYSEC- aliases; publication date of each record
  - GitHub GHSA   description, CWEs, references, package, publication date
  - GitLab gemnasium-db  often the richest prose, fixed versions

Every publication date found is kept in `dates` ("<source>:<id>" -> YYYY-MM-DD,
UTC day), so the seed can record the earliest public mention (`disclosed`) and
anyone can check how it was chosen. Ported from qcri/vex-ds `tools/enrich/
sources.py` and `tools/cve2seed/advisory.py`. Writes nothing but its cache.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

_TIMEOUT = 30
_UA = {"User-Agent": "vexds-harvest/0.2"}

CVE_STATE = "https://cveawg.mitre.org/api/cve/{cve}"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
OSV = "https://api.osv.dev/v1/vulns/{id}"
GHSA_BY_CVE = "https://api.github.com/advisories?cve_id={cve}"
GHSA_BY_ID = "https://api.github.com/advisories/{ghsa}"
GEMNASIUM = ("https://gitlab.com/gitlab-org/security-products/gemnasium-db/-/raw/"
             "master/pypi/{pkg}/{cve}.yml")
PYPI = "https://pypi.org/pypi/{name}/json"
# gemnasium-db tags nearly every entry with these OWASP "known vulnerable
# component" categories; they are not the advisory's CWE.
GEMNASIUM_BLANKET_CWES = {"CWE-937", "CWE-1035"}

# The user's own cache, not a shared /tmp another user could plant records in.
CACHE_DIR = Path(os.environ.get("VEXDS_HARVEST_CACHE")
                 or Path.home() / ".cache" / "vexds-harvest")
# Part of every cache key: bump it when what is cached changes meaning, so old
# entries (e.g. ones written after a failed fetch, before #30) are not read.
CACHE_VERSION = 5   # 3: records carry `alias_states`; 4: `disputed_by`; 5: the pin prefers a stable
                    # release at or after `introduced`, in PEP 440 order (#84)
# A record not settled yet (some advisory database has not ingested the CVE, or
# no CWE is assigned yet) is reused for this long, then fetched again: a fresh
# CVE must not stay `rejected_buildable` until someone passes --no-cache (#40).
UNSETTLED_TTL_S = 24 * 3600
SETTLED_SOURCES = frozenset({"nvd", "osv", "ghsa"})

# Fetches that failed for a reason other than "not there" (no network, a
# timeout, rate limiting, a server error) during the current `aggregate()`.
# A record built with any of these is not cached: it would say "not found"
# for good about something that was only unreachable.
_failures: list[str] | None = None
RATE_LIMIT_403_HOSTS = {"api.github.com", "services.nvd.nist.gov"}


class tracking_failures:
    """Record the fetch failures of a block (`with tracking_failures() as f:`).
    `aggregate()` uses it; so does the harvest for the fix patches it fetches
    afterwards, so a timed-out patch is a gap and not a silent "no fix"."""

    def __enter__(self) -> list[str]:
        global _failures
        self._outer, _failures = _failures, []
        return _failures

    def __exit__(self, *exc):
        global _failures
        _failures = self._outer
        return False


GITHUB_HOSTS = {"github.com", "api.github.com"}


def _headers(url: str, extra: dict | None = None) -> dict:
    """GITHUB_TOKEN (from the env, never stored) goes to GitHub's own hosts only.

    The host is parsed, not substring-matched: advisory references are
    attacker-influenced, and `https://evil.example/github.com/...` must not get it.
    """
    h = dict(_UA)
    tok = os.environ.get("GITHUB_TOKEN")
    if tok and (urllib.parse.urlsplit(url).hostname or "").lower() in GITHUB_HOSTS:
        h["Authorization"] = f"Bearer {tok}"
    return {**h, **(extra or {})}


def _get(url: str, headers: dict | None = None) -> tuple[int, bytes | None]:
    try:
        hs = _headers(url, headers)
        auth = hs.pop("Authorization", None)
        req = urllib.request.Request(url, headers=hs)
        if auth:
            req.add_unredirected_header("Authorization", auth)
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        # 429 and 5xx anywhere; 403 is how GitHub's and NVD's APIs rate-limit.
        if e.code == 429 or e.code >= 500 or (e.code == 403 and host in RATE_LIMIT_403_HOSTS):
            _note_failure(url, str(e.code))             # rate limit or server error
        return e.code, None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        _note_failure(url, type(e).__name__)
        return 0, None


def _note_failure(url: str, why: str):
    if _failures is not None:
        _failures.append(f"{urllib.parse.urlsplit(url).hostname}: {why}")


def _get_json(url: str, headers: dict | None = None):
    status, body = _get(url, headers)
    if status == 200 and body:
        try:
            return json.loads(body.decode())
        except ValueError:
            return None
    return None


def _day(ts: str | None) -> str | None:
    """'2026-05-08T17:31:10Z' -> '2026-05-08' (all sources report UTC)."""
    if ts and re.match(r"^\d{4}-\d{2}-\d{2}", ts):
        return ts[:10]
    return None


def _norm(name: str | None) -> str:
    """PyPI name normalization (PEP 503): case and -_. are not significant."""
    return re.sub(r"[-_.]+", "-", (name or "").lower())


def _is_semver(v: str) -> bool:
    return bool(re.match(r"^\d+(\.\w+)*$", str(v)))


def _vkey(v: str) -> list[int]:
    return [int(p) if p.isdigit() else 0 for p in re.split(r"[.\-]", v)]


def _prerelease(v: str) -> bool:
    """An alpha, beta, release candidate or dev release (`5.1b1`, `2.0rc1`). Such a release can
    already carry the fix's behaviour (PyYAML 5.1b1 made yaml.load default to FullLoader before 5.1
    fixed CVE-2017-18342), so the pin to build against is a stable release when there is one."""
    from packaging.version import InvalidVersion, Version
    try:
        return Version(v).is_prerelease
    except InvalidVersion:
        return False


def _latest(versions: list[str], *, stable: bool = False) -> str | None:
    """The highest of `versions` in PEP 440 order (`_vkey` reads `1.0b2` as 1.0, so it cannot rank
    pre-releases); with `stable`, among the stable releases only. None when there is none."""
    from packaging.version import InvalidVersion, Version
    ranked = []
    for v in versions:
        try:
            if not (stable and Version(v).is_prerelease):
                ranked.append((Version(v), v))
        except InvalidVersion:
            continue
    return max(ranked)[1] if ranked else None


def _latest_stable(versions: list[str]) -> str | None:
    return _latest(versions, stable=True)


def _below(a: str, b: str, *, or_equal: bool = False) -> bool:
    """`a` before `b` (or the same release, with `or_equal`): in PEP 440 order when both parse,
    so `5.1b1 < 5.1` and `2.1post1 > 2.0.1`; else by `_vkey`, as before (#84 review)."""
    from packaging.version import InvalidVersion, Version
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion:
        va, vb = _vkey(a), _vkey(b)
    return va <= vb if or_equal else va < vb


def _since(versions: list[str], introduced: str | None) -> list[str]:
    """The versions at or after `introduced` (all of them when it is unset or `0`): a release from
    before the flaw is not affected (#84 review)."""
    if not introduced or introduced == "0":
        return list(versions)
    return [v for v in versions if _below(introduced, v, or_equal=True)]


@dataclass
class MultiAdvisory:
    vuln_id: str
    descriptions: dict[str, str] = field(default_factory=dict)  # source -> text
    state: str = ""             # CVE.org: PUBLISHED | RESERVED | REJECTED
    alias_states: dict[str, str] = field(default_factory=dict)   # CVE alias -> its CVE.org state
    withdrawn: bool = False     # OSV withdrew the advisory
    # Sources whose record tags the CVE (or a GHSA's CVE alias) "disputed": CVE.org's
    # `containers.cna.tags`, NVD's `cveTags`. Most disputes are only a tag; the
    # "** DISPUTED" description prefix is the older form.
    disputed_by: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    pypi_name: str | None = None
    pypi_name_from: str | None = None   # where pypi_name came from, when not an advisory's own field
    cpe_product: str | None = None   # NVD CPE product: a last-resort package name, checked
    cpe_vendor: str | None = None
    fetch_failures: list[str] = field(default_factory=list)   # sources that could not be reached
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    version_source: str | None = None
    fixed_versions: list[str] = field(default_factory=list)   # gemnasium
    references: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    fix_commits: list[str] = field(default_factory=list)      # github commit URLs
    git_repos: list[str] = field(default_factory=list)        # "repo|introduced|fixed"
    git_events: dict[str, str] = field(default_factory=dict)  # versions from package-less GIT ranges
    dates: dict[str, str] = field(default_factory=dict)       # "<source>:<id>" -> YYYY-MM-DD
    sources: list[str] = field(default_factory=list)

    def _disputed(self, source: str) -> None:
        if source not in self.disputed_by:
            self.disputed_by.append(source)

    @property
    def merged_text(self) -> str:
        return "\n".join(self.descriptions.values())

    @property
    def advisory_uri(self) -> str:
        if self.vuln_id.startswith("CVE-"):
            return f"https://nvd.nist.gov/vuln/detail/{self.vuln_id}"
        if self.vuln_id.startswith("GHSA-"):
            return f"https://github.com/advisories/{self.vuln_id}"
        return f"https://osv.dev/vulnerability/{self.vuln_id}"

    @property
    def excluded_reason(self) -> str | None:
        """Why this vulnerability must not be built (disputed, withdrawn,
        reserved or rejected records are flagged, never labelled). None = OK."""
        if self.state == "REJECTED":
            return "CVE record is REJECTED"
        if self.state == "RESERVED":
            return "CVE is RESERVED (no qualifying public record yet)"
        rejected = sorted(a for a, st in self.alias_states.items() if st == "REJECTED")
        if rejected:
            return f"CVE alias {', '.join(rejected)} is REJECTED"
        if self.withdrawn:
            return "advisory WITHDRAWN by OSV"
        if self.disputed_by:
            return f"CVE tagged disputed by {', '.join(self.disputed_by)}"
        text = self.merged_text.upper()
        for marker in ("** RESERVED", "** DISPUTED", "** REJECT"):
            if marker in text:
                return f"description marked {marker.strip('* ').title()}"
        return None

    def disclosed(self) -> tuple[str | None, str | None]:
        """(earliest date, its key). Ties go to the entry for vuln_id itself,
        then to the alphabetically first key, so the choice is reproducible."""
        if not self.dates:
            return None, None
        earliest = min(self.dates.values())
        keys = sorted(k for k, d in self.dates.items() if d == earliest)
        own = [k for k in keys if k.endswith(":" + self.vuln_id)]
        return earliest, (own or keys)[0]

    # --- accumulation helpers ---------------------------------------------
    def _add_cwe(self, c: str):
        if c and c.startswith("CWE-") and c not in self.cwe_ids:
            self.cwe_ids.append(c)

    def _add_ref(self, u: str | None):
        if u and u not in self.references:
            self.references.append(u)
        if u and re.search(r"github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40}", u):
            base = u.split("#")[0]
            if base not in self.fix_commits:
                self.fix_commits.append(base)

    def _add_date(self, source: str, ident: str, ts: str | None):
        d = _day(ts)
        if d and ident:
            self.dates[f"{source}:{ident}"] = d

    def _add_alias(self, a: str):
        if a and a != self.vuln_id and a not in self.aliases:
            self.aliases.append(a)


# ------------------------------------------------------------------ pullers

def _pull_cve_state(m: MultiAdvisory, cve_id: str | None = None):
    """CVE.org's record of the advisory's own CVE id or, for a GHSA id, of its CVE
    alias (its date, and its state under `alias_states`: a GHSA whose CVE is
    REJECTED is excluded, as the CVE itself would be)."""
    own = cve_id is None
    cve_id = cve_id or m.vuln_id
    if not cve_id.startswith("CVE-"):
        return
    d = _get_json(CVE_STATE.format(cve=cve_id))
    if d:
        meta = d.get("cveMetadata") or {}
        if own:
            m.state = (meta.get("state") or "").upper()
        else:
            m.alias_states[cve_id] = (meta.get("state") or "").upper()
        m._add_date("cve.org", cve_id, meta.get("datePublished"))
        cna = (d.get("containers") or {}).get("cna") or {}
        if "disputed" in (cna.get("tags") or []):
            m._disputed("cve.org")


def _pull_nvd(m: MultiAdvisory, cve_id: str | None = None):
    cve_id = cve_id or m.vuln_id
    if not cve_id.startswith("CVE-"):
        return
    d = _get_json(NVD.format(cve=cve_id))
    if not d or not d.get("vulnerabilities"):
        return
    cve = d["vulnerabilities"][0].get("cve", {})
    if any("disputed" in (t.get("tags") or []) for t in cve.get("cveTags") or []):
        m._disputed("nvd")
    for x in cve.get("descriptions", []):
        if x.get("lang") == "en":
            m.descriptions.setdefault("nvd", x.get("value", ""))
    for w in cve.get("weaknesses", []):
        for desc in w.get("description", []):
            m._add_cwe(desc.get("value", ""))
    for r in cve.get("references", []):
        m._add_ref(r.get("url"))
    m._add_date("nvd", cve_id, cve.get("published"))
    if "nvd" not in m.sources:
        m.sources.append("nvd")


_CPE_RE = re.compile(r"cpe:2\.3:a:([^:]+):([^:]+):")


def _parse_osv(m: MultiAdvisory, rec: dict):
    rid = rec.get("id", "")
    m._add_date("osv", rid, rec.get("published"))
    if rec.get("withdrawn"):
        m.withdrawn = True
    m.descriptions.setdefault("osv", rec.get("details", "") or rec.get("summary", ""))
    for c in (rec.get("database_specific") or {}).get("cwe_ids", []) or []:
        m._add_cwe(c)
    for a in rec.get("aliases") or []:       # not `related`: those are other vulnerabilities
        m._add_alias(a)
    for aff in rec.get("affected", []):
        pkg = aff.get("package", {})
        eco = pkg.get("ecosystem")
        if eco and eco != "PyPI":
            continue                    # npm, Go, ...: not this seed's versions
        if eco == "PyPI":
            if not m.pypi_name:
                m.pypi_name = pkg.get("name")
            elif _norm(pkg.get("name")) != _norm(m.pypi_name):
                continue                # another PyPI package in the same advisory
        for rng in aff.get("ranges", []):
            ds = rng.get("database_specific") or {}
            cpe = _CPE_RE.search(ds.get("cpe", "") or "")
            if cpe and not m.cpe_product:
                m.cpe_vendor, m.cpe_product = cpe.group(1), cpe.group(2)
            if rng.get("type") == "GIT" and rng.get("repo"):
                intro = next((e["introduced"] for e in rng.get("events", []) if "introduced" in e), None)
                fixed = next((e["fixed"] for e in rng.get("events", []) if "fixed" in e), None)
                spec = f"{rng['repo']}|{intro}|{fixed}"
                if spec not in m.git_repos:
                    m.git_repos.append(spec)
            events = ds.get("extracted_events") or rng.get("events", [])
            if eco != "PyPI":
                # A GIT range names a repository, not this package: a CVE record can
                # list another project's repo. Used only where PyPI data says nothing.
                for ev in events:
                    for k in ("introduced", "fixed", "last_affected"):
                        if k in ev and _is_semver(ev[k]):
                            m.git_events.setdefault(k, ev[k])
                continue
            for ev in events:
                if "introduced" in ev and m.introduced is None and _is_semver(ev["introduced"]):
                    m.introduced = ev["introduced"]
                if "fixed" in ev and _is_semver(ev["fixed"]):
                    m.fixed = m.fixed or ev["fixed"]
                if "last_affected" in ev and _is_semver(ev["last_affected"]):
                    m.last_affected = ev["last_affected"]
        vers = [v for v in aff.get("versions", []) if _is_semver(v)] if eco == "PyPI" else []
        if vers and m.last_affected is None:
            stable = _latest_stable(vers)
            m.last_affected = stable or _latest(vers) or max(vers, key=_vkey)
            m.version_source = "osv: newest listed affected version" + ("" if stable else " (a pre-release)")
    for r in rec.get("references", []):
        m._add_ref(r.get("url"))


def _pull_osv(m: MultiAdvisory):
    rec = _get_json(OSV.format(id=m.vuln_id))
    if rec:
        _parse_osv(m, rec)
        m.sources.append("osv")


def _follow_osv_aliases(m: MultiAdvisory):
    """GHSA/PYSEC aliases (from OSV or GitHub) have their own OSV records: the
    PyPI-ecosystem ones carry the package, SemVer events and a publication date."""
    for a in list(m.aliases):
        if a.startswith(("GHSA-", "PYSEC-")) and f"osv:{a}" not in m.dates:
            extra = _get_json(OSV.format(id=a))
            if extra:
                _parse_osv(m, extra)


def _parse_ghsa(m: MultiAdvisory, a: dict):
    if a.get("description"):
        m.descriptions["ghsa"] = a["description"]
    for c in (a.get("cwes") or []):
        m._add_cwe(c.get("cwe_id", ""))
    for r in (a.get("references") or []):
        m._add_ref(r if isinstance(r, str) else r.get("url"))
    for v in (a.get("vulnerabilities") or []):
        pkg = v.get("package") or {}
        if pkg.get("ecosystem", "").lower() == "pip" and not m.pypi_name:
            m.pypi_name = pkg.get("name")
    gid = a.get("ghsa_id")
    if gid:
        m._add_alias(gid)
        m._add_date("ghsa", gid, a.get("published_at"))
    if a.get("cve_id"):
        m._add_alias(a["cve_id"])


def _pull_ghsa(m: MultiAdvisory):
    hdr = {"Accept": "application/vnd.github+json"}
    if m.vuln_id.startswith("CVE-"):
        arr = _get_json(GHSA_BY_CVE.format(cve=m.vuln_id), headers=hdr)
        recs = arr if isinstance(arr, list) else []
    elif m.vuln_id.startswith("GHSA-"):
        one = _get_json(GHSA_BY_ID.format(ghsa=m.vuln_id), headers=hdr)
        recs = [one] if isinstance(one, dict) else []
    else:
        recs = []
    for a in recs:
        _parse_ghsa(m, a)
    if recs:
        m.sources.append("ghsa")


def _pypi_json(name: str):
    return _get_json(PYPI.format(name=name))


# The host must be github.com itself (not `notgithub.com`).
_GH_REPO = re.compile(r"(?<![\w.-])(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)


def _github_repos(urls) -> set[str]:
    out = set()
    for u in urls:
        for owner, repo in _GH_REPO.findall(u or ""):
            out.add(f"{owner}/{repo.removesuffix('.git')}".lower())
    return out


def _accept_cpe_product(m: MultiAdvisory):
    """Use NVD's CPE product as the PyPI name only when PyPI has a project of
    that name whose repository is one the advisory points to. The CPE product is
    vendor/product naming: on its own it can name a non-Python product, and
    `--resolve` would then build an unrelated PyPI package of that name."""
    info = (_pypi_json(m.cpe_product) or {}).get("info") or {}
    if not info:
        return
    urls = [*(info.get("project_urls") or {}).values(), info.get("home_page"), info.get("download_url")]
    project = _github_repos(urls)
    advisory = _github_repos([*m.references, *m.fix_commits, *(r.split("|")[0] for r in m.git_repos)])
    name = info.get("name") or m.cpe_product
    if project & advisory:
        m.pypi_name = name
        m.pypi_name_from = (f"NVD CPE product; the PyPI project's repository "
                            f"{sorted(project & advisory)[0]} is the advisory's")
        return
    # A PyPI project that links no GitHub repository (ply: only dabeaz.com/ply):
    # accept it when the advisory points to <cpe vendor>/<product> on GitHub and
    # the project's own pages are the vendor's.
    vendor = (m.cpe_vendor or "").lower()
    # The vendor must be a whole host label or path segment of the project's pages
    # (`dabeaz.com/ply`), not a substring, and not the top-level domain: vendor `io`
    # must not match `someone-else.io`.
    own_pages = set()
    for u in urls:
        if u:
            parts = urllib.parse.urlsplit(u)
            own_pages |= set((parts.hostname or "").lower().split(".")[:-1]) - {"www"}
            own_pages |= {seg.lower() for seg in parts.path.split("/") if seg}
    if (not project and vendor and f"{vendor}/{m.cpe_product.lower()}" in advisory
            and vendor in own_pages):
        m.pypi_name = name
        m.pypi_name_from = (f"NVD CPE {vendor}:{m.cpe_product}; the advisory's repository is "
                            f"{vendor}/{m.cpe_product} and the PyPI project's pages are the vendor's")


def _pull_gemnasium(m: MultiAdvisory):
    if not m.pypi_name or not m.vuln_id.startswith("CVE-"):
        return
    info = _pypi_json(m.pypi_name) or {}
    canon = (info.get("info") or {}).get("name") or m.pypi_name
    # gemnasium slugs are case-sensitive; try the canonical name and variants.
    for pkg in dict.fromkeys([canon, m.pypi_name, m.pypi_name.title(), m.pypi_name.lower()]):
        status, body = _get(GEMNASIUM.format(pkg=pkg, cve=m.vuln_id))
        if status != 200 or not body:
            continue
        try:
            y = yaml.safe_load(body.decode()) or {}
        except yaml.YAMLError:
            continue
        if y.get("description"):
            m.descriptions["gemnasium"] = y["description"]
        for c in (y.get("cwe_ids") or []):
            if c not in GEMNASIUM_BLANKET_CWES:
                m._add_cwe(c)
        for fv in (y.get("fixed_versions") or []):
            if fv not in m.fixed_versions:
                m.fixed_versions.append(fv)
        for u in (y.get("urls") or []):
            m._add_ref(u)
        m.sources.append("gemnasium")
        return


def _resolve_pin(m: MultiAdvisory):
    """The version to build against: the last affected release. Never invented.

    Order: OSV last_affected / newest listed version (PyPI entries; a package-less
    GIT range's last_affected only when it is a PyPI release) -> highest PyPI release
    below the fix -> latest PyPI release when no fix exists (provisional) ->
    unset, for a human to fill.
    """
    releases = [v for v in ((_pypi_json(m.pypi_name) or {}).get("releases") or {}) if _is_semver(v)] \
        if m.pypi_name else []
    git = {k: v for k, v in m.git_events.items() if v in releases}   # a tag of this package
    m.introduced = m.introduced or git.get("introduced")
    m.fixed = m.fixed or git.get("fixed")
    fixed = m.fixed or (m.fixed_versions[0] if m.fixed_versions else None)
    if m.last_affected is None and git.get("last_affected"):
        m.last_affected = git["last_affected"]
        m.version_source = "osv: last affected version (git range)"
    if m.last_affected and fixed and not _below(m.last_affected, fixed):
        m.last_affected = m.version_source = None      # a pin at or above the fix is not affected
    if m.last_affected and _prerelease(m.last_affected) and releases:
        # a pre-release may already behave like the fix: the highest stable release at or below it,
        # not one from before the flaw; none left keeps the pre-release
        stable = _latest_stable(_since([v for v in releases if _below(v, m.last_affected, or_equal=True)],
                                       m.introduced))
        if stable:
            m.version_source = (f"{m.version_source or 'osv: last affected version'} {m.last_affected}, a "
                                f"pre-release; the highest stable release at or below it")
            m.last_affected = stable
    if m.last_affected:
        m.version_source = m.version_source or "osv: last affected version"
        return
    if not m.pypi_name:
        return
    if fixed:
        below = _since([v for v in releases if _below(v, fixed)], m.introduced)
        if below:
            stable = _latest_stable(below)
            m.last_affected = stable or _latest(below) or max(below, key=_vkey)
            m.version_source = f"pypi: highest {'stable ' if stable else ''}release below fixed {fixed}"
    elif m.introduced and releases:
        m.last_affected = max(releases, key=_vkey)
        m.version_source = "pypi: latest release (provisional, no fix boundary)"


# Why a harvested seed has no `library.fixed_version` (the fixed run is then unavailable).
# The first words of its provenance source, `UNSET (<case>): <detail>`.
FIXED_NO_FIX = "no fix"
FIXED_COMMIT_ONLY = "fix only as a commit"
FIXED_NOT_ON_PYPI = "fixed release not on PyPI"


def _same_release(a: str, b: str) -> bool:
    """`5.0` and `5.0.0` are one release (PEP 440); unparseable versions compare as text."""
    from packaging.version import InvalidVersion, Version
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


def _fix_commits(m: MultiAdvisory) -> list[str]:
    """The commits the advisories name as the fix: commit links in their references, and the
    `fixed` event of a repository range."""
    out = list(m.fix_commits)
    for spec in m.git_repos:
        repo, _, fixed = spec.rsplit("|", 2)
        if fixed and fixed != "None":
            url = f"{repo.rstrip('/')}/commit/{fixed}"
            if not any(fixed in c for c in out):
                out.append(url)
    return out


def fixed_release(m: MultiAdvisory) -> tuple[str | None, str]:
    """The release the fixed image installs (`library.fixed_version`) and where it came
    from, for its provenance.

    The advisories' first fixed release (OSV, else gemnasium), when PyPI has it: the fixed
    image installs `lib==fixed_version`, so a release PyPI lacks cannot be built. Only an
    advisory-named release counts (decision 23, #42 review): no later release stands in.
    With none, the version is None and the text says why (`UNSET (<case>): ...`, a case
    from FIXED_NO_FIX, FIXED_COMMIT_ONLY, FIXED_NOT_ON_PYPI), so an empty fixed_version is
    never silent. A fix that is only a commit is not installed from the repository.
    """
    named = m.fixed or (m.fixed_versions[0] if m.fixed_versions else None)
    commits = _fix_commits(m)
    commit_note = f"; the fix is in {', '.join(commits[:3])}" if commits else ""
    if named:
        info = _pypi_json(m.pypi_name) if m.pypi_name else None
        releases = list((info or {}).get("releases") or {})
        if info is None:
            return named, ("advisory fix boundary; NOT checked on PyPI (its release list "
                           "could not be read)")
        match = next((r for r in releases if _same_release(r, named)), None)
        if match:
            return match, "advisory fix boundary, a release on PyPI"
        shown = ", ".join(sorted(releases, key=_vkey)[-8:]) or "none"
        return None, (f"UNSET ({FIXED_NOT_ON_PYPI}): the advisories' fixed release {named} is "
                      f"not on PyPI (latest releases there: {shown}){commit_note}")
    if commits:
        return None, (f"UNSET ({FIXED_COMMIT_ONLY}): no advisory names a fixed release"
                      f"{commit_note}")
    return None, f"UNSET ({FIXED_NO_FIX}): no advisory names a fixed release or a fix commit"


#: Why the harvester writes no seed for a CVE (`vexds seed harvest`'s harvest.json, `skipped`).
SKIP_NO_FIX = "no fix"


def no_fix_skip(h) -> dict | None:
    """The skip record of a harvest with neither a fixed release on PyPI nor a fix commit
    to install (Jawed, 2026-12-13): the seed is not written, since the gate rejects a
    sample with no fixed-version reading. {"reason": "no fix", "case": <the UNSET case>,
    "detail": <the provenance text>}; None when there is a fix to install, or when the
    harvest says nothing about it."""
    why = getattr(h, "fixed_version_from", None) or ""
    if getattr(h, "fixed_version", None) or getattr(h, "fixed_commit", None) or not why.startswith("UNSET ("):
        return None
    return {"reason": SKIP_NO_FIX, "case": why[len("UNSET ("):why.index(")")], "detail": why}


_COMMIT_URL = re.compile(r"(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/commit/([0-9a-f]{40})\b", re.I)


def fixed_commit(m: MultiAdvisory) -> tuple[dict | None, str | None]:
    """The fix as a commit (`library.fixed_commit`: {repo, commit}) and its provenance,
    for a seed whose fixed release PyPI lacks or that has only a fix commit (Jawed,
    2026-12-10). The fixed image then installs `<dist> @ git+<repo>@<commit>`.

    First the `fixed` event of an OSV repository range (the advisory's own boundary),
    then a commit link in the references; only full hashes; when PyPI names the
    project's GitHub repository, only commits in it (a reference can be another
    project's: linuxfabrik's monitoring-plugins). (None, None) when there is none.
    """
    cands: list[tuple[str, str, str]] = []
    for spec in m.git_repos:
        repo, _, fixed = spec.rsplit("|", 2)
        if re.fullmatch(r"[0-9a-f]{40}", fixed or "") and repo.startswith("https://"):
            cands.append((repo.rstrip("/").removesuffix(".git"), fixed, "the fixed event of the OSV repository range"))
    for url in m.fix_commits:
        if (c := _COMMIT_URL.match(url or "")):
            cands.append((c.group(1), c.group(2).lower(), "a fix commit linked from the advisories"))
    info = (_pypi_json(m.pypi_name) or {}).get("info") or {} if m.pypi_name else {}
    own = _github_repos([info.get("home_page"), *((info.get("project_urls") or {}).values())])
    if own:
        cands = [c for c in cands if (r := _github_repos([c[0]])) and r <= own]
    if not cands:
        return None, None
    repo, sha, how = cands[0]
    note = (f"{how}; the fix has no PyPI release, so the fixed image installs this commit "
            f"(git+{repo}@{sha})" + ("; the repository is the one PyPI names" if own else
                                     "; NOT checked against the PyPI project's repository"))
    return {"repo": repo, "commit": sha}, note


# ------------------------------------------------------------------ entry

def _cache_file(vuln_id: str) -> Path:
    return CACHE_DIR / f"{vuln_id}.v{CACHE_VERSION}.json"


def settled(m: MultiAdvisory) -> bool:
    """NVD, OSV and GitHub have all answered and a CWE is assigned: refetching
    would not change the record. Anything else may still fill in."""
    return bool(m.cwe_ids) and SETTLED_SOURCES <= set(m.sources)


# The id becomes a cache file name (and a seed id): only the known shapes.
_VULN_ID = re.compile(r"CVE-\d{4}-\d{4,}|GHSA(-[a-z0-9]{4}){3}|PYSEC-\d{4}-\d+|AIKIDO-\d{4}-\d+")


def aggregate(vuln_id: str, use_cache: bool = True) -> MultiAdvisory:
    vuln_id = vuln_id.strip().upper()
    if vuln_id.startswith("GHSA-"):
        vuln_id = "GHSA-" + vuln_id[5:].lower()
    if not _VULN_ID.fullmatch(vuln_id):
        raise ValueError(f"not a CVE, GHSA, PYSEC or AIKIDO id: {vuln_id!r}")
    f = _cache_file(vuln_id)
    if use_cache and f.exists():
        try:
            cached = MultiAdvisory(**json.loads(f.read_text()))
            if settled(cached) or time.time() - f.stat().st_mtime < UNSETTLED_TTL_S:
                return cached
        except (ValueError, TypeError, OSError):
            pass
    with tracking_failures() as failures:
        m = MultiAdvisory(vuln_id=vuln_id)
        _pull_cve_state(m)
        _pull_nvd(m)
        _pull_osv(m)
        _pull_ghsa(m)
        _follow_osv_aliases(m)
        if not vuln_id.startswith("CVE-"):
            # A GHSA (or PYSEC) id: its CVE alias's CVE.org and NVD records carry
            # dates of their own, and `disclosed` must be the earliest of all.
            for a in [x for x in m.aliases if x.startswith("CVE-")]:
                _pull_cve_state(m, a)
                _pull_nvd(m, a)
        if m.pypi_name is None and m.cpe_product:
            _accept_cpe_product(m)
        _pull_gemnasium(m)
        _resolve_pin(m)
        m.fetch_failures = sorted(set(failures))
    # Not cached: a record built with a failed fetch, and one that found no PyPI
    # package (an advisory OSV or GitHub has not ingested yet answers 404, and the
    # post-cutoff CVEs issue 9 needs are exactly those). Both are cheap to refetch.
    # A record with a package that is not `settled` is cached, but reused only for
    # UNSETTLED_TTL_S.
    if not m.fetch_failures and m.pypi_name:
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            f.write_text(json.dumps(asdict(m)))
        except OSError:
            pass
    return m
