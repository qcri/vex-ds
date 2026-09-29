"""One vulnerability -> the facts a seed needs, before choosing a file format.

`harvest(vuln_id)` runs the whole offline step once: aggregate the advisories,
read the fix commit, infer the class, rank c.api candidates, and apply the
selection gate. Both writers (legacy single file, schema v2) consume the
resulting `Harvest`, so the two formats cannot disagree on a fact.

The selection gate (ported from qcri/vex-ds `tools/enrich/eligible.py`) does not
drop anything. Each vulnerability lands in one pile:
  eligible            PyPI target + supported class + c.api at medium+ confidence
  rejected_buildable  a PyPI target with a class or a c.api, but not both
  not_buildable       not a PyPI target, or nothing to anchor on
  excluded_status     reserved, rejected, withdrawn or disputed: never built
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .capi import import_names, propose, reanchor
from .classify import infer, profile_for
from .fixcommit import extract, gather_patches
from .sources import aggregate

DEFAULT_PYTHON = "3.11"
DEFAULT_CANARY = "/tmp/vexds_pwned"


@dataclass
class Candidate:
    name: str
    confidence: str
    why: str


@dataclass
class Harvest:
    vuln_id: str
    seed_id: str
    pypi_name: str | None
    import_name: str | None            # top-level module, e.g. yaml for pyyaml
    affected_version: str | None
    version_source: str | None
    fixed_version: str | None
    introduced: str | None
    advisory_uri: str
    aliases: list[str]
    cwe: list[str]                     # exactly as the advisories list them
    category: str | None
    category_from: str | None          # "reported CWE" | "advisory prose" | None
    inferred_cwe: str | None
    class_evidence: list[str]
    capi: list[Candidate]              # ranked; capi[0] is the pick
    module: str | None
    safe_alternatives: list[str]
    kind: str
    effect: str
    vstat_engine: str
    dates: dict[str, str]              # "<source>:<id>" -> YYYY-MM-DD
    disclosed: str | None
    disclosed_by: str | None
    excluded_reason: str | None
    disposition: str
    gaps: list[str]
    sources: list[str]
    fix_commits: list[str] = field(default_factory=list)

    @property
    def top(self) -> Candidate | None:
        return self.capi[0] if self.capi else None

    @property
    def witness(self) -> str:
        return "ssrf_canary" if self.kind == "server_side_request_forgery" else "filesystem"

    @property
    def vstat_mode(self) -> str:
        # Deserialization sinks are usually file-mediated, where static taint is
        # blind (see VStatSpec.mode): V_stat is recorded but not required.
        return "advisory" if self.kind == "deserialization_rce" else "hard"


def _module_of(fq: str, import_name: str | None) -> str | None:
    """`pkg.mod.func` -> `pkg.mod`; a `Class.method` or bare name -> the package."""
    if "." in fq and fq.split(".")[0][:1].islower():
        return fq.rsplit(".", 1)[0]
    return import_name


def _disposition(m, category, top, excluded) -> tuple[str, list[str]]:
    if excluded:
        return "excluded_status", [excluded]
    if not m.pypi_name:
        return "not_buildable", ["not a Python/PyPI target"]
    c1 = category is not None
    c2 = bool(top and top.confidence() in ("high", "medium"))
    if c1 and c2:
        return "eligible", []
    gaps = []
    if not c1:
        gaps.append(f"needs a mutation class for CWE {m.cwe_ids or 'none reported'}")
    if not c2:
        gaps.append("needs a confident c.api (manual/recon or a linked fix commit)")
    if m.cwe_ids or top:
        return "rejected_buildable", gaps
    return "not_buildable", ["PyPI package but no CWE and no c.api candidate"]


def harvest(vuln_id: str, use_cache: bool = True) -> Harvest:
    m = aggregate(vuln_id, use_cache=use_cache)
    patches = gather_patches(m)
    fix = extract(patches)
    cls = infer(m.merged_text, m.cwe_ids)
    category = cls["category"]
    own = import_names(m.pypi_name, fix)
    ranked = reanchor(propose(m.merged_text, "\n".join(patches), fix, category), fix, own)
    prof = profile_for(category, cls["inferred_cwe"], m.cwe_ids)
    top = ranked[0] if ranked else None
    excluded = m.excluded_reason
    disposition, gaps = _disposition(m, category, top, excluded)
    import_name = own[0] if own else None
    disclosed, disclosed_by = m.disclosed()

    return Harvest(
        vuln_id=m.vuln_id,
        seed_id=f"{(m.pypi_name or 'pkg').lower()}-{m.vuln_id.lower()}",
        pypi_name=m.pypi_name,
        import_name=import_name,
        affected_version=m.last_affected,
        version_source=m.version_source,
        fixed_version=m.fixed or (m.fixed_versions[0] if m.fixed_versions else None),
        introduced=m.introduced,
        advisory_uri=m.advisory_uri,
        aliases=list(m.aliases),
        cwe=list(m.cwe_ids),
        category=category,
        category_from=cls["category_from"],
        inferred_cwe=cls["inferred_cwe"],
        class_evidence=cls["evidence"],
        capi=[Candidate(c.name, c.confidence(), c.why()) for c in ranked[:6]],
        module=_module_of(top.name, import_name) if top else import_name,
        safe_alternatives=prof["safe"],
        kind=prof["kind"],
        effect=prof["effect"],
        vstat_engine=prof["vstat"],
        dates=dict(sorted(m.dates.items())),
        disclosed=disclosed,
        disclosed_by=disclosed_by,
        excluded_reason=excluded,
        disposition=disposition,
        gaps=gaps,
        sources=list(m.sources),
        fix_commits=list(m.fix_commits),
    )
