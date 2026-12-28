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
  incomplete          a source or a fix patch could not be fetched: harvest again
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .capi import Cand, ground, import_names, is_raw_sink, propose, reanchor
from .classify import file_effect, infer, profile_for
from .fixcommit import extract, gather_patches
from .sources import aggregate, fixed_commit, fixed_release

DEFAULT_PYTHON = "3.11"
DEFAULT_CANARY = "/tmp/vexds_pwned"   # current format only; schema v2 has no canary


def fq_call_form(name: str, module: str | None = None, qualname: str | None = None,
                 via_class: str | None = None) -> str | None:
    """The c.api in the form V_spec, the mutations and V_stat match: two parts,
    `Head.name`. A method keeps its class (`PyJWS.decode`); a function or class
    takes the last segment of the module a consumer imports it from
    (`yaml.load`, `jwt.PyJWKClient`, `utils.algo_from_pickle`). None when no
    module is known."""
    # The name the app writes comes first. A dotted pick keeps its own form: a
    # method its class (an inherited method would otherwise resolve to its base
    # class, CliCallTemplate.json -> BaseModel.json), a function its module
    # (`jwt.decode`, not the resolved `PyJWS.decode`, which V_spec would not find
    # in the app). A bare name the resolver reached as an attribute of `module`
    # is called as `<module>.name`: its qualname's class says where the object
    # was defined (jwt.decode is a bound PyJWT.decode), not how the app spells it
    # (#39 review). A bare name it reached only inside a class (`via_class`, the
    # resolver's step 3) is a method: it keeps its defining class
    # (FullConstructor.construct_python_object_apply, #43 review).
    parts = name.split(".")
    if len(parts) >= 2:
        if parts[-2][:1].isupper():
            return ".".join(parts[-2:])
        head = (module or "").split(".")[-1] or parts[-2]
        return f"{head}.{parts[-1]}"
    if via_class:
        q = (qualname or "").split(".")
        cls = q[-2] if len(q) >= 2 and q[-2][:1].isupper() else via_class
        return f"{cls}.{name}"
    head = (module or "").split(".")[-1]
    return f"{head}.{name}" if head else None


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
    effect: str | None      # None: a path CWE whose advisory says neither read nor write
    vstat_engine: str
    dates: dict[str, str]              # "<source>:<id>" -> YYYY-MM-DD
    disclosed: str | None
    disclosed_by: str | None
    excluded_reason: str | None
    disposition: str
    gaps: list[str]
    sources: list[str]
    fix_commits: list[str] = field(default_factory=list)
    # Where fixed_version came from, or why it is None (sources.fixed_release)
    fixed_version_from: str | None = None
    # The fix as a commit ({repo, commit}) when no fixed release is on PyPI, and where it came from
    fixed_commit: dict | None = None
    fixed_commit_from: str | None = None
    pypi_name_from: str | None = None   # set when the name came from NVD's CPE product
    # --resolve: the pick checked against the installed library
    resolved: dict | None = None       # {found, module, qualname, file} for capi[0]
    resolve_failed: list[str] = field(default_factory=list)   # probes that could not run
    fq_call: str | None = None         # capi[0] as `Head.name` (see fq_call_form)
    fq_call_head_from: str | None = None   # where the head came from
    # --check-kind (implied by --judge): what the candidates are in the affected wheel
    kind_check: str | None = None      # what was read, or why the check did not run
    kind_rejected: list[dict] = field(default_factory=list)   # {name, kind, reason, top, named, in_fix}, dropped
    kind_flagged: list[dict] = field(default_factory=list)    # {name, kind, reason}: kept, but not found statically
    fq_call_kind: dict | None = None   # {kind, reason, keep} of the written fq_call
    # A path CWE's effect from the advisory prose (classify.file_effect): read | write | None
    file_effect: str | None = None
    file_effect_from: str | None = None
    library_reach_function: str | None = None
    # --judge: the LLM re-rank
    judge: dict | None = None          # {model, prompt_sha, same_model_as_synth, why, ...}
    # --safe-alt: what the seed's own fix says to use instead (issue #18)
    safe_alt: dict | None = None       # {note, alternatives: [{name, verified, where}], fix_sources, model, ...}
    safe_alternatives_from: str = "class default"
    recipe: dict | None = None          # make_recipe()'s result (#54); used only when verified
    # the advisories' descriptions, deduplicated: the seed's advisory.description
    advisory_text: str = ""
    db_engines: dict | None = None      # CWE-89 only: dbengine.detect() {engines, evidence}

    @property
    def top(self) -> Candidate | None:
        return self.capi[0] if self.capi else None

    @property
    def witness(self) -> str:
        # SSRF is observed on the canary service; a path traversal that READS on the
        # planted file (`file_read`, #98: a read writes nothing, so fs_region never sees
        # it; harvest scale review 2026-12-16); everything else as a new file in the
        # watched directory (an exec's command writes one).
        if "CWE-918" in self.cwe:
            return "ssrf_canary"
        return "file_read" if self.file_effect == "read" else "filesystem"

    @property
    def witness_guessed(self) -> bool:
        """A path CWE whose advisory says neither read nor write: the witness is a guess,
        so verification.yaml lists it as a draft (#187 review)."""
        return ("CWE-918" not in self.cwe and self.file_effect is None
                and bool(self.file_effect_from) and self.file_effect_from != "not a path CWE")

    @property
    def witness_from(self) -> str:
        """The witness's provenance source."""
        if "CWE-918" in self.cwe:
            return "CWE-918 -> ssrf_canary"
        if self.file_effect == "read":
            return f"a path CWE that reads -> file_read: {self.file_effect_from}"
        if self.file_effect == "write":
            return f"a path CWE that writes -> filesystem: {self.file_effect_from}"
        if self.witness_guessed:
            return f"filesystem, GUESSED (check it: a read needs file_read): {self.file_effect_from}"
        return "not SSRF nor a path CWE -> filesystem"


def _module_of(fq: str, import_name: str | None) -> str | None:
    """`pkg.mod.func` -> `pkg.mod`; a `Class.method` or bare name -> the package."""
    if "." in fq and fq.split(".")[0][:1].islower():
        return fq.rsplit(".", 1)[0]
    return import_name


def _disposition(m, category, top, excluded, judged: bool = False,
                 own: list[str] | None = None, abstained: str | None = None,
                 kind_problem: str | None = None, kind_dropped: str | None = None) -> tuple[str, list[str]]:
    """`abstained`: the judge's reason when it found no candidate to be the entry
    point; `kind_problem`: why the written sink.fq_call cannot be one (harvest/kind.py);
    `kind_dropped`: the kind check dropped a candidate that mattered (the top pick, or named
    in the advisory, or changed by the fix), so the pick is a later one. Each keeps the CVE
    from being eligible (it goes to a person, not to a build)."""
    if excluded:
        return "excluded_status", [excluded]
    if m.fetch_failures:
        # A partial harvest is never eligible (`--eligible-only` must not write it):
        # the missing source may hold the fix commit, a CWE or an earlier date.
        return "incomplete", ["some sources could not be reached, so this result is not cached "
                              f"and not eligible; harvest again later: {', '.join(m.fetch_failures)}"]
    if not m.pypi_name:
        return "not_buildable", ["not a Python/PyPI target"]
    c1 = category is not None
    # A judged pick that is a real public API counts as confident.
    c2 = bool(top and (top.confidence() in ("high", "medium") or (judged and top.public_api)))
    # A raw sink (pickle.loads, eval) is not the library's code: it fires on every
    # version, so it is never a confident c.api (see capi.reanchor).
    raw = bool(top and not top.reanchored_from and is_raw_sink(top.name, own))
    c2 = c2 and not raw and abstained is None and kind_problem is None and kind_dropped is None
    if c1 and c2:
        return "eligible", []
    gaps = []
    if not c1:
        gaps.append(f"needs a mutation class for CWE {m.cwe_ids or 'none reported'}")
    if abstained is not None:
        gaps.append(f"the LLM judge found no candidate to be the public entry point: {abstained}")
    if kind_dropped is not None:
        gaps.append(kind_dropped)
    if kind_problem is not None:
        gaps.append(kind_problem)
    elif raw:
        gaps.append(f"c.api {top.name} is a raw sink, not the library's own function")
    elif not c2 and abstained is None and kind_dropped is None:     # those gaps already say why
        gaps.append("needs a confident c.api (manual/recon or a linked fix commit)")
    if m.cwe_ids or top:
        return "rejected_buildable", gaps
    return "not_buildable", ["PyPI package but no CWE and no c.api candidate"]


def _check_kinds(pypi_name, version, ranked: list[Cand]):
    """Drop the candidates that cannot be an entry point, by what they are in the affected
    release's wheel (harvest/kind.py). Returns (kept, the index or None, a note when the
    check could not run, the dropped ones as {name, kind, reason}). No wheel or no code in
    it (a meta package such as apache-airflow): nothing is dropped, and the note says so.
    `not_found` is a flag, not a drop: the check is static, and a name made at run time
    (a module __getattr__, a generated class) reads as missing. A flagged pick is still
    caught by the check of the written sink.fq_call."""
    if not (pypi_name and version):
        return ranked, None, "not run: no package or affected version", []
    from . import kind as K
    from .vulnfuncs import is_test_path, release_files, wheel_programs
    files = release_files(pypi_name, version)
    ix = K.build_index(files, skip=is_test_path) if files else None
    if ix is None or not (ix.funcs or ix.classes):
        programs = wheel_programs(pypi_name, version) if not files else []
        if programs:
            # A compiled program packaged for pip: nothing to import, so no candidate is an
            # entry point (the names came from the advisory, e.g. subprocess.run).
            why = (f"no Python API: the {pypi_name}=={version} wheel installs only the program(s) "
                   f"{', '.join(programs)}")
            for c in ranked:
                c.kind = "no_python_api"
            return [], None, why, [{"name": c.name, "kind": "no_python_api", "reason": why} for c in ranked]
        if not files:
            return ranked, None, (f"not run: no wheel of {pypi_name}=={version} could be read "
                                  "(sdist only, or not on PyPI)"), []
        return ranked, None, f"not run: no Python code in the wheel of {pypi_name}=={version}", []
    kept, dropped = [], []
    for i, c in enumerate(ranked):
        k = K.symbol_kind(c.name, ix)
        c.kind = k.kind
        if k.keep or k.kind == "not_found":
            kept.append(c)
        else:
            dropped.append({"name": c.name, "kind": k.kind, "reason": k.reason, "top": i == 0,
                            "named": bool(c.in_prose_dotted or c.in_prose_near), "in_fix": bool(c.in_fix)})
    return kept, ix, f"{pypi_name}=={version} wheel", dropped


def _dropped_gap(dropped: list[dict], pick: str | None, own: list[str] | None = None) -> str | None:
    """The gap for a drop that mattered: the heuristic's top pick, a name the advisory
    gives, or a function the fix changed. The check may be wrong about it (it is static),
    and the pick is then a later candidate, so a person decides. A raw stdlib sink the
    advisory names (pickle.loads) is not one: it is never the library's entry point."""
    hits = [d for d in dropped if (d.get("top") or d.get("named") or d.get("in_fix"))
            and not is_raw_sink(d["name"], own)]
    if not hits:
        return None
    def why(d):
        return ", ".join(w for w, on in (("the top candidate", d.get("top")), ("named in the advisory", d.get("named")),
                                         ("changed by the fix", d.get("in_fix"))) if on)
    listed = "; ".join(f"{d['name']} ({why(d)}): {d['kind']}, {d['reason']}" for d in hits[:3])
    return (f"the kind check dropped {listed}; the pick is {pick or 'none'}: check that the drop is right "
            "before building")


def _visibility(c: Cand) -> str:
    if c.public_api:
        return "public"
    if c.unresolved:
        return "not-in-package"
    if c.name.split(".")[-1].startswith("_"):
        return "private"
    return "unknown"


def _judge(m, category, ranked: list[Cand], purl: str | None, version: str | None,
           use_cache: bool = True):
    """Rich candidate records -> the LLM judge -> the re-ranked list and its verdict."""
    from . import judge, resolve
    tokens = set(m.merged_text.replace("(", " ").replace(")", " ").split())
    records = []
    for c in ranked[:judge.TOPK]:
        rec = {"name": c.name, "visibility": _visibility(c), "changed_by_fix": c.in_fix,
               **({"kind": c.kind} if c.kind else {}),
               "named_in_advisory": c.name in tokens or c.name.split(".")[-1] in tokens}
        if purl and version and rec["visibility"] != "not-in-package":
            sig = resolve.signature(purl, version, c.name)
            if sig:
                rec["signature"] = sig
        records.append(rec)
    # Asked even about one candidate: it may be no entry point at all (nbconvert's only
    # candidate was os.path.join), and the judge can now say so.
    if not records:
        return ranked, None
    v = judge.rank(m.vuln_id, category, judge.dedup_advisory(m.descriptions), records,
                   use_cache=use_cache)
    if v.abstained:
        # No candidate is the entry point: keep the heuristic order, which never counts
        # as judged; the disposition sends the CVE to a person.
        return ranked, v
    by_name = {c.name: c for c in ranked}
    order = [by_name[n] for n in v.ranking if n in by_name]
    order += [c for c in ranked if c.name not in set(v.ranking)]
    return order, v


def _db_engines(cwes, dist: str | None, version: str | None) -> dict | None:
    """For a SQL-injection seed, the database engines the library uses or supports (#190: V_dyn's
    SQL effect starts with SQLite). None for other CWEs; {"engines": [], "error": ...} if unread."""
    from . import dbengine
    if not dbengine.is_sql_injection(cwes) or not dist or not version:
        return None
    try:
        return dbengine.detect(dist, version)
    except Exception as e:                       # the seed is still written, without the engines
        return {"engines": [], "evidence": [], "error": f"{type(e).__name__}: {e}"[:200]}


def _advisory_text(m) -> str:
    """The advisories' descriptions, deduplicated and capped (`judge.dedup_advisory`)."""
    from . import judge
    return judge.dedup_advisory(m.descriptions)


def harvest(vuln_id: str, use_cache: bool = True, resolve: bool = False,
            judge: bool = False, safe_alt: bool = False, recipe: bool = False,
            check_kind: bool = False) -> Harvest:
    """`resolve` reads the pinned library in the Docker sandbox to ground the c.api
    candidates in its real public API; `judge` (implies resolve) asks the LLM
    judge to re-rank them; `safe_alt` asks the same model what to call instead,
    from the seed's own fix diff (issue #18); `recipe` (implies resolve) has it
    write the sink's call form and keeps it only once running it in the sandbox
    reached the sink (#54). `check_kind` (implied by `judge`) reads the affected
    release's wheel and drops candidates that cannot be an entry point (harvest/kind.py:
    exceptions, re-exports, Protocol stubs, no-op bodies, inert classes, names the
    release lacks). All are off by default: they are slow, and the LLM steps need
    credentials."""
    resolve = resolve or judge or recipe
    check_kind = check_kind or judge
    from . import fixcommit
    from . import resolve as _resolve
    fixcommit.BYPASS_CACHE = _resolve.BYPASS_CACHE = not use_cache
    try:
        return _harvest(vuln_id, use_cache, resolve, judge, safe_alt, recipe, check_kind)
    finally:
        fixcommit.BYPASS_CACHE = _resolve.BYPASS_CACHE = False


def _harvest(vuln_id: str, use_cache: bool, resolve: bool, judge: bool,
             safe_alt: bool, recipe: bool = False, check_kind: bool = False) -> Harvest:
    from .sources import tracking_failures
    m = aggregate(vuln_id, use_cache=use_cache)
    with tracking_failures() as failures:
        patches = gather_patches(m)
    m.fetch_failures = sorted(set(m.fetch_failures) | {f"fix patch, {x}" for x in failures})
    fix = extract(patches)
    cls = infer(m.merged_text, m.cwe_ids)
    category = cls["category"]
    own = import_names(m.pypi_name, fix)
    ranked = propose(m.merged_text, "\n".join(patches), fix, category)
    purl = f"pkg:pypi/{m.pypi_name}" if m.pypi_name else None
    version = m.last_affected
    verdict = resolved = None
    resolve_failed: list[str] = []
    if resolve and purl and version:
        from . import resolve as R
        api = R.public_api(purl, version)
        if api is None:
            resolve_failed.append(f"public API of {m.pypi_name}=={version}")
        ranked = ground(ranked, api or [], m.merged_text + "\n" + "\n".join(patches), own)
    ranked = reanchor(ranked, fix, own)
    kind_index, kind_check, kind_rejected = None, None, []
    if check_kind:
        ranked, kind_index, kind_check, kind_rejected = _check_kinds(m.pypi_name, version, ranked)
    if judge:
        ranked, verdict = _judge(m, category, ranked, purl, version, use_cache)
    top = ranked[0] if ranked else None
    kind_dropped = _dropped_gap(kind_rejected, top.name if top else None, own)
    kind_flagged = [{"name": c.name, "kind": c.kind, "reason": "not found statically in the pinned release "
                     "(made at run time, or not in it): kept"} for c in ranked if c.kind == "not_found"]
    import_name = own[0] if own else None
    module = _module_of(top.name, import_name) if top else import_name
    reach_fn = top.name.split(".")[-1] if top else None
    if resolve and purl and version and top:
        from . import resolve as R
        resolved = R.resolve(purl, version, top.name)
        if resolved.get("probe_failed"):
            resolve_failed.append(f"'{top.name}' in {m.pypi_name}=={version}: {resolved.get('error', '')[:120]}")
        roots = {r.lower() for r in (resolved.get("roots") or []) + own}
        if resolved.get("found") and (resolved.get("module") or "").split(".")[0].lower() not in roots:
            # pickle.loads resolves to the stdlib's _pickle: not this package, so
            # library reach must not be pointed at it.
            resolved["outside_package"] = True
        elif resolved.get("found"):
            module = resolved.get("module") or module
            import_name = (module or "").split(".")[0] or import_name
            reach_fn = (resolved.get("qualname") or top.name).split(".")[-1]
    found = bool(resolved and resolved.get("found") and not resolved.get("outside_package"))
    fq_call = (fq_call_form(top.name, module, resolved.get("qualname") if found else None,
                            resolved.get("via_class") if found else None) if top else None)
    # The written form, too: its head can be a class or module the resolver chose
    # (transformers' PeftConfigLike, a Protocol), or a module path that does not exist.
    fq_call_kind = None
    if kind_index is not None and fq_call:
        from . import kind as _kind
        k = _kind.symbol_kind(fq_call, kind_index)
        fq_call_kind = {"kind": k.kind, "reason": k.reason, "keep": k.keep}
    kind_problem = (f"sink.fq_call {fq_call} cannot be an entry point: {fq_call_kind['reason']}"
                    if fq_call_kind and not fq_call_kind["keep"]
                    else kind_check if kind_check and kind_check.startswith("no Python API") else None)
    head_from = None
    if fq_call:
        head_from = ("the class" if fq_call.split(".")[0][:1].isupper()
                     else "the public import path, resolved in the installed library" if found
                     else "the module, guessed from the package (not resolved)")
    prof = profile_for(category, cls["inferred_cwe"], m.cwe_ids)
    # The inferred CWE counts too: an advisory with no CWE (or CWE-20) that the prose
    # places under CWE-22 is still a path CWE whose read or write the witness needs.
    rw, rw_from = file_effect(m.merged_text, [*m.cwe_ids, *([cls["inferred_cwe"]] if cls["inferred_cwe"] else [])])
    excluded = m.excluded_reason
    # Judged only when the judge returned a ranking with the pick first; an
    # unparseable reply leaves the heuristic order and must not upgrade it.
    judged = bool(verdict and not verdict.abstained and verdict.ranking and top
                  and verdict.ranking[0] == top.name)
    abstained = (verdict.why or "no reason given") if verdict and verdict.abstained else None
    fixed = m.fixed or (m.fixed_versions[0] if m.fixed_versions else None)
    # The advisory's fix (above) is what the fix diffs and the safe-alt prompt read; the
    # seed's fixed_version is that release only when PyPI has it, else why there is none.
    fixed_version, fixed_version_from = fixed_release(m)
    # No release to install: the fix commit, when the advisories name one (Jawed, 2026-12-10).
    commit, commit_from = fixed_commit(m) if not fixed_version else (None, None)
    fixes = None
    if safe_alt:
        # Fetched before the disposition, so a timeout here is a gap too.
        from .fixcommit import gather_fix
        with tracking_failures() as failures:
            fixes = gather_fix(m, m.last_affected, fixed)
        m.fetch_failures = sorted(set(m.fetch_failures) | {f"fix for --safe-alt, {x}" for x in failures})
    disposition, gaps = _disposition(m, category, top, excluded, judged=judged, own=own,
                                     abstained=abstained, kind_problem=kind_problem,
                                     kind_dropped=kind_dropped)
    gaps += [f"not checked in the installed library (the resolver probe failed): {f}"
             for f in resolve_failed]
    disclosed, disclosed_by = m.disclosed()

    safe = list(prof["safe"])
    safe_from = "class default"
    sa = None
    if safe_alt:
        from .safealt import PROBE_FAILED, suggest
        sa = suggest(vuln_id=m.vuln_id, library=m.pypi_name, version=m.last_affected,
                     fixed_version=fixed, c_api=top.name if top else None, cwe=m.cwe_ids,
                     fixes=fixes, resolve=resolve,
                     use_cache=use_cache)
        if sa and sa.get("error"):
            gaps.append(f"--safe-alt did not run: {sa['error']}")
        failed = [x["name"] for x in (sa or {}).get("alternatives", [])
                  if x["verified"] is None and x.get("reason") == PROBE_FAILED]
        if failed:
            gaps.append(f"safe alternatives not checked in the installed library (the resolver "
                        f"probe failed): {', '.join(failed)[:200]}")
        # The mutator swaps the call's name and keeps its arguments, so only a
        # checked drop-in may replace the class default.
        checked = [a["name"] for a in (sa or {}).get("alternatives", [])
                   if a["verified"] is True and a.get("drop_in") is True]
        if checked:
            safe, safe_from = checked, f"LLM, from the fix ({', '.join(sa['fix_sources'])})"

    rc = None
    if recipe and found and purl and version:
        from . import judge as judge_mod
        from .recipe import make_recipe
        rc = make_recipe(purl=purl, version=version, fq_call=fq_call, reach_function=reach_fn,
                         advisory=judge_mod.dedup_advisory(m.descriptions), use_cache=use_cache)
        if not rc["verified"]:
            gaps.append(f"no verified sink_recipe: {rc.get('error', 'unknown')}"[:300])
    elif recipe:
        gaps.append("no sink_recipe: the c.api did not resolve in the installed library")

    return Harvest(
        vuln_id=m.vuln_id,
        seed_id=f"{(m.pypi_name or 'pkg').lower()}-{m.vuln_id.lower()}",
        pypi_name=m.pypi_name,
        pypi_name_from=m.pypi_name_from,
        import_name=import_name,
        affected_version=m.last_affected,
        version_source=m.version_source,
        fixed_version=fixed_version,
        fixed_version_from=fixed_version_from,
        fixed_commit=commit,
        fixed_commit_from=commit_from,
        introduced=m.introduced,
        advisory_uri=m.advisory_uri,
        aliases=list(m.aliases),
        cwe=list(m.cwe_ids),
        category=category,
        category_from=cls["category_from"],
        inferred_cwe=cls["inferred_cwe"],
        class_evidence=cls["evidence"],
        capi=[Candidate(c.name, c.confidence(), c.why()) for c in ranked[:6]],
        module=module,
        safe_alternatives=safe,
        kind=prof["kind"],
        # A path CWE whose advisory says neither: unknown, not the profile's default read
        # (the witness is then a guessed filesystem, a draft): the two must not disagree.
        effect=({"read": "arbitrary_file_read", "write": "arbitrary_file_write"}.get(rw) if rw
                else None if rw_from != "not a path CWE" else prof["effect"]),
        file_effect=rw,
        file_effect_from=rw_from,
        vstat_engine=prof["vstat"],
        dates=dict(sorted(m.dates.items())),
        disclosed=disclosed,
        disclosed_by=disclosed_by,
        excluded_reason=excluded,
        disposition=disposition,
        gaps=gaps,
        sources=list(m.sources),
        fix_commits=list(m.fix_commits),
        advisory_text=_advisory_text(m),
        resolved=resolved,
        resolve_failed=resolve_failed,
        fq_call=fq_call,
        fq_call_head_from=head_from,
        kind_check=kind_check,
        kind_rejected=kind_rejected,
        kind_flagged=kind_flagged,
        fq_call_kind=fq_call_kind,
        safe_alt=sa,
        safe_alternatives_from=safe_from,
        db_engines=_db_engines(m.cwe_ids, m.pypi_name, m.last_affected),
        library_reach_function=reach_fn,
        recipe=rc,
        judge=None if verdict is None else {
            "applied": judged,   # False if the reply had no usable ranking
            "model": verdict.model, "prompt_sha": verdict.prompt_sha,
            "same_model_as_synth": verdict.same_model_as_synth, "why": verdict.why,
            "ranking": verdict.ranking, "tokens_in": verdict.tokens_in,
            "tokens_out": verdict.tokens_out, "cached": verdict.cached,
            # No candidate is the entry point (the CVE goes to review); what the judge
            # saw: the entry's kind, the root-cause candidate, a name it gave instead.
            "abstained": verdict.abstained, "entry_kind": verdict.entry_kind,
            "root_cause": verdict.root_cause, "suggested": verdict.suggested},
    )
