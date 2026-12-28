"""Harvest -> a draft seed in schema v2 (four files, `vexds.spec.v2`).

Everything the harvester filled in is recorded in `provenance` (source,
confidence, the ranked c.api candidates for a judge). The [llm] fields are all
listed in `unverified`: a harvested value is a proposal until running it passes
the gate, so no harvested seed is buildable as written. No exploit is written:
SYNTH writes the PoC per program. `sink_recipe` is written only when `--recipe`
produced one and running it in the sandbox reached the sink (#54).

Unlike the legacy writer, v2 has no placeholder mechanism for plain facts. When
the harvester cannot find one the schema requires (the affected version, a CWE),
the field is written empty and validation reports it, rather than inventing a
value. When the CWEs decide no mutation profile, `mutation_profile` is left out:
the draft is valid, and not buildable until a person sets it.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml
from pydantic import ValidationError

from ..spec.v2 import FILES, SeedBundle, _profile_of_cwes, registered, vstat_mode_for
from .facts import DEFAULT_PYTHON, Harvest

# Keys of the first v2 proposal that the aligned schema no longer has.
OLD_V2_KEYS = {"canary", "payload", "exploit", "entrypoint", "category"}

HEADER = """\
# Seed schema v2: {name}.yaml   (vexds.spec.v2)
# DRAFT harvested from {vuln} by `vexds seed harvest`.
# Not buildable until `unverified` is empty in all four files.
"""


def _skips(h: Harvest) -> dict[str, str]:
    """Justifications with a built form that cannot yield a sound sample for this seed."""
    profile = _profile_of_cwes(h.cwe)[0]
    if not profile:
        return {}
    allowed = registered(profile)
    out = {}
    if "inline_mitigations_already_exist" in allowed:
        from ..verify.spec import load_xi_cwe
        if not any(c in load_xi_cwe() for c in h.cwe):
            out["inline_mitigations_already_exist"] = (
                f"no Xi_cwe sanitizer for {h.cwe or 'the CWE'}: no sound check before the "
                "call is known for it")
    return out


def _resolved_note(h: Harvest, call: str | None) -> str:
    r = h.resolved or {}
    if r.get("found"):
        return f"resolved in {h.pypi_name}=={h.affected_version}: consumers import it from {r.get('module')}"
    if r.get("probe_failed"):
        return (f"NOT checked in {h.pypi_name}=={h.affected_version}: the resolver probe failed "
                f"({r.get('error', 'no detail')}); module guessed from the package")
    if h.resolved is not None:
        return f"NOT resolved in {h.pypi_name}=={h.affected_version}: {r.get('error', 'symbol not found')}"
    return f"module of '{call}', guessed from the package (not resolved)"


def _capi_provenance(h: Harvest) -> dict:
    top = h.top
    if top is None:
        return {"by": "auto", "source": "no candidate found"}
    p = {"confidence": top.confidence, "candidates": [c.name for c in h.capi]}
    form = f"; written as Head.name, head = {h.fq_call_head_from}" if h.fq_call else ""
    if h.kind_rejected:      # what the kind check removed before the pick, so a reviewer sees it
        form += "; kind check dropped " + ", ".join(f"{d['name']} ({d['kind']})" for d in h.kind_rejected[:5])
    if h.kind_flagged:
        form += "; not found statically, kept: " + ", ".join(d["name"] for d in h.kind_flagged[:5])
    j = h.judge
    if j and j.get("abstained"):
        # The name is the heuristic pick: the judge said no candidate is the entry point.
        alt = f" (it named {j['suggested']} instead)" if j.get("suggested") else ""
        return {"by": "auto", "source": (f"harvest c.api ranker [{top.why}]{form}; the LLM judge "
                                         f"({j['model']}) found NO candidate to be the public entry "
                                         f"point{alt}: {j.get('why') or 'no reason given'}"), **p}
    if j:
        note = f"LLM judge re-rank of the harvest candidates: {j.get('why') or 'no reason given'}"
        if j.get("same_model_as_synth"):
            note += "; SAME model as SYNTH: schema v2 model separation not met"
        return {"by": "llm", "model": j["model"], "prompt_sha": j["prompt_sha"], "source": note + form, **p}
    return {"by": "auto", "source": f"harvest c.api ranker [{top.why}]{form}", **p}


def _safe_provenance(h: Harvest) -> dict:
    from .safealt import PROBE_FAILED, _clean as clean_text
    sa = h.safe_alt
    alts = (sa or {}).get("alternatives", [])
    refused = [f"{clean_text(a['name'])[:80]} ({clean_text(a.get('reason') or '')[:80]})"
               for a in alts if a["verified"] is False]
    failed = [clean_text(a["name"])[:80] for a in alts
              if a["verified"] is None and a.get("reason") == PROBE_FAILED]
    unchecked = [clean_text(a["name"])[:80] for a in alts
                 if a["verified"] is None and a.get("reason") != PROBE_FAILED]
    named = "".join([f"; refused: {refused}" if refused else "",
                     f"; NOT checked, the resolver probe failed: {failed}" if failed else "",
                     f"; not checked (no --resolve): {unchecked}" if unchecked else ""])
    if not sa or h.safe_alternatives_from == "class default":
        src = f"class default for {h.category}"
        if sa:
            src += "; the LLM read the fix but named no checked drop-in" + named
        return {"by": "auto", "source": src}
    note = f"{h.safe_alternatives_from}; LLM read the seed's fix diff" + named
    if sa.get("same_model_as_synth"):
        note += "; SAME model as SYNTH: schema v2 model separation not met"
    return {"by": "llm", "model": sa["model"], "prompt_sha": sa["prompt_sha"], "source": note}


def _clean(prov: dict) -> dict:
    return {f: {k: v for k, v in p.items() if v not in (None, [], "")} for f, p in prov.items()}


def build(h: Harvest) -> dict[str, dict]:
    hdr = {"schema_version": 2, "seed_id": h.seed_id}
    top = h.top
    call = top.name if top else None

    library = {"purl": f"pkg:pypi/{h.pypi_name}" if h.pypi_name else None}
    if h.pypi_name and h.import_name and h.import_name != h.pypi_name.replace("-", "_").lower():
        library["import_name"] = h.import_name
    library["affected_version"] = h.affected_version
    if h.fixed_version:
        library["fixed_version"] = h.fixed_version
    elif getattr(h, "fixed_commit", None):
        library["fixed_commit"] = dict(h.fixed_commit)      # the fix has no PyPI release
    library["python_version"] = DEFAULT_PYTHON
    db = getattr(h, "db_engines", None)
    if db is not None:
        library["db_engines"] = list(db.get("engines") or [])

    advisory = {"id": h.vuln_id, "uri": h.advisory_uri, "cwe": list(h.cwe)}
    if h.aliases:
        advisory["aliases"] = list(h.aliases)
    if h.excluded_reason:
        advisory["disputed"] = True
    if h.dates:
        advisory["disclosed"] = date.fromisoformat(h.disclosed)
        advisory["disclosed_by"] = h.disclosed_by
        advisory["dates"] = {k: date.fromisoformat(v) for k, v in h.dates.items()}
    if getattr(h, "advisory_text", ""):
        advisory["description"] = h.advisory_text

    seed_prov = {
        "advisory.cwe": {"by": "auto", "source": f"as listed by {', '.join(h.sources) or 'no source'}"},
        "advisory.dates": {"by": "auto", "source": "publication date of each advisory record"},
        "advisory.disclosed": {"by": "derived", "source": "earliest of advisory.dates" + (
            "; INCOMPLETE harvest: some sources could not be reached, so an earlier date may be "
            "missing; harvest again before using this date" if h.disposition == "incomplete" else "")},
        "library.import_name": {"by": "auto", "source": "top-level package in the fix commit's paths, "
                                                         "else the dist name without a py/python- prefix"},
        "library.purl": {"by": "auto", "source": getattr(h, "pypi_name_from", None)
                         or "the package named by the advisories (OSV / GHSA)"},
        "library.affected_version": {"by": "auto", "source": h.version_source
                                     or "UNRESOLVED: pin the last affected release by hand"},
        "sink.module": {"by": "auto", "source": _resolved_note(h, call)},
        "sink.fq_call": _capi_provenance(h),
        "sink.safe_alternatives": _safe_provenance(h),
    }
    if h.safe_alt and h.safe_alt.get("note"):
        seed_prov["sink.safe_alternatives_note"] = {
            "by": "llm", "model": h.safe_alt["model"], "prompt_sha": h.safe_alt["prompt_sha"],
            "source": (f"from the fix ({', '.join(h.safe_alt['fix_sources'])}); free text, not executed; "
                       f"prompt {h.safe_alt.get('prompt_id', 'safealt')} v{h.safe_alt.get('version', 1)}"
                       + ("; SAME model as SYNTH: schema v2 model separation not met"
                          if h.safe_alt.get("same_model_as_synth") else ""))}
    # Also when it is unset: the source then says why (no fix, a fix only as a commit, the
    # fixed release not on PyPI), so the fixed run's "no fixed version" is never silent.
    if h.fixed_version or h.fixed_version_from:
        seed_prov["library.fixed_version"] = {"by": "auto",
                                              "source": h.fixed_version_from or "advisory fix boundary"}
    if "fixed_commit" in library:
        seed_prov["library.fixed_commit"] = {"by": "auto", "source": h.fixed_commit_from}
    if db is not None:
        how = "; ".join(f"{e['engine'] or 'any (engine-neutral layer)'} ({e['how']}: {e['what']})"
                        for e in db.get("evidence", [])[:12])
        seed_prov["library.db_engines"] = {"by": "auto", "source": (
            "dbengine.detect: the release's requires_dist, its driver imports and database URLs: "
            + (how or ("not read: " + db["error"] if db.get("error") else "no database driver found")))[:1000]}
    if h.excluded_reason:
        seed_prov["advisory.disputed"] = {"by": "auto", "source": h.excluded_reason}
    if "description" in advisory:
        seed_prov["advisory.description"] = {
            "by": "auto", "source": f"the advisories' descriptions, deduplicated; from "
                                    f"{', '.join(h.sources) or 'no source'}"}

    seed = {
        **hdr, "language": "python", "library": library, "advisory": advisory,
        "sink": {"module": h.module, "fq_call": h.fq_call, "safe_alternatives": list(h.safe_alternatives),
                 **({"safe_alternatives_note": h.safe_alt["note"]} if h.safe_alt and h.safe_alt.get("note") else {})},
        "provenance": _clean(seed_prov),
        "unverified": ["sink.module", "sink.fq_call", "sink.safe_alternatives"]
                      + (["sink.safe_alternatives_note"] if h.safe_alt and h.safe_alt.get("note") else []),
    }
    synth = {**hdr, "transitive": False, "consumer": "synthesized",
             "app": {"launch": {
                 "entrypoint": "python app.py", "transport": "http",
                 "http": {"port": 8000, "method": "POST", "path": "/", "content_type": "text/plain"}}},
             "provenance": {"app.launch": {"by": "auto", "source": "default: an HTTP app on port 8000"}}}
    rc = h.recipe or {}
    if rc.get("verified") and rc.get("recipe"):
        # Kept only once running it in the sandbox reached the sink (#54); SYNTH's
        # app prompt reads it (decision 20).
        synth["sink_recipe"] = rc["recipe"]
        synth["provenance"]["sink_recipe"] = {
            "by": "llm", "model": rc["model"], "prompt_sha": rc["prompt_sha"], "verified": True,
            "source": f"prompt {rc['prompt_id']} v{rc['prompt_version']}; {rc['checked']}"
                      + ("; SAME model as SYNTH: schema v2 model separation not met"
                         if rc.get("same_model_as_synth") else "")}
    v_stat = {"engine": h.vstat_engine, "mode": vstat_mode_for(synth["consumer"])}
    if h.vstat_engine == "bandit":
        v_stat["rule"] = "B000"
    verification = {
        **hdr,
        "v_dyn": {"witness": h.witness, "library_reach_function": h.library_reach_function},
        "v_stat": v_stat,
        "provenance": {"v_dyn.witness": {"by": "auto" if h.witness_guessed else "derived",
                                          "source": h.witness_from},
                       "v_dyn.library_reach_function": {"by": "auto", "source": (
            f"qualname of '{call}' in the installed library" if (h.resolved or {}).get("found")
            else f"last segment of the c.api pick '{call}'")}},
        # A path CWE whose advisory says neither read nor write: the witness is a guess.
        "unverified": ["v_dyn.library_reach_function"]
                      + (["v_dyn.witness"] if h.witness_guessed else []),
    }
    mutation = {**hdr}
    skip = _skips(h)
    if skip:
        mutation["skip"] = skip
    return {"seed": seed, "synth": synth, "verification": verification, "mutation": mutation}


def write(h: Harvest, out_dir: Path) -> tuple[Path, dict]:
    docs = build(h)
    d = out_dir / h.seed_id
    d.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        note = ("# `justifications` omitted = every justification with a built form in the\n"
                "# seed's mutation profile (resources/mutation_profiles.yaml), minus `skip`.\n"
                if name == "mutation" else "")
        body = yaml.safe_dump(docs[name], sort_keys=False, allow_unicode=True, width=100)
        if name == "seed" and h.disposition == "incomplete":
            note = ("# INCOMPLETE: some sources could not be reached; the dates and CWEs may be\n"
                    "# missing an entry. Harvest again before building or dating this CVE.\n")
        (d / f"{name}.yaml").write_text(HEADER.format(name=name, vuln=h.vuln_id) + note + body)
    return d, check(d)


def check(seed_dir: Path) -> dict:
    """Validate one v2 seed directory: {valid, buildable, unverified, errors}."""
    try:
        b = SeedBundle.load(seed_dir)
    except ValidationError as e:
        errors = [f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()]
        if any(x.get("type") == "extra_forbidden" and str(x["loc"][-1]) in OLD_V2_KEYS
               for x in e.errors()):
            errors.append("hint: this seed predates the alignment of schema v2 with the SYNTH "
                          "rework (#39: no poc.yaml, no canary, no exploit); re-harvest it, or "
                          "see tests/fixtures/seeds_v2/ for the current form")
        return {"valid": False, "buildable": False, "errors": errors}
    except (FileNotFoundError, ValueError, yaml.YAMLError) as e:
        return {"valid": False, "buildable": False, "errors": [str(e)]}
    return {"valid": True, "buildable": b.buildable, "unverified": b.unverified,
            "blockers": b.blockers, "errors": []}
