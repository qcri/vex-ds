"""Harvest -> a draft seed in schema v2 (five files, `vexds.spec.v2`).

Everything the harvester filled in is recorded in `provenance` (source,
confidence, the ranked c.api candidates for a judge). The [llm] fields are all
listed in `unverified`: a harvested value is a proposal until running it passes
the gate, so no harvested seed is buildable as written.

Unlike the legacy writer, v2 has no placeholder mechanism for plain facts. When
the harvester cannot find one the schema requires (the affected version, a CWE,
a category that the CWEs map to), the field is written empty and validation
reports it, rather than inventing a value.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

import yaml
from pydantic import ValidationError

from ..spec.v2 import FILES, SeedBundle, derive_category, registered
from .facts import DEFAULT_CANARY, DEFAULT_PYTHON, Harvest

HEADER = """\
# Seed schema v2: {name}.yaml   (vexds.spec.v2)
# DRAFT harvested from {vuln} by `vexds seed harvest`.
# Not buildable until `unverified` is empty in all five files.
"""


def _skips(h: Harvest) -> dict[str, str]:
    """Registered justifications that cannot yield a sound sample for this seed."""
    if not h.category:
        return {}
    allowed = registered(h.category)
    out = {}
    if "component_not_present" in allowed:
        out["component_not_present"] = ("V_dyn cannot yet observe the component's absence: the "
                                        "per-seed image still installs the library (issue #11)")
    if "inline_mitigations_already_exist" in allowed:
        from ..verify.spec import load_xi_cwe
        if not any(c in load_xi_cwe() for c in h.cwe):
            out["inline_mitigations_already_exist"] = (
                f"no Xi_cwe sanitizer for {h.cwe or 'the CWE'}: the mitigation is the safe "
                "alternative, so it collapses into vulnerable_code_not_present")
    return out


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
    library["python_version"] = DEFAULT_PYTHON

    advisory = {"id": h.vuln_id, "uri": h.advisory_uri, "cwe": list(h.cwe)}
    if h.aliases:
        advisory["aliases"] = list(h.aliases)
    if h.excluded_reason:
        advisory["disputed"] = True
    if h.dates:
        advisory["disclosed"] = date.fromisoformat(h.disclosed)
        advisory["disclosed_by"] = h.disclosed_by
        advisory["dates"] = {k: date.fromisoformat(v) for k, v in h.dates.items()}

    derived = derive_category(h.cwe)
    seed_prov = {
        "advisory.cwe": {"by": "auto", "source": f"as listed by {', '.join(h.sources) or 'no source'}"},
        "advisory.dates": {"by": "auto", "source": "publication date of each advisory record"},
        "advisory.disclosed": {"by": "derived", "source": "earliest of advisory.dates"},
        "category": {"by": "derived", "source": "cls(advisory.cwe) via resources/cwe_categories.yaml"
                     if derived else f"UNDEFINED: cls({h.cwe}) maps to no single category; "
                                     f"harvest {h.category_from or 'found no class'}: {h.category}"},
        "library.import_name": {"by": "auto", "source": "top-level package in the fix commit's paths, "
                                                         "else the dist name without a py/python- prefix"},
        "library.affected_version": {"by": "auto", "source": h.version_source
                                     or "UNRESOLVED: pin the last affected release by hand"},
        "sink.module": {"by": "auto", "source": f"module of '{call}', guessed from the package"},
        "sink.fq_call": {"by": "auto", "source": f"harvest c.api ranker [{top.why}]" if top
                         else "no candidate found", "confidence": top.confidence if top else None,
                         "candidates": [c.name for c in h.capi]},
        "sink.safe_alternatives": {"by": "auto", "source": f"class default for {h.category}"},
        "exploit.kind": {"by": "auto", "source": f"class default for {h.category}"},
        "exploit.effect": {"by": "auto", "source": f"class default for {h.category}"},
    }
    if h.fixed_version:
        seed_prov["library.fixed_version"] = {"by": "auto", "source": "advisory fix boundary"}
    if h.excluded_reason:
        seed_prov["advisory.disputed"] = {"by": "auto", "source": h.excluded_reason}

    seed = {
        **hdr, "language": "python", "library": library, "advisory": advisory,
        "category": derived or h.category,
        "sink": {"module": h.module, "fq_call": call, "safe_alternatives": list(h.safe_alternatives)},
        "exploit": {"kind": h.kind, "effect": h.effect},
        "provenance": _clean(seed_prov),
        "unverified": ["sink.module", "sink.fq_call", "sink.safe_alternatives"],
    }
    synth = {**hdr, "transitive": False, "consumer": "synthesized", "sink_recipe": None,
             "unverified": ["sink_recipe"]}
    poc = {**hdr, "payload": None, "transport": "http",
           "http": {"port": 8000, "method": "POST", "path": "/", "content_type": "text/plain"},
           "provenance": {"payload": {"by": "auto", "source": "PoC not reproduced; to be generated "
                                                              f"({h.kind}), writing {{canary}}"}},
           "unverified": ["payload"]}
    v_stat = {"engine": h.vstat_engine, "mode": h.vstat_mode}
    if h.vstat_engine == "bandit":
        v_stat["rule"] = "B000"
    verification = {
        **hdr,
        "v_dyn": {"canary": DEFAULT_CANARY, "witness": h.witness,
                  "library_reach_function": call.split(".")[-1] if call else None},
        "v_stat": v_stat,
        "provenance": {"v_dyn.library_reach_function":
                       {"by": "auto", "source": f"last segment of the c.api pick '{call}'"}},
        "unverified": ["v_dyn.library_reach_function"],
    }
    mutation = {**hdr}
    skip = _skips(h)
    if skip:
        mutation["skip"] = skip
    return {"seed": seed, "synth": synth, "poc": poc, "verification": verification, "mutation": mutation}


def write(h: Harvest, out_dir: Path) -> tuple[Path, dict]:
    docs = build(h)
    d = out_dir / h.seed_id
    d.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        note = ("# `justifications` omitted = every transformer registered for the category,\n"
                "# minus `skip`.\n" if name == "mutation" else "")
        body = yaml.safe_dump(docs[name], sort_keys=False, allow_unicode=True, width=100)
        (d / f"{name}.yaml").write_text(HEADER.format(name=name, vuln=h.vuln_id) + note + body)
    return d, check(d)


def check(seed_dir: Path) -> dict:
    """Validate one v2 seed directory: {valid, buildable, unverified, errors}."""
    try:
        b = SeedBundle.load(seed_dir)
    except ValidationError as e:
        return {"valid": False, "buildable": False,
                "errors": [f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()]}
    except (FileNotFoundError, ValueError, yaml.YAMLError) as e:
        return {"valid": False, "buildable": False, "errors": [str(e)]}
    return {"valid": True, "buildable": b.buildable, "unverified": b.unverified, "errors": []}
