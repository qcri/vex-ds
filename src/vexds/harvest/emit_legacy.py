"""Harvest -> a draft seed in the current single-file format (`vexds.spec.models.Seed`).

Every value the harvester chose or inferred (version pin, class, c.api,
module, safe alternatives, exploit details, reach function) is flagged with an
inline `# NEEDS_HUMAN:` comment saying where it came from, so a person checks it
before the seed is built; the fields no harvester can fill (synth prompt, PoC,
sink_recipe) carry a type-legal placeholder and the same flag. Facts copied
verbatim from the advisories (the CVE id, its CWEs, the advisory link, the
publication dates) are not flagged. The V-gate stays
the only arbiter of admission. Ported from qcri/vex-ds `tools/cve2seed/` and
`tools/enrich/to_seed.py`.

The disclosure dates go under `cve.disclosed`, `cve.disclosed_by` and
`cve.dates`. The Seed model ignores unknown keys, so they do not change what
`vexds build` loads.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .facts import DEFAULT_CANARY, DEFAULT_PYTHON, Harvest


@dataclass(frozen=True)
class NeedsHuman:
    """A value to check: `placeholder` is what gets written (type-legal, so the
    draft still validates); `reason` becomes the inline comment."""
    reason: str
    placeholder: Any = None



def _recipe_fields(h: Harvest) -> dict:
    """The verified recipe (#54) with its provenance; else the placeholder as before."""
    rc = h.recipe or {}
    if rc.get("verified") and rc.get("recipe"):
        return {"sink_recipe": rc["recipe"],
                "sink_recipe_provenance": {"by": "llm", "model": rc["model"],
                                           "prompt_sha": rc["prompt_sha"], "verified": True}}
    return {"sink_recipe": NeedsHuman("the exact real call form inside the library, read from its "
                                      "source (always human- or model-authored)", None)}

def _auto(reason: str, value) -> NeedsHuman:
    return NeedsHuman(f"AUTO-FILLED(harvest): {reason}; VERIFY", value)


def _fixed_fields(h: Harvest) -> dict:
    """The fix the fixed run installs, as emit_v2 picks it: the fixed release on PyPI, else
    the fix commit ({repo, commit}), else nothing (the harvester then writes no seed). The
    gate rejects a sample with no fixed-version reading (2026-12-13), so a legacy draft
    without it would never be admitted."""
    if h.fixed_version:
        return {"fixed_version": _auto(f"fixed release: {h.fixed_version_from or 'advisory fix boundary'}",
                                       h.fixed_version)}
    if getattr(h, "fixed_commit", None):
        return {"fixed_commit": _auto(f"fix commit: {h.fixed_commit_from or 'from the advisories'}",
                                      dict(h.fixed_commit))}
    return {}


def _mutations(call: str, safe: list[str]) -> list[dict]:
    tail = re.sub(r"\W+", "_", call.split(".")[-1]).strip("_") or "sink"
    alt = safe[0] if safe else "the safe alternative"
    return [
        {"id": f"vcnp_remove_{tail}", "target_justification": "vulnerable_code_not_present",
         "description": f"Rewrite every {call} call to the safe alternative {alt}. "
                        f"Postcondition: no {call} call remains in the AST."},
        {"id": "vcniep_dead_guard", "target_justification": "vulnerable_code_not_in_execute_path",
         "description": f"Wrap every statement containing {call} in `if False:`."},
        {"id": "vccnbca_constant_arg",
         "target_justification": "vulnerable_code_cannot_be_controlled_by_adversary",
         "description": f"Replace every positional argument of every {call} call with a constant "
                        f"string literal. Postcondition: every location call takes only constant "
                        f"arguments."},
    ]


def build(h: Harvest) -> dict:
    """The draft as a nested dict, with NeedsHuman where a person must check."""
    top = h.top
    call = h.fq_call if top and h.fq_call else "REPLACE_ME.REPLACE_ME"
    alts = [c.name for c in h.capi[1:5]]
    judged = ""
    if h.judge:
        judged = (f" LLM judge ({h.judge['model']}) ranked it first: {h.judge.get('why') or '-'}"
                  + (" [same model as SYNTH]" if h.judge.get("same_model_as_synth") else "") + ".")
    resolved = ""
    if h.resolved is not None:
        resolved = (f" Resolves in {h.pypi_name}=={h.affected_version}."
                    if h.resolved.get("found")
                    else f" Could NOT be checked in {h.pypi_name}=={h.affected_version}: the resolver probe failed."
                    if h.resolved.get("probe_failed")
                    else f" Does NOT resolve in {h.pypi_name}=={h.affected_version}.")
    capi_note = (f"c.api candidate '{call}' [{top.why}], confidence={top.confidence}.{judged}{resolved} "
                 f"alternatives={alts or 'none'}. Written as Head.name, head = {h.fq_call_head_from or 'UNKNOWN'}. "
                 "Check it is the PUBLIC entry point a consumer calls"
                 if top else None)
    if top and h.fq_call:
        fq = _auto(capi_note, call)
    elif top:
        fq = NeedsHuman(f"could not write '{top.name}' as Head.name (no module known): {capi_note}", call)
    else:
        fq = NeedsHuman("no c.api candidate: advisory names no callable and no Python fix commit was "
                        "found; open the library and pick the public entry point", call)

    if h.category:
        category = _auto(f"class '{h.category}' from {h.category_from} "
                         f"(reported CWEs={h.cwe or 'none'})", h.category)
    else:
        category = NeedsHuman(f"no supported class for CWEs {h.cwe or 'none reported'}; "
                              "pick a category or drop the CVE", "taint_style")
    if h.excluded_reason:
        category = NeedsHuman(f"EXCLUDED ({h.excluded_reason}): do not build",
                              h.category or "taint_style")

    version = (_auto(f"pin from {h.version_source}", h.affected_version) if h.affected_version
               else NeedsHuman(f"no affected version resolvable (introduced {h.introduced or '?'}, "
                               f"fixed {h.fixed_version or '?'}); pin the last affected release",
                               "0.0.0"))
    if h.safe_alternatives_from != "class default":
        safe = _auto(f"{h.safe_alternatives_from}, checked to exist", h.safe_alternatives)
    elif h.safe_alternatives:
        safe = _auto(f"class default for {h.category}; refine from the patch", h.safe_alternatives)
    else:
        safe = NeedsHuman("no default safe alternative for this class", [])
    sa_note = h.safe_alt.get("note") if h.safe_alt else None

    return {
        "seed_id": h.seed_id,
        "language": "python",
        "category": category,
        "library": {
            "purl": (_auto(h.pypi_name_from, f"pkg:pypi/{h.pypi_name}") if h.pypi_name and h.pypi_name_from
                     else f"pkg:pypi/{h.pypi_name}" if h.pypi_name
                     else NeedsHuman("no PyPI package resolved from the advisories", "pkg:pypi/REPLACE_ME")),
            "version": version,
            "python_version": DEFAULT_PYTHON,
            **_fixed_fields(h),
        },
        "cve": {
            "id": h.vuln_id,
            "cwe": h.cwe or NeedsHuman("no CWE reported; take it from the advisory text", ["CWE-000"]),
            "advisory_uri": h.advisory_uri,
            "disclosed": (NeedsHuman("earliest of the sources that answered; some could not be "
                                     "reached, so an earlier date may be missing", str(h.disclosed))
                          if h.disclosed and h.disposition == "incomplete"
                          else str(h.disclosed) if h.disclosed
                          else NeedsHuman("no publication date found in any source", None)),
            "disclosed_by": h.disclosed_by,
            "dates": dict(h.dates),
            "location": {
                "module": (_auto(f"module of '{call}' (guessed from the package)", h.module)
                           if h.module else NeedsHuman("module of the sink", "REPLACE_ME")),
                "symbol": fq,
                "fq_call": fq,
                "safe_alternatives": safe,
                **({"safe_alternatives_note": _auto(
                    f"LLM ({h.safe_alt['model']}"
                    + (", same model as SYNTH" if h.safe_alt.get("same_model_as_synth") else "")
                    + f") from the fix ({', '.join(h.safe_alt['fix_sources'])})",
                    sa_note)} if sa_note else {}),
            },
        },
        "synth": {
            "expected_entrypoint": "python app.py",
            "expected_port": 8000,
            "poc": {"method": "POST", "path": "/parse", "content_type": "text/plain"},
            **_recipe_fields(h),
        },
        "verification": {
            "v_dyn": {
                "location_filename_substring": "app.py",
                "location_function_name": "do_POST",
                "side_effect_path": DEFAULT_CANARY,
                "timeout_seconds": 10,
                "witness": h.witness,
                "library_reach_file": h.import_name or NeedsHuman("package source path substring", None),
                "library_reach_function": (_auto(f"real in-library function for '{call}'",
                                                 h.library_reach_function) if top
                                           else NeedsHuman("the real in-library vulnerable function", None)),
            },
            "v_stat": {"engine": h.vstat_engine, "bandit_rule": "B000", "mode": "hard"},
            "v_spec": {"affected_must_contain_call_to": fq},
        },
        "mutations": _mutations(call, h.safe_alternatives),
    }


# ------------------------------------------------------------------ output

def _markers(node: Any, path: str = "") -> dict[str, str]:
    if isinstance(node, NeedsHuman):
        return {path: node.reason}
    out: dict[str, str] = {}
    if isinstance(node, dict):
        for k, v in node.items():
            out.update(_markers(v, f"{path}.{k}" if path else k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.update(_markers(v, f"{path}[{i}]"))
    return out


def resolved(node: Any) -> Any:
    """`node` with every NeedsHuman replaced by its placeholder."""
    if isinstance(node, NeedsHuman):
        return node.placeholder
    if isinstance(node, dict):
        return {k: resolved(v) for k, v in node.items()}
    if isinstance(node, list):
        return [resolved(v) for v in node]
    return node


def validate(data: dict) -> tuple[bool, str]:
    from ..spec.models import Seed
    try:
        Seed.model_validate(resolved(data))
        return True, "valid against vexds.spec.models.Seed"
    except Exception as e:  # pydantic.ValidationError
        return False, str(e)


def to_yaml(data: dict, h: Harvest) -> str:
    # No line wrapping: a NEEDS_HUMAN comment appended to the first line of a
    # wrapped value would split it and break the YAML (e.g. a long safe_alternatives_note).
    body = yaml.safe_dump(resolved(data), sort_keys=False, allow_unicode=True, width=1_000_000)
    # Annotate each flagged field's line with its reason. Paths are matched by
    # walking the YAML's own indentation, so same-named keys in different
    # blocks (e.g. two `mode:` keys) are not confused.
    markers = _markers(data)
    lines, stack = [], []
    for line in body.splitlines():
        m = re.match(r"^(\s*)([\w_]+):", line)
        if m:
            indent = len(m.group(1))
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, m.group(2)))
            reason = markers.get(".".join(k for _, k in stack))
            if reason:
                line = f"{line}  # NEEDS_HUMAN: {reason}"
        lines.append(line)
    header = (
        f"# DRAFT seed harvested by `vexds seed harvest` from {h.vuln_id}.\n"
        f"# Sources: {', '.join(h.sources) or 'none (every advisory fetch failed)'}.\n"
        f"# Selection: {h.disposition}" + (f" ({'; '.join(h.gaps)})" if h.gaps else "") + ".\n"
        f"# Every `# NEEDS_HUMAN:` field must be checked before this seed is built;\n"
        f"# the V-gate is the only arbiter of admission.\n"
    )
    return header + "\n".join(lines) + "\n"


def file_name(h: Harvest) -> str:
    base = (h.pypi_name or "pkg").lower().replace("-", "_").replace(".", "_")
    return f"{base}_{h.vuln_id.lower().replace('-', '_')}.yaml"


def write(h: Harvest, out_dir: Path) -> tuple[Path, bool, str, int]:
    data = build(h)
    ok, detail = validate(data)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / file_name(h)
    path.write_text(to_yaml(data, h))
    return path, ok, detail, len(_markers(data))
