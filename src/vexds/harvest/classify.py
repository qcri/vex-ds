"""Vulnerability class of a CVE, and the defaults that follow from it.

NVD often reports only a generic CWE (CWE-20 for the PyYAML RCE, whose real
class is CWE-502). Mutations depend on the class, so this maps the advisory
prose to (category, CWE) by keyword evidence and reconciles it with the reported
CWEs: a reported CWE that maps wins; prose may only reclassify when every
reported CWE is generic (or none is reported). A specific CWE that maps to no
supported class is trusted as out of scope. Ported from qcri/vex-ds
`tools/enrich/cwe_infer.py` and `tools/cve2seed/derive.py`.
"""

from __future__ import annotations

import re

from ..spec.v2 import cwe_map

# Keyword evidence -> (category, representative CWE[, exploit kind]). Ordered by
# specificity. The kind, when given, is more precise than the CWE's default
# (template injection is CWE-94 but exploited as SSTI).
_RULES: list[tuple] = [
    (r"pickle|unpickl|deseriali|marshal|yaml\.(?:un)?safe|full_?load|fullloader|__reduce__"
     r"|arbitrary code execution.*yaml", "deserialization", "CWE-502"),
    (r"command inject|shell=true|os\.system|subprocess|/bin/sh|create_subprocess|arbitrary command",
     "taint_style", "CWE-78"),
    (r"server[- ]side request forger|\bssrf\b|internal (?:url|address|metadata)", "taint_style", "CWE-918"),
    (r"path travers|directory travers|\.\./|zip slip|arbitrary file (?:read|write)", "taint_style", "CWE-22"),
    (r"template inject|\bssti\b|jinja2?.*inject|render.*template.*inject", "taint_style", "CWE-94",
     "server_side_template_injection"),
    (r"code inject|eval\(|exec\(|arbitrary code", "taint_style", "CWE-94"),
    (r"sql inject|\bsqli\b", "taint_style", "CWE-89"),
    (r"cross[- ]site script|\bxss\b", "taint_style", "CWE-79"),
]

# CWEs too generic to trust as a class label (CWE's mapping guidance marks them
# Prohibited/Discouraged; plus NVD's placeholders).
GENERIC_CWES = {
    "CWE-20", "CWE-74", "CWE-noinfo", "CWE-664", "CWE-693", "CWE-707",
    "CWE-435", "CWE-937", "CWE-1035", "CWE-1395", "NVD-CWE-Other", "NVD-CWE-noinfo",
}

# Class-keyed defaults, keyed by CWE. `safe` are drop-in safe alternatives (VCNP).
# The effect is not listed here: it follows from the kind
# (resources/exploit_kinds.yaml, issue #19).
CWE_PROFILE: dict[str, dict] = {
    "CWE-502": dict(kind="deserialization_rce", safe=["json.loads", "yaml.safe_load"], vstat="codeql"),
    "CWE-915": dict(kind="deserialization_rce", safe=["json.loads"], vstat="codeql"),
    "CWE-78":  dict(kind="os_command_injection", safe=["shlex.quote"], vstat="semgrep"),
    "CWE-94":  dict(kind="code_injection", safe=["ast.literal_eval"], vstat="codeql"),
    "CWE-89":  dict(kind="sql_injection", safe=["sqlite3.Cursor.execute"], vstat="codeql"),
    "CWE-79":  dict(kind="cross_site_scripting", safe=["markupsafe.escape"], vstat="codeql"),
    "CWE-22":  dict(kind="path_traversal", safe=["os.path.realpath", "pathlib.Path.resolve"], vstat="codeql"),
    "CWE-918": dict(kind="server_side_request_forgery", safe=["urllib.parse.urlparse"], vstat="codeql"),
}
_UNKNOWN = dict(kind="unknown", effect="unknown", safe=[], vstat="codeql")


def infer(text: str, reported_cwes: list[str]) -> dict:
    cat_map = cwe_map()
    low = text.lower()
    reported_cats = {cat_map[c] for c in reported_cwes if c in cat_map}

    evidence = [(r[1], r[2], r[0], r[3] if len(r) > 3 else None) for r in _RULES if re.search(r[0], low)]
    inferred_cat = evidence[0][0] if evidence else None
    inferred_cwe = evidence[0][1] if evidence else None
    inferred_kind = evidence[0][3] if evidence else None

    specific_unsupported = [c for c in reported_cwes if c not in GENERIC_CWES and c not in cat_map]
    if reported_cats:
        category, prose_allowed = sorted(reported_cats)[0], True
    elif not specific_unsupported:
        category, prose_allowed = inferred_cat, True    # generic/empty labels: prose rescues
    else:
        category, prose_allowed = None, False           # specific unsupported CWE: trust it

    return {
        "reported_cwes": list(reported_cwes),
        "reported_categories": sorted(reported_cats),
        "inferred_category": inferred_cat if prose_allowed else None,
        "inferred_cwe": inferred_cwe if prose_allowed else None,
        "inferred_kind": inferred_kind if prose_allowed else None,
        "evidence": [f"{cat}/{cwe} <- /{pat}/" for cat, cwe, pat, _ in evidence],
        "category": category,
        "category_from": ("reported CWE" if reported_cats
                          else "advisory prose" if category else None),
        "specific_unsupported_cwes": specific_unsupported,
        "agreement": (not reported_cats or inferred_cat in reported_cats or inferred_cat is None),
    }


def profile_for(category: str | None, inferred_cwe: str | None, reported_cwes: list[str],
                inferred_kind: str | None = None) -> dict:
    """Exploit profile from the most specific CWE in the class: the inferred CWE
    (prose describes the exploited behaviour), then the reported ones. A kind
    the prose names (SSTI) replaces the CWE's default kind; the effect always
    comes from resources/exploit_kinds.yaml."""
    from ..spec.models import exploit_kinds

    def in_class(prof: dict) -> bool:
        return (category == "deserialization") == (prof["kind"] == "deserialization_rce")

    if category is None:
        return dict(_UNKNOWN)
    prof = next((CWE_PROFILE[c] for c in (inferred_cwe, *reported_cwes)
                 if c and c in CWE_PROFILE and in_class(CWE_PROFILE[c])), None)
    prof = dict(prof or next((p for p in CWE_PROFILE.values() if in_class(p)), _UNKNOWN))
    if inferred_kind and inferred_kind in exploit_kinds() and in_class(dict(kind=inferred_kind)):
        prof["kind"] = inferred_kind
    prof["effect"] = exploit_kinds().get(prof["kind"], "unknown")
    return prof
