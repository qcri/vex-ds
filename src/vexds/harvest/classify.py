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

# Keyword evidence -> (category, representative CWE). Ordered by specificity.
_RULES: list[tuple[str, str, str]] = [
    (r"pickle|unpickl|deseriali|marshal|yaml\.(?:un)?safe|full_?load|fullloader|__reduce__"
     r"|arbitrary code execution.*yaml", "deserialization", "CWE-502"),
    (r"command inject|shell=true|os\.system|subprocess|/bin/sh|create_subprocess|arbitrary command",
     "taint_style", "CWE-78"),
    (r"server[- ]side request forger|\bssrf\b|internal (?:url|address|metadata)", "taint_style", "CWE-918"),
    (r"path travers|directory travers|\.\./|zip slip|arbitrary file (?:read|write)", "taint_style", "CWE-22"),
    (r"template inject|\bssti\b|jinja2?.*inject|render.*template.*inject", "taint_style", "CWE-94"),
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
CWE_PROFILE: dict[str, dict] = {
    "CWE-502": dict(kind="deserialization_rce", effect="arbitrary_code_execution",
                    safe=["json.loads", "yaml.safe_load"], vstat="codeql"),
    "CWE-915": dict(kind="deserialization_rce", effect="arbitrary_code_execution",
                    safe=["json.loads"], vstat="codeql"),
    "CWE-78":  dict(kind="os_command_injection", effect="arbitrary_command_execution",
                    safe=["shlex.quote"], vstat="semgrep"),
    "CWE-94":  dict(kind="code_injection", effect="arbitrary_code_execution",
                    safe=["ast.literal_eval"], vstat="codeql"),
    "CWE-89":  dict(kind="sql_injection", effect="unauthorized_data_access",
                    safe=["sqlite3.Cursor.execute"], vstat="codeql"),
    "CWE-79":  dict(kind="cross_site_scripting", effect="script_execution",
                    safe=["markupsafe.escape"], vstat="codeql"),
    "CWE-22":  dict(kind="path_traversal", effect="arbitrary_file_read",
                    safe=["os.path.realpath", "pathlib.Path.resolve"], vstat="codeql"),
    "CWE-918": dict(kind="server_side_request_forgery", effect="internal_service_access",
                    safe=["urllib.parse.urlparse"], vstat="codeql"),
}
# CWEs that are a variant of a class above, with the profiles resources/mutation_profiles.yaml
# already gives them (#16): they take that class's defaults.
for _variant, _base in (("CWE-23", "CWE-22"), ("CWE-35", "CWE-22"), ("CWE-77", "CWE-78"),
                        ("CWE-1336", "CWE-94")):
    CWE_PROFILE[_variant] = dict(CWE_PROFILE[_base])
_UNKNOWN = dict(kind="unknown", effect="unknown", safe=[], vstat="codeql")


def infer(text: str, reported_cwes: list[str]) -> dict:
    cat_map = cwe_map()
    low = text.lower()
    reported_cats = {cat_map[c] for c in reported_cwes if c in cat_map}

    evidence = [(cat, cwe, pat) for pat, cat, cwe in _RULES if re.search(pat, low)]
    inferred_cat = evidence[0][0] if evidence else None
    inferred_cwe = evidence[0][1] if evidence else None

    specific_unsupported = [c for c in reported_cwes if c not in GENERIC_CWES and c not in cat_map]
    if len(reported_cats) > 1:
        # CWEs spanning two classes: no single class.
        # Picking one would mark the CVE eligible while its v2 seed fails to validate.
        category, prose_allowed = None, True
    elif reported_cats:
        category, prose_allowed = next(iter(reported_cats)), True
    elif not specific_unsupported:
        category, prose_allowed = inferred_cat, True    # generic/empty labels: prose rescues
    else:
        category, prose_allowed = None, False           # specific unsupported CWE: trust it

    return {
        "reported_cwes": list(reported_cwes),
        "reported_categories": sorted(reported_cats),
        "inferred_category": inferred_cat if prose_allowed else None,
        "inferred_cwe": inferred_cwe if prose_allowed else None,
        "evidence": [f"{cat}/{cwe} <- /{pat}/" for cat, cwe, pat in evidence],
        "category": category,
        "category_from": ("reported CWE" if len(reported_cats) == 1
                          else "advisory prose" if category else None),
        "ambiguous_categories": sorted(reported_cats) if len(reported_cats) > 1 else [],
        "specific_unsupported_cwes": specific_unsupported,
        "agreement": (not reported_cats or inferred_cat in reported_cats or inferred_cat is None),
    }


def profile_for(category: str | None, inferred_cwe: str | None, reported_cwes: list[str]) -> dict:
    """Exploit profile from the most specific CWE in the class: the inferred CWE
    (prose describes the exploited behaviour), then the reported ones."""
    def in_class(prof: dict) -> bool:
        return (category == "deserialization") == (prof["kind"] == "deserialization_rce")

    if category is None:
        return dict(_UNKNOWN)
    for c in (inferred_cwe, *reported_cwes):
        if c and c in CWE_PROFILE and in_class(CWE_PROFILE[c]):
            return dict(CWE_PROFILE[c])
    for prof in CWE_PROFILE.values():
        if in_class(prof):
            return dict(prof)
    return dict(_UNKNOWN)


# ------------------------------------------------------------------ read or write (path CWEs)

#: The path CWEs whose effect can be a read or a write: the CWE alone does not say
#: which, and the witness must (a read writes nothing, so `fs_region` never sees it).
PATH_CWES = frozenset({f"CWE-{n}" for n in (*range(22, 37), 59, 61, 73)})

#: Phrases that say what the traversal does to the file: (pattern, weight). The strong
#: ones name the effect ("read arbitrary files", "arbitrary file write"), the weak ones an
#: operation that usually implies it (include/render/serve vs extract/upload). "Download" has
#: no direction of its own: downloading files FROM the server is a read, downloading TO an
#: attacker-chosen path a write.
_READ = [
    (r"\bread(?:s|ing)? (?:the )?(?:content of |contents of )?(?:arbitrary |any |sensitive |local |"
     r"other |system )*(?:files?|contents?)\b", 3),
    (r"arbitrary (?:local )?file (?:read|disclosure|access)|\bfile reads?\b", 3),
    (r"local file inclusion|\blfi\b|/etc/passwd", 3),
    (r"(?:file|information|data|content) disclosure|disclos(?:e|es|ing) (?:the )?(?:content|files?)", 3),
    (r"access (?:to )?(?:arbitrary |sensitive |any )?(?:system )?files", 2),
    (r"load and render|\bexfiltrat|\bleak", 2),
    (r"\bdownload(?:s|ing)? (?:the )?(?:arbitrary |any |sensitive |local |other |system )*(?:files?|contents?)"
     r"(?! to)\b", 2),
    (r"\binclude\b|\brender|\bserv(?:e|es|ing)\b|loader\b", 1),
]
_WRITE = [
    (r"arbitrary file (?:write|creation|overwrite|deletion)|\bfile writes?\b", 3),
    (r"\bwrit(?:e|es|ing) (?:arbitrary |any |malicious )?(?:files?|to (?:an? )?(?:arbitrary|other|any))", 3),
    (r"overwrit|(?:zip|tar) ?slip|create (?:a |an )?[\w.]* ?files? in", 3),
    (r"\bextract(?:s|ion|ed|ing)?\b|\bunpack|\bupload", 1),
    (r"\bdownload(?:s|ed|ing)?\b[^.]{0,40}? to (?:an? )?(?:arbitrary|attacker|other|any)", 2),
    (r"\bsav(?:e|es|ing)\b", 1),
]


def file_effect(text: str, cwes: list[str]) -> tuple[str | None, str]:
    """For a path CWE: "read", "write" or None (both or neither said), and why.

    Decided from the advisory prose by weighted phrases (`_READ`, `_WRITE`); a side
    needs a higher total than the other to win. None for other CWEs: their witness
    does not depend on it."""
    if not PATH_CWES & set(cwes):
        return None, "not a path CWE"
    low = " ".join(text.lower().split())
    def score(rules):
        hits = [(m.group(0), w) for pat, w in rules for m in [re.search(pat, low)] if m]
        return sum(w for _, w in hits), [h for h, _ in hits]
    r, rh = score(_READ)
    w, wh = score(_WRITE)
    said = f"read {r} {rh}, write {w} {wh}"
    if r > w:
        return "read", f"the advisory says read ({said})"
    if w > r:
        return "write", f"the advisory says write ({said})"
    return None, f"the advisory does not say read or write ({said})" if not (r or w) else \
        f"the advisory says read and write alike ({said})"
