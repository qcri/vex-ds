"""Safe alternatives for a seed's c.api, read from the seed's own fix (issue #18).

One LLM call per seed: given the library, its vulnerable call (c.api), the CWE
and the fix diff (`fixcommit.gather_fix`), the model writes
  - `note`: a few sentences on what the fix changed, whether the package offers
    a safe variant or a safe flag (e.g. `torch.load(..., weights_only=True)`),
    whether Python's standard library has one, and whether it is a true drop-in;
  - `alternatives`: fully qualified callables a consumer can call instead.
Each callable is checked: in the installed package when `--resolve` ran (it may
also come from a dependency installed with it), or by import when it is in the
standard library; otherwise it is left unchecked. Only checked callables replace
the class default in `safe_alternatives`; the note is always kept, as
LLM-written text for a person to read.

Why per seed: the RESCUE experiment on the paper CVEs (comment on #18,
2026-10-01) found that what the LLM recovers is the library's own fix, which a
per-CWE summary (RESCUE's design) merges with unrelated libraries. With no fix
diff, there is nothing to read and the CWE default stays.

Model and client as the c.api judge (`harvest/judge.py`, $VEXDS_RECON_MODEL).
Responses are cached per prompt under the harvest cache.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import sys

from .fixcommit import FixPatch, source_hunks
from .sources import CACHE_DIR

PATCH_CHARS = 7000          # per fix diff in the prompt
MAX_PATCHES = 3

SYSTEM = (
    "You read the security fix of one Python library and say what a program that uses the "
    "library should call instead of the vulnerable API. Base every statement on the diff; do not "
    "invent APIs. Answer ONLY JSON: "
    '{"note": "<2-4 sentences: what the fix changed; whether this package itself offers a safe '
    "variant of the vulnerable call (name it) or a safe argument or flag (name it); whether the "
    "Python standard library has one; whether it is a true drop-in (same arguments) or needs code "
    'changes; say so plainly if there is no safe alternative>", '
    '"alternatives": ["<fully qualified callables a consumer can call instead, e.g. yaml.safe_load; '
    "only real callables you can see in the diff or know exist in this library or the standard "
    'library; a flag-only fix goes in the note, not here; [] if none>"]}'
)


def _ask(client, model: str, user: str) -> tuple[dict, int, int, bool, str]:
    sha = hashlib.sha256((model + "\n" + SYSTEM + "\n" + user).encode()).hexdigest()[:16]
    cf = CACHE_DIR / "safealt" / f"{sha}.json"
    if cf.exists():
        try:
            d = json.loads(cf.read_text())
            return d["out"], d.get("in", 0), d.get("out_tokens", 0), True, sha
        except (ValueError, KeyError):
            pass
    resp = client.messages.create(model=model, max_tokens=700, system=SYSTEM,
                                  messages=[{"role": "user", "content": user}])
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    out = _parse(text)
    u = getattr(resp, "usage", None)
    t_in, t_out = (getattr(u, "input_tokens", 0) or 0, getattr(u, "output_tokens", 0) or 0) if u else (0, 0)
    try:
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(json.dumps({"out": out, "in": t_in, "out_tokens": t_out, "raw": text[:800]}))
    except OSError:
        pass
    return out, t_in, t_out, False, sha


def _parse(text: str) -> dict:
    """The model's JSON, checked for shape: a malformed reply gives no note and no
    alternatives instead of crashing the harvest (the endpoint enforces no schema).
    The note is flattened to one line, so it cannot carry line breaks into the
    seed files (a multi-line value broke the legacy writer's inline markers)."""
    try:
        out = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except (ValueError, json.JSONDecodeError):
        out = None
    if not isinstance(out, dict):
        return {"note": None, "alternatives": []}
    note = out.get("note")
    note = " ".join(note.split()) if isinstance(note, str) else ""
    alts = out.get("alternatives")
    alts = [a.strip() for a in alts if isinstance(a, str) and a.strip()] if isinstance(alts, list) else []
    return {"note": note or None, "alternatives": alts}


def _stdlib_callable(name: str) -> bool:
    """True if `name` is a callable in Python's standard library (safe to import)."""
    top = name.split(".")[0]
    if top not in getattr(sys, "stdlib_module_names", ()):
        return False
    parts = name.split(".")
    for i in range(len(parts), 0, -1):
        try:
            obj = importlib.import_module(".".join(parts[:i]))
        except ImportError:
            continue
        for a in parts[i:]:
            obj = getattr(obj, a, None)
            if obj is None:
                return False
        return callable(obj)
    return False


def _check(name: str, purl: str | None, version: str | None, resolve: bool) -> dict:
    if _stdlib_callable(name):
        return {"name": name, "verified": True, "where": "stdlib"}
    if resolve and purl and version:
        from . import resolve as R
        r = R.resolve(purl, version, name)
        return {"name": name, "verified": bool(r.get("found")),
                "where": r.get("module") if r.get("found") else None}
    return {"name": name, "verified": None, "where": None}       # not checked


def suggest(*, vuln_id: str, library: str | None, version: str | None, fixed_version: str | None,
            c_api: str | None, cwe: list[str], fixes: list[FixPatch], resolve: bool = False) -> dict | None:
    """The note and checked alternatives, or None when there is no usable fix diff."""
    parts = []
    for f in fixes[:MAX_PATCHES]:
        hunks = source_hunks(f.text, PATCH_CHARS)
        if hunks.strip():
            parts.append(f"### Fix diff ({f.source}: {f.url})\n```diff\n{hunks}\n```")
    if not parts:
        return None
    from . import judge
    client, model = judge._client()
    user = (f"Library: {library} (vulnerable version {version}; fixed in {fixed_version or 'unknown'})\n"
            f"Vulnerable call (c.api): {c_api or 'unknown'}\nCWE: {', '.join(cwe) or 'unknown'}\n"
            f"Advisory: {vuln_id}\n\n" + "\n\n".join(parts))
    out, t_in, t_out, cached, sha = _ask(client, model, user)
    purl = f"pkg:pypi/{library}" if library else None
    synth = (os.environ.get("VEXDS_ANTHROPIC_MODEL") or os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL")
             or judge.DEFAULT_SYNTH_MODEL)
    return {
        "note": out["note"],
        "alternatives": [_check(a, purl, version, resolve) for a in out["alternatives"]],
        "fix_sources": [f.source for f in fixes[:MAX_PATCHES]],
        "model": model, "prompt_sha": sha, "same_model_as_synth": model == synth,
        "tokens_in": t_in, "tokens_out": t_out, "cached": cached,
    }
