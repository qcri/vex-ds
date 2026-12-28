"""LLM judge of the root cause among the functions a fix changed (chain redesign, step 2).

`vulnfuncs` diffs the affected and fixed code function by function and narrows the
changed functions by rules (a linked fix commit, the advisory naming one). Raw "changed
by the fix" labels are often wrong: a release diff carries refactors and features, and a
fix commit also changes the functions that only carry the fix. This judge shows the model
each candidate's own diff with those signals, and asks for one label per candidate:

    root_cause       its own logic is the flaw the advisory describes; the fix corrects it
    supporting_fix   changed to carry the fix (passes a new argument, uses a new helper,
                     a new error), its own logic was not unsafe
    incidental       not this CVE (refactor, feature, typing, another bug)

after PrismVul (arXiv 2612.00291: about 92% agreement with human labels). The root cause
is every candidate labelled root_cause; none is an abstention (the flaw is not in the
shown diff: a wrong version pair, a fix in another distribution or in compiled code).
The judge only labels the candidates it is shown: it cannot add a function.

Which candidates are shown (`pool`): the ones a linked fix commit changes when there are
any, else every changed function; above CAP, those the advisory names or whose changed
lines match the CVE class first. The model and the backend are the harvester judge's
(`judge._client`, $VEXDS_RECON_MODEL); replies are cached per prompt under the harvest
cache.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .sources import CACHE_DIR

CAP = 40                 # candidates shown at most
DIFF_LINES = 80          # diff lines shown per candidate at most
SUCCESSOR_MIN = 0.3      # similarity a removed def's successor needs (difflib ratio of the sources)
ADVISORY_CHARS = 3000
LABELS = ("root_cause", "supporting_fix", "incidental")
PROMPT_VERSION = 2

SYSTEM = """You find the ROOT CAUSE of a vulnerability in a Python library, among the functions its fix changed.

You get the CVE's advisory text and CWE, and a list of candidate functions. Each candidate has an id, its name
(file: qualname), how the fix touched it (changed / removed / referenced; a removed function's note names the
added function its fixed code moved to, and its diff is against that one), signals (changed by a fix commit the
advisory links; named in the advisory; changed lines match the vulnerability class; a check-only change and what
the check guards), and its own unified diff, affected version (-) to fixed version (+).

Label EVERY candidate with exactly one of:
- "root_cause": the function's own logic is the flaw the advisory describes, and the fix corrects that logic:
  a missing or wrong check, an unsafe construction of a path, command, URL or query, an unsafe load or eval.
  When the fix adds a check inside a function that guards that same function's own operation, the function is
  the root cause. The same flaw fixed in several functions gives several root causes.
- "supporting_fix": changed only so the fix works (passes a new argument through, calls a new helper, raises a
  new error, adapts a signature, logs); its own logic was not unsafe before the fix.
- "incidental": not this CVE (refactoring, a feature, typing, formatting, another bug).

Read the diffs; a name in the advisory or a fix-commit signal is a hint, not proof. If no candidate holds the
flaw the advisory describes (the diff shows other changes only), label none root_cause and say so in "why".

Reply with ONE JSON object and nothing else:
{"labels": {"<id>": "root_cause" | "supporting_fix" | "incidental", ...},
 "root_cause": ["<id>", ...],
 "why": "<= 60 words: the flaw, and where the fix corrects it"}"""


@dataclass
class RootCause:
    functions: list[dict[str, str]]          # [{installed path: qualname}], the root cause
    labels: dict[str, str]                   # "path: qualname" -> label, every candidate shown
    why: str
    abstained: bool                          # the judge labelled no candidate root_cause
    model: str = ""
    prompt_sha: str = ""
    same_model_as_synth: bool = False
    cached: bool = False
    shown: int = 0                           # candidates in the prompt
    live: int = 0                            # candidates the diff has (changed, removed, referenced)
    pool_from: str = ""
    tokens: dict[str, int] = field(default_factory=dict)
    error: str | None = None                 # the judge could not run or gave no usable reply

    def as_dict(self) -> dict:
        return asdict(self)


def pool(cands: list) -> tuple[list, str]:
    """The candidates to show, and which rule chose them."""
    live = [c for c in cands if c.kind != "added"]
    fixc = [c for c in live if c.in_fix_commit]
    picked, why = (fixc, "changed by a linked fix commit") if fixc else (live, "every changed function")
    if len(picked) > CAP:
        picked = sorted(picked, key=lambda c: (not c.named_in_advisory, not c.touches_class))[:CAP]
        why += f", the first {CAP} by advisory name and class keywords"
    return picked, why


def _source(files: dict[str, str], path: str, qualname: str) -> str:
    from .vulnfuncs import _defs
    src = files.get(path)
    if not src:
        return ""
    defs = (_defs(src) or {}).get(qualname) or []
    return "\n\n".join(ast.get_source_segment(src, d) or "" for d in defs)


def _diff(old: str, new: str) -> str:
    lines = list(difflib.unified_diff(old.splitlines(), new.splitlines(), "affected", "fixed", n=3, lineterm=""))
    if len(lines) > DIFF_LINES:
        lines = lines[:DIFF_LINES] + [f"... ({len(lines) - DIFF_LINES} more diff lines)"]
    return "\n".join(lines)


def successor(c, added: list, old: dict[str, str], new: dict[str, str]) -> tuple[object, float] | None:
    """The added def most like a removed one (a fix that renames, moves or splits a
    function leaves it `removed`, and its fixed code under another name): same file
    first, then any file; None below SUCCESSOR_MIN."""
    src = _source(old, c.path, c.qualname)
    if not src:
        return None
    best = None
    for same_file in (True, False):
        for a in added:
            if (a.path == c.path) != same_file:
                continue
            r = difflib.SequenceMatcher(None, src, _source(new, a.path, a.qualname), autojunk=False).ratio()
            if r >= SUCCESSOR_MIN and (best is None or r > best[1]):
                best = (a, r)
        if best:
            return best
    return None


def records(shown: list, old: dict[str, str], new: dict[str, str], cands: list | None = None) -> list[dict]:
    added = [c for c in cands or [] if c.kind == "added"]
    out = []
    for i, c in enumerate(shown, 1):
        note = None
        if c.kind == "referenced":
            diff = "\n".join(c.lines[:DIFF_LINES])
        elif c.kind == "removed" and (succ := successor(c, added, old, new)):
            a, r = succ
            diff = _diff(_source(old, c.path, c.qualname), _source(new, a.path, a.qualname))
            note = f"removed; its fixed code is most like the added {a.path}: {a.qualname} (similarity {r:.2f})"
        else:
            diff = _diff(_source(old, c.path, c.qualname), _source(new, c.path, c.qualname))
        if c.kind == "removed":
            here = [a.qualname for a in added if a.path == c.path]
            if here:
                note = (note + "; " if note else "removed; ") + f"added in the same file: {', '.join(here[:12])}"
        signals = [s for s, on in (("in_fix_commit", c.in_fix_commit), ("named_in_advisory", c.named_in_advisory),
                                   ("touches_class", c.touches_class)) if on]
        if c.check_only:
            signals.append("check_only" + (f", guards: {', '.join(c.protects)}" if c.protects else ""))
        rec = {"id": f"c{i}", "name": f"{c.path}: {c.qualname}", "kind": c.kind,
               "signals": signals, "diff": diff or "(no source diff: the change is outside the def body)"}
        if note:
            rec["note"] = note
        out.append(rec)
    return out


def _parse(text: str, ids: list[str]) -> dict | None:
    try:
        out = json.loads(text[text.index("{"):text.rindex("}") + 1])
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(out, dict) or not isinstance(out.get("labels"), dict):
        return None
    labels = {k: v for k, v in out["labels"].items() if k in ids and v in LABELS}
    # the root cause is what the labels say; a `root_cause` list that disagrees is not trusted
    return {"labels": labels, "root_cause": [i for i in ids if labels.get(i) == "root_cause"],
            "why": str(out.get("why", ""))[:500]}


def judge(vuln_id: str, cwes: list[str], advisory: str, cands: list, old: dict[str, str],
          new: dict[str, str], use_cache: bool = True) -> RootCause:
    from . import judge as J
    shown, pool_from = pool(cands)
    live = sum(c.kind != "added" for c in cands)
    if not shown:
        return RootCause([], {}, "no changed function to judge", True, shown=0, live=live, pool_from=pool_from)
    recs = records(shown, old, new, cands)
    user = json.dumps({"cve": vuln_id, "cwe": cwes, "advisory": advisory[:ADVISORY_CHARS],
                       "candidates": recs}, indent=1)
    J._load_env()
    model = os.environ.get("VEXDS_RECON_MODEL") or J.DEFAULT_MODEL
    synth = os.environ.get("VEXDS_ANTHROPIC_MODEL") or os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL") \
        or J.DEFAULT_SYNTH_MODEL
    sha = hashlib.sha256((model + "\n" + SYSTEM + "\n" + user).encode()).hexdigest()[:16]
    ids = [r["id"] for r in recs]
    by_id = {r["id"]: c for r, c in zip(recs, shown)}
    base = dict(model=model, prompt_sha=sha, same_model_as_synth=model == synth, shown=len(shown), live=live,
                pool_from=pool_from)

    def result(p: dict, **kw) -> RootCause:
        return RootCause([by_id[i].entry for i in p["root_cause"]],
                         {f"{by_id[i].path}: {by_id[i].qualname}": lab for i, lab in p["labels"].items()},
                         p["why"], not p["root_cause"], **base, **kw)

    cf = CACHE_DIR / "rootcause" / f"v{PROMPT_VERSION}" / f"{vuln_id}.{sha}.json"
    if use_cache and cf.exists():
        try:
            d = json.loads(cf.read_text())
            return result(d, cached=True, tokens=d.get("tokens", {}))
        except (ValueError, KeyError):
            pass
    try:
        client, model = J._client()
    except J.JudgeUnavailable as e:
        return RootCause([], {}, "", True, **base, error=str(e))
    req = dict(model=model, max_tokens=4000, system=SYSTEM, messages=[{"role": "user", "content": user}])
    try:
        resp = client.messages.create(**req, thinking={"type": "adaptive"}, output_config={"effort": "medium"})
    except TypeError:
        resp = client.messages.create(**req)
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    u = getattr(resp, "usage", None)
    tokens = {"in": getattr(u, "input_tokens", 0) or 0, "out": getattr(u, "output_tokens", 0) or 0} if u else {}
    p = _parse(text, ids)
    if p is None or set(p["labels"]) != set(ids):
        return RootCause([], {}, "", True, **base, tokens=tokens,
                         error=f"no usable reply (labelled {len(p['labels']) if p else 0} of {len(ids)}): "
                               f"{text[:200]!r}")
    try:
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(json.dumps({**p, "tokens": tokens, "raw": text[:2000]}))
    except OSError:
        pass
    return result(p, tokens=tokens)


# ------------------------------------------------------------------ into a harvested seed

def vcnp_list(prop) -> list[dict[str, str]]:
    """What VCNP stubs: the judge's root cause, plus what a check-only root cause guards
    (vulnfuncs rule 4). The check itself is the root cause (copier `_render_template`,
    pyjwt `PyJWKClient.__init__`); the functions it guards run the harm, and stubbing only
    the check would leave them running."""
    rc = prop.root_cause or {}
    roots = {(p, q) for e in rc.get("functions", []) for p, q in e.items()}
    out: list[tuple[str, str]] = []
    for c in prop.candidates:
        if (c.path, c.qualname) in roots:
            out.append((c.path, c.qualname))
            out.extend((c.path, x) for x in c.protects if c.check_only)
    for r in roots:                                  # a root cause not among the candidates (should not happen)
        if r not in out:
            out.append(r)
    return [{p: q} for p, q in dict.fromkeys(out)]


def apply_to_seed(seed_dir: Path) -> dict:
    """Run the judge on a harvested v2 seed and, when it names a root cause, write
    sink.vulnerable_functions (`vcnp_list`) and library.upstream_fix into seed.yaml, both
    marked by: llm / auto and left in `unverified`. Returns what was done."""
    import yaml
    from .vulnfuncs import propose
    path = Path(seed_dir) / "seed.yaml"
    text = path.read_text()
    head = "".join(ln for ln in text.splitlines(keepends=True)[:40] if ln.startswith("#"))
    seed = yaml.safe_load(text)
    if (seed.get("sink") or {}).get("vulnerable_functions"):
        return {"applied": False, "why": "the seed already lists vulnerable_functions"}
    prop = propose(seed, judge=True)
    rc = prop.root_cause
    if rc is None or rc.get("error") or rc.get("abstained"):
        why = ("no diff to judge: " + (prop.needs_human or prop.why)) if rc is None else \
            (f"judge not run: {rc['error']}" if rc.get("error") else f"judge abstained: {rc.get('why')}")
        return {"applied": False, "why": why, "root_cause": rc}
    funcs = vcnp_list(prop)
    seed.setdefault("sink", {})["vulnerable_functions"] = funcs
    seed.setdefault("library", {})["upstream_fix"] = prop.upstream_fix
    prov = seed.setdefault("provenance", {})
    guarded = len(funcs) - len(rc["functions"])
    prov["sink.vulnerable_functions"] = {
        "by": "llm", "model": rc["model"], "prompt_sha": rc["prompt_sha"],
        "source": (f"root-cause judge (harvest/rootcause.py v{PROMPT_VERSION}) over the functions the fix "
                   f"changed ({rc['shown']} of {rc['live']} shown: {rc['pool_from']}): {rc['why']}"
                   + (f"; plus {guarded} function(s) the check-only root cause guards (vulnfuncs rule 4)"
                      if guarded else "")
                   + ("; SAME model as SYNTH: schema v2 model separation not met"
                      if rc.get("same_model_as_synth") else ""))}
    prov["library.upstream_fix"] = {"by": "auto", "source": f"vulnfuncs: {prop.upstream_fix_from}"}
    unv = list(seed.get("unverified") or [])
    for f in ("sink.vulnerable_functions", "library.upstream_fix"):
        if f not in unv:
            unv.append(f)
    seed["unverified"] = unv
    path.write_text(head + yaml.safe_dump(seed, sort_keys=False, allow_unicode=True, width=100))
    return {"applied": True, "vulnerable_functions": funcs, "upstream_fix": prop.upstream_fix,
            "root_cause": rc}
