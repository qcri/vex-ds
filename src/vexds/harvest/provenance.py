"""A seed's provenance.yaml: how each value was found, and the values only the harvester reads.

Step 1 of the seed clean-up (wiki/suggestions/seed-provenance-split.md, agreed on #190 on
2026-12-24): every seed keeps every value, but what the build never reads moves out of the four
seed files into `provenance.yaml` beside them. The build never loads that file; the harvester
writes it and checks it (`check`), and `vexds seed split-provenance` moves an existing seed.

    schema_version: 1
    seed_id: ...
    moved:      {<file>.yaml: {<dotted path>: <value>}}   values taken out of the four files, unchanged
    how:        {<file>.yaml: {<dotted path>: {by, source, ..., verified}}}   their `provenance:` blocks
    notes:      {<file>.yaml: <the file's YAML comments, as text>}
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path

import yaml

from ..spec.models import upstream_fix_problem
from ..spec.v2 import FILES, MODELS, PROVENANCE_FILE, Provenance, SeedBundle

#: The values that move, by file (the audit, wiki/raw/2026-12-24-seed-field-audit.md): read by
#: the harvester only, by a validator that now runs here, or by nothing.
MOVE = {
    "seed": ("library.import_name", "library.upstream_fix", "advisory.aliases", "advisory.dates",
             "advisory.disclosed_by"),
    "synth": ("app.commit", "unverified"),
    "verification": ("v_dyn.library_reach_file", "v_dyn.entry_function", "v_dyn.entry_file"),
    "mutation": ("unverified",),
}
SCHEMA_VERSION = 1


# ---- YAML out --------------------------------------------------------------------------------

class _Dumper(yaml.SafeDumper):
    pass


def _str(dumper, data):
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str)


def dump(doc: dict) -> str:
    return yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


# ---- comments --------------------------------------------------------------------------------

def comments(text: str) -> str:
    """The YAML comments of `text`, each with the line it is on (a full-line comment as is, an
    inline one after its key), in order. Text inside a block scalar (`|`, `>`) is not a comment."""
    out, block = [], None
    for line in text.splitlines():
        ind = len(line) - len(line.lstrip())
        if block is not None:
            if line.strip() == "" or ind > block:
                continue
            block = None
        s = line.strip()
        if s.startswith("#"):
            out.append(line.rstrip())
            continue
        q, cut = None, None
        for i, c in enumerate(line):
            if q:
                if c == q:
                    q = None
            elif c in "'\"" and (i == 0 or line[i - 1] in " :[{,-"):
                q = c
            elif c == "#" and i > 0 and line[i - 1] in " \t":
                cut = i
                break
        code = line[:cut] if cut is not None else line
        if re.search(r":\s*[|>][-+]?\s*$", code):
            block = ind
        if cut is not None:
            out.append(f"{code.rstrip()}  {line[cut:].rstrip()}")
    return "\n".join(out) + ("\n" if out else "")


# ---- moving values ---------------------------------------------------------------------------

def _pop(doc: dict, dotted: str):
    parts = dotted.split(".")
    o = doc
    for p in parts[:-1]:
        o = o.get(p) if isinstance(o, dict) else None
        if o is None:
            return False, None
    if not isinstance(o, dict) or parts[-1] not in o:
        return False, None
    return True, o.pop(parts[-1])


def _get(doc: dict, dotted: str):
    o = doc
    for p in dotted.split("."):
        if not isinstance(o, dict) or p not in o:
            return None
        o = o[p]
    return o


def split_docs(docs: dict[str, dict], texts: dict[str, str] | None = None,
               prov: dict | None = None) -> tuple[dict[str, dict], dict]:
    """The four files' parsed YAML with the MOVE values and `provenance:` blocks taken out, and
    the provenance.yaml document that holds them (merged into `prov` when the seed already has
    one). `texts`: the files as written, for their comments."""
    docs = copy.deepcopy(docs)
    sid = docs["seed"].get("seed_id")
    prov = copy.deepcopy(prov) if prov else {"schema_version": SCHEMA_VERSION, "seed_id": sid,
                                             "moved": {}, "how": {}, "notes": {}}
    for name in FILES:
        f = f"{name}.yaml"
        doc = docs[name]
        for path in MOVE[name]:
            found, val = _pop(doc, path)
            if found:
                prov["moved"].setdefault(f, {})[path] = val
        block = doc.pop("provenance", None)
        if block:
            prov["how"].setdefault(f, {}).update(block)
        note = comments(texts[name]) if texts and name in texts else ""
        if note:
            prov["notes"][f] = (prov["notes"].get(f, "") + note) if prov["notes"].get(f) else note
    for k in ("moved", "how", "notes"):
        prov[k] = {f: v for f, v in prov[k].items() if v}
    return docs, prov


def load(seed_dir: Path) -> dict | None:
    """A seed's provenance.yaml, or None when it has none (the older, inline layout)."""
    p = Path(seed_dir) / PROVENANCE_FILE
    return (yaml.safe_load(p.read_text()) or {}) if p.is_file() else None


def moved(prov: dict | None, file: str, path: str):
    """A value moved to provenance.yaml (`moved(p, "seed.yaml", "library.upstream_fix")`)."""
    return ((prov or {}).get("moved") or {}).get(file, {}).get(path)


def how(seed_dir: Path, file: str, path: str) -> Provenance | None:
    """How `path` in `file` got its value (`how(d, "seed.yaml", "sink.fq_call")`): from
    provenance.yaml in a split seed, else from the file's own `provenance:` block."""
    prov = load(seed_dir)
    if prov is not None:
        p = ((prov.get("how") or {}).get(file) or {}).get(path)
    else:
        p = ((yaml.safe_load((Path(seed_dir) / file).read_text()) or {}).get("provenance") or {}).get(path)
    return None if p is None else Provenance.model_validate(p)


def merged(doc: dict, prov: dict | None, file: str) -> dict:
    """`doc` (one parsed seed file) with the values moved out of it put back, for harvester
    tools that read the older one-file view (`merged(seed, load(d), "seed.yaml")`)."""
    doc = copy.deepcopy(doc)
    for path, val in (((prov or {}).get("moved") or {}).get(file) or {}).items():
        *parents, last = path.split(".")
        o = doc
        for p in parents:
            o = o.setdefault(p, {})
        o.setdefault(last, val)
    return doc


# ---- the harvester's check -------------------------------------------------------------------

def check(b: SeedBundle, prov: dict | None) -> list[str]:
    """What a split seed's provenance.yaml must hold, from the validators that left the four
    files (#190): upstream_fix with a root cause, the dates behind `disclosed`, a provided app's
    commit, a verified recipe, and `verified` flags in step with `unverified`. [] when fine."""
    if prov is None:
        return []
    out = []
    if prov.get("seed_id") != b.seed.seed_id:
        out.append(f"{PROVENANCE_FILE}: seed_id {prov.get('seed_id')!r} is not {b.seed.seed_id!r}")
    lib = b.seed.library
    up = lib.upstream_fix if lib.upstream_fix is not None else moved(prov, "seed.yaml", "library.upstream_fix")
    p = upstream_fix_problem(up, b.seed.sink.vulnerable_functions, "sink.vulnerable_functions")
    if p:
        out.append(p + f" (in {PROVENANCE_FILE} moved.seed.yaml)")
    dates = moved(prov, "seed.yaml", "advisory.dates") or {}
    if dates:
        earliest = min(str(d) for d in dates.values())
        if str(b.seed.advisory.disclosed) != earliest:
            out.append(f"advisory.disclosed {b.seed.advisory.disclosed} is not the earliest of the dates in "
                       f"{PROVENANCE_FILE} ({earliest})")
        by = moved(prov, "seed.yaml", "advisory.disclosed_by")
        if by is not None and str(dates.get(by)) != earliest:
            out.append(f"advisory.disclosed_by {by!r} is not a key of the dates dated {earliest}")
    elif b.seed.advisory.disclosed:
        out.append(f"advisory.disclosed is set but {PROVENANCE_FILE} has no dates")
    if b.synth.consumer == "provided" and not (b.synth.app.commit or moved(prov, "synth.yaml", "app.commit")):
        out.append("consumer: provided requires app.commit (in synth.yaml or moved there)")
    how = prov.get("how") or {}
    if b.synth.sink_recipe is not None:
        r = (how.get("synth.yaml") or {}).get("sink_recipe") or {}
        if r.get("by") not in ("llm", "human") or not r.get("verified"):
            out.append("sink_recipe needs how.synth.yaml.sink_recipe with by: llm or human and verified: true")
    for name in ("seed", "verification"):
        f, part = f"{name}.yaml", getattr(b, name)
        for field in MODELS[name].LLM_FIELDS:
            val = part.field_value(field)
            if field in MODELS[name].OPTIONAL_LLM_FIELDS and val in (None, ""):
                continue
            ok = bool(((how.get(f) or {}).get(field) or {}).get("verified")) and val not in (None, "")
            if ok and field in part.unverified:
                out.append(f"{f}: {field} is verified in {PROVENANCE_FILE} but listed in `unverified`")
            if not ok and field not in part.unverified:
                out.append(f"{f}: {field} is not verified in {PROVENANCE_FILE} but not listed in `unverified`")
    return out


# ---- an existing seed ------------------------------------------------------------------------

#: What the legacy Seed may lose in the move (#190: fine): the build reads neither.
def _comparable(seed) -> dict:
    d = seed.model_dump(mode="json")
    d["library"].pop("upstream_fix", None)
    rp = (d.get("synth") or {}).get("sink_recipe_provenance")
    if rp:
        d["synth"]["sink_recipe_provenance"] = {"verified": rp.get("verified")}
    return d


def split_seed(seed_dir: Path) -> str:
    """Move one seed folder to the split layout in place. Returns "split" or "already split";
    raises ValueError (and leaves the files as they were) if the result does not load, fails the
    check, or adapts to a different legacy Seed."""
    from ..spec.adapt import AdaptError, to_seed
    seed_dir = Path(seed_dir)
    texts = {n: (seed_dir / f"{n}.yaml").read_text() for n in FILES}
    docs = {n: yaml.safe_load(t) or {} for n, t in texts.items()}
    old_prov = load(seed_dir)
    before = SeedBundle.from_docs(docs, split=old_prov is not None, seed_dir=seed_dir)
    try:
        seed_before = _comparable(to_seed(before))
    except AdaptError:
        seed_before = None                      # refused by the build either way: compare the bundles
    new_docs, prov = split_docs(docs, texts, old_prov)
    if old_prov is not None and new_docs == docs:
        return "already split"
    old_prov_text = (seed_dir / PROVENANCE_FILE).read_text() if old_prov is not None else None
    try:
        for n in FILES:
            (seed_dir / f"{n}.yaml").write_text(dump(new_docs[n]))
        (seed_dir / PROVENANCE_FILE).write_text(dump(prov))
        after = SeedBundle.load(seed_dir)
        problems = check(after, prov)
        if problems:
            raise ValueError("; ".join(problems))
        if seed_before is not None and _comparable(to_seed(after)) != seed_before:
            raise ValueError("the build would read a different seed after the move")
    except Exception as e:
        for n in FILES:
            (seed_dir / f"{n}.yaml").write_text(texts[n])
        if old_prov_text is None:
            (seed_dir / PROVENANCE_FILE).unlink(missing_ok=True)
        else:
            (seed_dir / PROVENANCE_FILE).write_text(old_prov_text)
        raise ValueError(f"{seed_dir.name}: not split, files left as they were: {e}") from e
    return "split"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed split-provenance",
        description="Move what only the harvester reads (how each value was found, dates, aliases, "
                    "upstream_fix, dead V_dyn fields, comments) out of v2 seed folders into "
                    "provenance.yaml, which the build never loads. Checks that each seed still "
                    "loads and adapts to the same legacy Seed, and leaves it as it was otherwise.")
    ap.add_argument("seeds", nargs="+", type=Path, help="v2 seed folders")
    ap.add_argument("--check", action="store_true", help="only check split seeds; change nothing")
    a = ap.parse_args(argv)
    rows, bad = [], 0
    for d in a.seeds:
        try:
            if a.check:
                prov = load(d)
                problems = check(SeedBundle.load(d), prov) if prov is not None else ["not split"]
                status = "ok" if not problems else "; ".join(problems)
                bad += bool(problems)
            else:
                status = split_seed(d)
        except Exception as e:                              # noqa: BLE001 - report every seed
            status, bad = f"error: {e}", bad + 1
        rows.append({"seed": d.name, "status": status})
        print(f"{d.name}: {status}", flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
