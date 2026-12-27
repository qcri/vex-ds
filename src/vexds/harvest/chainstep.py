"""The harvester's chain step: keep a seed only when its chain (entry -> root cause -> sink) ran.

Jawed's request (2026-12-24): the harvester itself removes the seeds with no verified chain.
sink-find (`sinkdriver.find`) has an LLM write a driver for the seed's entry point and root
cause, runs it on the affected and the fixed release (`sinkrun`), and keeps a marked effect only
the affected release shows, caused by a root-cause function. The chain is **verified** when:

  1. sink-find found such an effect, with the root cause involved by `stack`, `returned` or
     `output` (`STRONG`). `passed`, the weaker label (the root cause saw the marked value and let
     it through), is not enough until #190 decides how such seeds are accepted;
  2. the root cause it saw is one of the seed's `sink.vulnerable_functions`;
  3. the entry the driver went through (the outermost frame of the library on the effect's stack)
     is the seed's `sink.fq_call` (`entry.matches`).

A verified chain is written to seed.yaml: `sink.fq_call`, `sink.module` and
`sink.vulnerable_functions` become verified (their provenance says by what run) and leave
`unverified`; `sink.harmful_calls`, when the seed has none, is the call the root-cause function
made on the effect's stack (`harmful_call`), auto and verified. The other fields stay as they were.

A seed whose chain is not verified is left as written; `vexds seed harvest --chain` moves it to
`<out>/v2-unverified/` with the reason. The run (drivers, results) is kept under
`<out>/chain/<seed id>/` and the verdict in `<out>/chain/<seed id>.json`.

The static chain-check (`chaincheck`) is not run here: it gates nothing, by design.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

#: How a root-cause function may be involved for the chain to count as verified.
STRONG = ("stack", "returned", "output")
#: The fields a verified chain verifies (seed.yaml paths).
CHAIN_FIELDS = ("sink.fq_call", "sink.module", "sink.vulnerable_functions")
UNVERIFIED_DIR = "v2-unverified"
CHAIN_DIR = "chain"


@dataclass
class Chain:
    seed: str
    verified: bool = False
    why: str | None = None               # why not, when not verified
    entry: str | None = None             # "path: qualname" of the entry the driver went through
    root_cause: str | None = None
    rc_via: str | None = None
    sink: str | None = None              # "path: qualname" of the innermost library frame
    effect: str | None = None            # "<event> <first arg>"
    harmful_call: str | None = None      # written to sink.harmful_calls (None: not found, or already set)
    run: str | None = None               # the sink-find run folder
    model: str | None = None
    written: list[str] = field(default_factory=list)   # the seed.yaml fields it changed

    def to_dict(self):
        return asdict(self)


# ------------------------------------------------------------------ reading the release's code

def _dotted(expr: ast.AST) -> str | None:
    parts = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if not isinstance(expr, ast.Name):
        return None
    return ".".join([expr.id, *reversed(parts)])


def _function(tree: ast.AST, qualname: str):
    """The def `qualname` names (`A.f`, `f.<locals>.g`) in `tree`, or None."""
    want = [p for p in qualname.split(".") if p != "<locals>"]

    def walk(node, path):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                p = [*path, ch.name]
                if p == want and not isinstance(ch, ast.ClassDef):
                    return ch
                if want[:len(p)] == p:
                    hit = walk(ch, p)
                    if hit is not None:
                        return hit
        return None
    return walk(tree, [])


def harmful_call(files: dict[str, str], root_cause: str, rc_at: list | None, event: str) -> str | None:
    """The call the root-cause function made at `rc_at` = [line, callee] on the effect's stack, by
    its dotted name as the library's code writes it (`sink.harmful_calls`). The call on that line
    whose name ends with the callee (a Python function the root cause called), or, for a C call
    (callee None), with the event's last part (`open`, `Popen`), or the line's only call. None
    when it cannot be told."""
    if not rc_at or ": " not in root_cause:
        return None
    path, qualname = root_cause.split(": ", 1)
    src = files.get(path) or next((t for p, t in files.items() if p.endswith("/" + path)), None)
    if src is None:
        return None
    try:
        fn = _function(ast.parse(src), qualname)
    except SyntaxError:
        return None
    if fn is None:
        return None
    line, callee = rc_at[0], rc_at[1]
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)
             and n.lineno <= line <= (n.end_lineno or n.lineno)]
    named = [(d, n) for n in calls if (d := _dotted(n.func))]
    want = callee or event.rsplit(".", 1)[-1]
    hits = sorted({d for d, _ in named if d.rsplit(".", 1)[-1] == want})
    if len(hits) == 1:
        return hits[0]
    if callee is None and len({d for d, _ in named}) == 1:
        return named[0][0]
    return None


def _entry_candidates(frames: list):
    """The defs that may be the entry, from the outermost package frames (outer first): each
    frame and the defs it is nested in (a lambda or closure inside `Dataset.squash` is that
    call), going inward only past a nested function (a decorator's `wrapper`), whose caller
    is the decorated function."""
    for path, qualname in frames:
        yield path, qualname
        parts = qualname.split(".<locals>.")
        for i in range(len(parts) - 1, 0, -1):
            yield path, ".<locals>.".join(parts[:i])
        if len(parts) == 1:
            return


def _entry_matches(files: dict[str, str], frames: list | None, fq_call: str) -> list | None:
    """The [path, qualname] of the first entry candidate the seed's `fq_call` names, or None."""
    if not frames:
        return None
    from . import entry as E
    g = E.build(files)
    names = E.public_names(g)
    for path, qualname in _entry_candidates(frames):
        did = E.locate(g, path, qualname)
        if did is not None and E.matches({"id": did, "names": names.get(did, [])}, fq_call):
            return [path, qualname]
    return None


def _in_list(root_cause: str, funcs: list[dict]) -> bool:
    path, qualname = root_cause.split(": ", 1)
    return any(q == qualname and (p == path or p.endswith("/" + path) or path.endswith("/" + p))
               for ent in funcs for p, q in ent.items())


# ------------------------------------------------------------------ the verdict

def judge(seed: dict, found, files: dict[str, str]) -> Chain:
    """The chain verdict for a seed (seed.yaml as a dict) from a sink-find result (`Found`)."""
    c = Chain(seed.get("seed_id", "?"), model=getattr(found, "model", None))
    if not found.found:
        c.why = "sink-find found no marked effect the affected release alone shows" + (
            f" ({found.error})" if found.error else "")
        return c
    c.entry = f"{found.entry[0]}: {found.entry[1]}" if found.entry else None
    c.sink = f"{found.sink[0]}: {found.sink[1]}" if found.sink else None
    c.root_cause, c.rc_via = found.root_cause, found.rc_via
    c.effect = f"{found.effect['event']} {(found.effect.get('args') or [''])[0]}"[:200] if found.effect else None
    sink = seed.get("sink") or {}
    if found.rc_via not in STRONG:
        c.why = (f"the root cause was involved only by {found.rc_via!r}: not enough until #190 decides "
                 "how such seeds are accepted")
        return c
    if not found.root_cause or not _in_list(found.root_cause, sink.get("vulnerable_functions") or []):
        c.why = f"the root cause sink-find saw ({found.root_cause}) is not in sink.vulnerable_functions"
        return c
    fq = sink.get("fq_call") or ""
    frames = getattr(found, "outer", None) or ([found.entry[:2]] if found.entry else None)
    hit = _entry_matches(files, frames, fq)
    if hit is None:
        c.why = f"the driver went in through {c.entry}, not the seed's sink.fq_call {fq}"
        return c
    c.entry = f"{hit[0]}: {hit[1]}"
    c.verified = True
    if sink.get("harmful_calls") is None:
        c.harmful_call = harmful_call(files, found.root_cause, getattr(found, "rc_at", None),
                                      found.effect["event"] if found.effect else "")
    return c


def apply(seed_dir: Path, c: Chain) -> list[str]:
    """Write a verified chain into seed.yaml (the fields it changed). Not verified: nothing."""
    import yaml
    if not c.verified:
        return []
    path = Path(seed_dir) / "seed.yaml"
    text = path.read_text()
    head = "".join(ln for ln in text.splitlines(keepends=True)[:40] if ln.startswith("#"))
    seed = yaml.safe_load(text)
    prov = seed.setdefault("provenance", {})
    how = (f"chain verified by sink-find ({c.run or 'run'}): entry {c.entry} -> root cause {c.root_cause} "
           f"({c.rc_via}) -> {c.effect} at {c.sink}")
    written = []
    for f in CHAIN_FIELDS:
        p = dict(prov.get(f) or {"by": "auto"})
        p["verified"] = True
        p["source"] = (p.get("source") + "; " if p.get("source") else "") + how
        prov[f] = p
        written.append(f)
    if c.harmful_call:
        seed.setdefault("sink", {})["harmful_calls"] = [c.harmful_call]
        prov["sink.harmful_calls"] = {
            "by": "auto", "verified": True,
            "source": f"the call {c.root_cause} made on the effect's stack ({c.effect}), sink-find ({c.run or 'run'})"}
        written.append("sink.harmful_calls")
    seed["unverified"] = [u for u in (seed.get("unverified") or []) if u not in written]
    path.write_text(head + yaml.safe_dump(seed, sort_keys=False, allow_unicode=True, width=100))
    return written


def load_found(path: Path):
    """A sink-find result (found.json) as `Found`, keys a newer or older run does not have left out."""
    from dataclasses import fields

    from .sinkdriver import Found
    d = json.loads(Path(path).read_text())
    names = {f.name for f in fields(Found)}
    return Found(**{k: v for k, v in d.items() if k in names})


def run(seed_dir: Path, out_dir: Path, rounds: int | None = None, report: bool = True,
        from_found: Path | None = None) -> Chain:
    """sink-find on `seed_dir`, the verdict, and a verified chain written into it; the run under
    `out_dir/<seed id>/`, the verdict as `out_dir/<seed id>.json`. seed.yaml is put back when the
    written seed does not validate (the verdict then says why). With `from_found`, a folder of
    earlier sink-find runs (`<from_found>/<seed id>/found.json`, a replay's too), that result is
    judged and no model is called; a seed with none there is not verified."""
    import yaml

    from . import emit_v2
    from . import sinkdriver as SD
    from .vulnfuncs import release_files
    seed_dir, out_dir = Path(seed_dir), Path(out_dir)
    seed = yaml.safe_load((seed_dir / "seed.yaml").read_text())
    lib = seed.get("library") or {}
    if from_found is not None:
        rd = Path(from_found) / seed_dir.name
        if not (rd / "found.json").is_file():
            c = Chain(seed_dir.name, why=f"no sink-find result at {rd}/found.json", run=str(rd))
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / f"{seed_dir.name}.json").write_text(json.dumps(c.to_dict(), indent=1))
            return c
        found = load_found(rd / "found.json")
    else:
        rd = out_dir / seed_dir.name
        found = SD.find(seed_dir, rd, rounds or SD.ROUNDS, report)
    files = release_files(lib.get("purl", "").split("/")[-1], str(lib.get("affected_version"))) if found.found else {}
    c = judge(seed, found, files)
    c.run = str(rd)
    before = (seed_dir / "seed.yaml").read_text()
    try:
        c.written = apply(seed_dir, c)
        if c.written and not (res := emit_v2.check(seed_dir)).get("valid"):
            raise ValueError("; ".join(res.get("errors") or ["the seed does not validate"]))
    except Exception as e:  # noqa: BLE001 -- the seed stays as it was
        (seed_dir / "seed.yaml").write_text(before)
        c.verified, c.written, c.why = False, [], f"writing the chain failed: {type(e).__name__}: {e}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{seed_dir.name}.json").write_text(json.dumps(c.to_dict(), indent=1))
    return c


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed verify-chain",
        description="Run sink-find on harvested v2 seeds and, where the chain entry -> root cause -> sink "
                    "ran (the root cause on the effect's stack, the driver in through the seed's fq_call), "
                    "mark sink.fq_call, sink.module and sink.vulnerable_functions verified and write "
                    "sink.harmful_calls. A seed whose chain did not run is left as it is.")
    ap.add_argument("seeds", nargs="+", type=Path, help="v2 seed directories")
    ap.add_argument("--out", type=Path, required=True, help="where the runs and verdicts go")
    ap.add_argument("--rounds", type=int, default=None, help="sink-find rounds (default its own)")
    ap.add_argument("--no-report", action="store_true", help="do not show the model the CVE's report")
    ap.add_argument("--from-found", type=Path, default=None,
                    help="judge the sink-find runs already in this folder (<seed id>/found.json, e.g. a "
                         "`sink-find --replay` output) instead of running sink-find: no model call")
    a = ap.parse_args(argv)
    n = 0
    for d in a.seeds:
        c = run(d, a.out, a.rounds, not a.no_report, a.from_found)
        n += c.verified
        print(f"{d.name}: {'VERIFIED' if c.verified else 'not verified'}"
              + (f": {c.entry} -> {c.root_cause} ({c.rc_via}) -> {c.effect}"
                 + (f"; harmful_calls [{c.harmful_call}]" if c.harmful_call else "") if c.verified else f": {c.why}"),
              flush=True)
    print(f"{n} of {len(a.seeds)} verified", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
