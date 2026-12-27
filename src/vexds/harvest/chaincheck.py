"""V_stat for the library: does the release's own code connect the seed's chain?

Two hops over the affected release's code, each checked by three engines: chain-check's own
call graph (`entry.build`, the same graph the entry-point search walks up), CodeQL's resolved
call graph and Pysa's taint analysis (`chaincheck_engines`):

  1. entry point -> root cause   the seed's `fq_call` reaches a `vulnerable_functions` def
  2. root cause  -> sink         a root-cause def reaches the sink: a def (the frame sink-find
                                 found, or `--sink path:qualname`), or a def that holds one of
                                 the sink's calls (`harmful_calls`, `--sink pickle.load`)

A hop found prints its cheapest path, each edge's kind and the cost (`call` is sure; `name`,
`ref` and `registry` are guesses, so a path with one is "weak"). A hop not found logs what the
search saw: whether the targets exist in the release, how much it reached, the reached defs
closest to the targets, the calls it could not resolve (dynamic dispatch, callbacks, C code),
whether the cost limit cut it off, and, for hop 1, which public entries do reach the root cause.
With no sink given, hop 2 lists the dangerous calls the root cause reaches instead.

A hop is found when any engine finds it (V_stat's rule when a path is expected, #78); each
engine's verdict is kept, with whether they agree. An engine with no verdict (tool missing,
failed, timed out) never counts as "not found". The not-found log is the ast graph's.

Static only: nothing imports or runs the library. "Not found" is not "no path" (getattr,
plugins, callbacks); the log says where to look. `check` gates nothing.

`strict` (`--strict`, #190, Jawed 2026-12-27) is the check that does decide which seeds the
harvester keeps (`chainstep`, rule static): a public entry point, both hops over `call` edges
only (no `name`, `ref` or `registry` guess, ast graph only), and the harmful call named in the
seed. When the seed's `fq_call` has no such path to the root cause it offers the outermost
public function that has one.
"""
from __future__ import annotations

import argparse
import ast
import builtins
import heapq
import json
import sys
from pathlib import Path

from ..spec.models import HARMFUL_ENTRY
from . import chaincheck_engines as CE
from . import entry as E

ENGINES = ("ast", "codeql", "pysa")

#: Calls that can do harm, by the name the library's imports resolve them to. Listed when no
#: sink is given, so a reader sees what the root cause can reach.
DANGEROUS = {
    "open", "eval", "exec", "compile", "__import__", "importlib.import_module",
    "os.system", "os.popen", "os.remove", "os.unlink", "os.rename", "os.replace", "os.rmdir",
    "os.makedirs", "os.mkdir", "os.symlink", "os.chmod", "os.open", "os.execv", "os.execvp",
    "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.getoutput",
    "pickle.load", "pickle.loads", "marshal.loads", "shelve.open", "dill.load", "dill.loads",
    "joblib.load", "torch.load", "yaml.load", "yaml.unsafe_load", "yaml.full_load",
    "shutil.copy", "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree",
    "tarfile.open", "zipfile.ZipFile", "urllib.request.urlopen", "urllib.request.Request",
    "requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post",
    "httpx.request", "socket.create_connection", "jinja2.Template", "xml.etree.ElementTree.parse",
    "lxml.etree.parse", "lxml.etree.fromstring", "sqlite3.connect",
}
MAX_LOG = 15


# ------------------------------------------------------------------ names and graph helpers

def external_name(g: E.Graph, mod: str, dotted: str) -> str | None:
    """A dotted callee in module `mod` as the name it has outside the release (`pickle.load`
    for `from pickle import load; load(...)`, `os.path.join`, `open`); None when it names a def
    of the release or cannot be told."""
    head, *rest = dotted.split(".")
    b = g.modules.get(mod, {}).get(head)
    if b is None:
        if head in g.modules.get(mod, {}) or f"{mod}.{head}" in g.modules:
            return None
        return ".".join([head, *rest]) if hasattr(builtins, head) else None
    if b[0] == "module":
        return None if b[1] in g.modules else ".".join([b[1], *rest])
    if b[0] == "from":
        _, src, attr = b
        if src in g.modules or f"{src}.{attr}" in g.modules:
            return None
        return ".".join([src, attr, *rest])
    return None


def calls_in(g: E.Graph, did: str):
    """(written callee, external name or None, resolved targets, the call's func node) for each
    call in a function's or method's body (nested defs included, as the graph counts them)."""
    d = g.defs.get(did)
    if d is None or d.node is None or d.kind not in ("function", "method"):
        return
    cls = g.classes.get(d.cls) if d.cls else None
    for st in getattr(d.node, "body", []):
        for node in ast.walk(st):
            if isinstance(node, ast.Call):
                written = E._dotted(node.func) if isinstance(node.func, (ast.Name, ast.Attribute)) else None
                ext = external_name(g, d.module, written) if written else None
                yield (written or ast.unparse(node.func)[:80], ext,
                       E._call_targets(g, d.module, node.func, cls), node.func)


def holds_call(g: E.Graph, did: str, names: set[str]) -> str | None:
    """The call of `names` the def makes, matched as the library's code writes it or by its
    outside name (`load` imported from pickle matches `pickle.load`); None when it makes none."""
    for written, ext, _, _ in calls_in(g, did):
        for n in names:
            if any(c and (c == n or c.endswith("." + n)) for c in (written, ext)):
                return ext or written
    return None


def forward(g: E.Graph) -> dict[str, list[tuple[str, str]]]:
    fwd: dict[str, list[tuple[str, str]]] = {}
    for callee, lst in g.callers.items():
        for caller, edge in lst:
            fwd.setdefault(caller, []).append((callee, edge))
    return fwd


def walk_down(fwd, sources: list[str], max_cost: float = E.MAX_COST, cost_of=None):
    """Cheapest forward path from the sources to every def reached: id -> (cost, path, edges),
    and how many edges the cost limit stopped."""
    best: dict[str, tuple[float, list[str], list[str]]] = {}
    heap = [(0.0, s, [s], []) for s in sources]
    cut = 0
    while heap:
        cost, did, path, edges = heapq.heappop(heap)
        if did in best:
            continue
        best[did] = (cost, path, edges)
        for callee, edge in fwd.get(did, ()):
            c = cost + (cost_of(edge) if cost_of else E.COST[edge])
            if callee in best:
                continue
            if c > max_cost:
                cut += 1
                continue
            heapq.heappush(heap, (c, callee, [*path, callee], [*edges, edge]))
    return best, cut


def similar(g: E.Graph, spec: str) -> list[str]:
    """Defs whose name is the missing target's last name part: a renamed module or a moved def."""
    last = spec.rsplit(":", 1)[-1].split(".")[-1]
    return sorted(d.id for d in g.defs.values() if d.qualname.split(".")[-1] == last)[:5]


def _same_file(installed: str, given: str) -> bool:
    return installed == given or given.endswith("/" + installed) or installed.endswith("/" + given)


def locate_frame(g: E.Graph, path: str, qualname: str) -> str | None:
    """A runtime frame (site-packages path, co_qualname) -> a def id; a nested function is
    credited to the def that holds it."""
    for q in (qualname, qualname.split(".<locals>.")[0]):
        did = E.locate(g, path, q)
        if did:
            return did
    return None


# ------------------------------------------------------------------ the hops

def _path_out(g: E.Graph, cost, path, edges) -> dict:
    return {"found": True, "cost": cost, "weak": any(e != "call" for e in edges),
            "path": [p.split(":", 1)[1] if ":" in p else p for p in path], "ids": path, "edges": edges}


def _params(node) -> set[str]:
    a = getattr(node, "args", None)
    if a is None:
        return set()
    return {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if x is not None}


def _unresolved(g: E.Graph, reached) -> dict:
    """The calls in the reached defs the graph could not follow, by why: a method name too
    many classes share (`ambiguous`), a parameter called (`callback`), a call through getattr,
    a subscript or a call's result (`dynamic`), a `self.` method no class in the hierarchy has
    (`self_unknown`). A method of an outside object (`str.join`) is not a gap and not counted."""
    kinds = {"ambiguous": 0, "callback": 0, "dynamic": 0, "self_unknown": 0}
    samples = []
    for did in reached:
        d = g.defs[did]
        params = _params(d.node)
        for written, ext, targets, func in calls_in(g, did):
            if targets or ext:
                continue
            kind = None
            if isinstance(func, ast.Name):
                kind = "callback" if func.id in params else None
            elif isinstance(func, ast.Attribute):
                recv = func.value
                if isinstance(recv, ast.Name) and recv.id in ("self", "cls"):
                    kind = "self_unknown"
                elif len(g.by_method.get(func.attr, [])) > E.NAME_FANOUT:
                    kind = "ambiguous"
                elif isinstance(recv, ast.Name) and recv.id in params and func.attr in g.by_method:
                    kind = "ambiguous"
            else:
                kind = "dynamic"
            if written.startswith("getattr"):
                kind = "dynamic"
            if kind is None:
                continue
            kinds[kind] += 1
            if len(samples) < MAX_LOG:
                samples.append(f"{d.qualname}: {written} ({kind})")
    return {"count": sum(kinds.values()), **kinds, "samples": samples}


def _closest(g: E.Graph, reached, targets: list[str]) -> list[dict]:
    mods = {t.split(":", 1)[0] for t in targets}
    near = [(c, d) for d, (c, _, _) in reached.items() if d.split(":", 1)[0] in mods]
    if not near:                                    # else the longest shared module prefix
        def share(d):
            m = d.split(":", 1)[0].split(".")
            return max(len([1 for a, b in zip(m, t.split(".")) if a == b]) for t in mods) if mods else 0
        best = max((share(d) for d in reached), default=0)
        near = [(c, d) for d, (c, _, _) in reached.items() if best and share(d) == best]
    return [{"def": d.split(":", 1)[1], "id": d, "cost": c} for c, d in sorted(near)[:5]]


def hop(g, fwd, sources, targets, holders: set[str] | None = None) -> dict:
    """The cheapest path from `sources` to a def of `targets` (or to a def in `holders`, the
    defs holding a sink call). Not found: the log."""
    reached, cut = walk_down(fwd, sources)
    goal = set(targets) | (holders or set())
    hits = sorted((reached[t][0], t) for t in goal if t in reached)
    if hits:
        cost, t = hits[0]
        return _path_out(g, *reached[t])
    return {"found": False, "reached": len(reached), "cost_cut_edges": cut, "max_cost": E.MAX_COST,
            "closest": _closest(g, reached, sorted(goal)), "unresolved_calls": _unresolved(g, reached)}


def _calls_match(c: str, names: set[str]) -> bool:
    return any(c == n or c.endswith("." + n) for n in names)


def codeql_hops(g: E.Graph, edges, ents, rc, sdefs, names) -> dict:
    """Both hops over CodeQL's call graph (every resolved edge costs 1, none is a guess)."""
    defs = {(d.path, d.qualname): did for did, d in g.defs.items()}
    fwd, api = CE.edge_index(edges, defs)
    holders = {d for d, calls in api.items() if names and any(_calls_match(c, names) for c in calls)}
    out = {}

    def one(sources, goal):
        reached, _ = walk_down(fwd, sources, max_cost=float("inf"), cost_of=lambda e: 1.0)
        hits = sorted((reached[t][0], t) for t in goal if t in reached)
        if hits:
            c, t = hits[0]
            cost, path, kinds = reached[t]
            return True, {"path": [p.split(":", 1)[1] for p in path], "edges": kinds}
        return False, {"reached": len(reached)}

    if ents and rc:
        out["hop1"] = one(ents, set(rc))
    if rc and (sdefs or holders):
        out["hop2"] = one(rc, set(sdefs) | holders)
    out["edges"] = sum(len(v) for v in fwd.values())
    return out


def _combine(h: dict, verdicts: dict, paths: dict) -> dict:
    """The hop with every engine's verdict: found when any engine found it."""
    h = dict(h)
    ast_found, ast_weak = bool(h.get("found")), bool(h.get("weak"))
    h["engines"] = verdicts
    given = [v for v in verdicts.values() if v is not None]
    h["agree"] = (len(set(given)) == 1) if len(given) > 1 else None
    h["by"] = [e for e, v in verdicts.items() if v]
    if h["by"] and not ast_found:
        h["found"] = True
        h["path"] = (paths.get("codeql") or {}).get("path") or []
        h["edges"] = (paths.get("codeql") or {}).get("edges") or []
    h["weak"] = ast_weak and not any(verdicts.get(e) for e in ("codeql", "pysa"))
    for e, p in paths.items():
        h[e] = p
    return h


def check(files: dict[str, str], fq_call: str | None, root_cause: list[dict[str, str]],
          sink_defs: list[tuple[str, str]] | None = None, sink_calls: list[str] | None = None,
          entry_frame: tuple[str, str] | None = None, engines: tuple[str, ...] = ("ast",)) -> dict:
    """Both hops on one release (`files`: path -> source). The sink is `sink_defs` ([(path,
    qualname)], runtime paths allowed) and/or `sink_calls` (call names); neither: hop 2 lists
    the dangerous calls the root cause reaches."""
    g = E.build(files)
    E._class_edges(g)
    fwd = forward(g)
    out: dict = {"defs": len(g.defs), "edges": sum(len(v) for v in g.callers.values())}

    # entry point
    pub = E.public_names(g)
    ents = [did for did, names in pub.items() if fq_call and E.matches({"id": did, "names": names}, fq_call)]
    src = "fq_call"
    if not ents and entry_frame:
        did = locate_frame(g, *entry_frame)
        ents, src = ([did], "sink-find entry frame") if did else ([], src)
    out["entry"] = {"given": fq_call, "source": src, "ids": ents,
                    **({} if ents else {"missing": True, "similar": similar(g, fq_call or "")})}

    # root cause
    rc, missing, moved = [], [], []
    for ent in root_cause:
        for p, q in ent.items():
            did = E.locate(g, p, q)
            (rc if did else missing).append(did or f"{p}:{q}")
            if did and not _same_file(g.defs[did].path, p):
                moved.append({"spec": f"{p}:{q}", "located": did})   # found by its name alone
    out["root_cause"] = {"ids": rc, "missing": [{"spec": m, "similar": similar(g, m)} for m in missing],
                         "relocated": moved}

    # hop 1
    if ents and rc:
        h1 = hop(g, fwd, ents, rc)
        if not h1["found"]:
            ep = sorted(E.walk_up(g, rc).items(), key=lambda kv: kv[1][0])
            h1["entries_that_reach"] = [{"names": pub[d][:3], "cost": c} for d, (c, _, _) in ep if pub.get(d)][:5]
    else:
        h1 = {"found": False, "skipped": "no entry point located" if not ents else "no root cause located"}
    out["entry_to_root_cause"] = h1

    # sink
    sdefs, smissing = [], []
    for p, q in sink_defs or []:
        did = locate_frame(g, p, q)
        (sdefs if did else smissing).append(did or f"{p}:{q}")
    names = set(sink_calls or [])
    holders = {d for d in g.defs if names and holds_call(g, d, names)}
    out["sink"] = {"defs": sdefs, "calls": sorted(names), "holders": len(holders),
                   "missing": [{"spec": m, "similar": similar(g, m)} for m in smissing]}

    # hop 2
    if not rc:
        h2 = {"found": False, "skipped": "no root cause located"}
    elif sdefs or holders:
        inside = [r for r in rc if r in sdefs or r in holders]
        h2 = (_path_out(g, 0.0, [inside[0]], []) | {"inside_root_cause": True}) if inside \
            else hop(g, fwd, rc, sdefs, holders)
    else:
        reached, _ = walk_down(fwd, rc)
        seen = []
        for did in sorted(reached, key=lambda d: reached[d][0]):
            for written, ext, _, _ in calls_in(g, did):
                if ext in DANGEROUS and len(seen) < MAX_LOG:
                    seen.append({"call": ext, "in": did.split(":", 1)[1], "cost": reached[did][0]})
        h2 = {"found": False, "skipped": "no sink given", "dangerous_calls_reached": seen}
    out["root_cause_to_sink"] = h2

    # the other engines, on the same located ids
    if set(engines) - {"ast"} and rc:
        inside = bool(h2.get("inside_root_cause"))
        v1 = {"ast": h1.get("found") if not h1.get("skipped") else None}
        v2 = {"ast": h2.get("found") if not h2.get("skipped") else None}
        p1, p2, notes = {}, {}, {}
        with CE.scratch() as td:
            work = Path(td)
            if "codeql" in engines:
                edges, why = CE.codeql_edges(files, work)
                notes["codeql"] = why
                hops = codeql_hops(g, edges, ents, rc, sdefs, names) if edges is not None else {}
                for key, v, p in (("hop1", v1, p1), ("hop2", v2, p2)):
                    if edges is None:
                        v["codeql"] = None
                    elif key in hops:
                        v["codeql"], p["codeql"] = hops[key]
                if edges is not None:
                    notes["codeql"] += f", {hops['edges']} resolved edges"
            if "pysa" in engines:
                outside = [s for s in sdefs if s not in rc]
                pr = CE.run_pysa(files, work, ents, rc, outside if not inside else [],
                                 sorted(names) if not inside else [])
                notes["pysa"] = pr.detail
                v1["pysa"] = pr.hop1 if ents else None
                v2["pysa"] = pr.hop2
                for key, p in (("hop1", p1), ("hop2", p2)):
                    if key in pr.paths:
                        p["pysa"] = {"issues": pr.paths[key]}
        if set(ents) & set(rc):                     # the entry point is a root-cause def
            v1 = {e: True for e in engines}
        if inside:                                  # the sink is a root-cause def: no hop to search
            v2 = {e: True for e in engines}
        if not h1.get("skipped"):
            h1 = _combine(h1, v1, p1)
        if not h2.get("skipped"):
            h2 = _combine(h2, v2, p2)
        out["entry_to_root_cause"], out["root_cause_to_sink"] = h1, h2
        out["engine_notes"] = notes
    out["verdict"] = ("chain" if h1.get("found") and h2.get("found")
                      else "entry_to_root_cause" if h1.get("found")
                      else "root_cause_to_sink" if h2.get("found") else "none")
    out["weak"] = any(h.get("weak") for h in (h1, h2) if h.get("found"))
    return out


# ------------------------------------------------------------------ the strict check

def _sure(lst) -> list[str]:
    return [d for d, edge in lst if edge == "call"]


def _reach(nbrs: dict[str, list[str]], source: str) -> dict[str, list[str]]:
    """Every def reached from `source`, nearest first: id -> a shortest path from it."""
    out, todo = {source: [source]}, [source]
    for did in todo:                                # grows while it is read: breadth first
        for n in nbrs.get(did, ()):
            if n not in out:
                out[n] = [*out[did], n]
                todo.append(n)
    return out


def _outermost(cands: set[str], up: dict[str, list[str]], down: dict[str, list[str]]) -> list[str]:
    """The defs of `cands` no other one of them calls, directly or not. Two that call each other
    do not rule each other out."""
    out = []
    for c in sorted(cands):
        above = {a for a in _reach(up, c) if a in cands and a != c}
        if not above or above <= _reach(down, c).keys():
            out.append(c)
    return out


def _as_fq_call(g: E.Graph, did: str, name: str) -> tuple[str, str]:
    """A def's public name as a seed writes it: (sink.fq_call, sink.module). A method
    `a.b.Class.meth` is `Class.meth` from `a.b`; a function or class `a.b.f` is `b.f` from `a.b`."""
    parts = name.split(".")
    return ".".join(parts[-2:]), ".".join(parts[:-2] if g.defs[did].kind == "method" else parts[:-1])


def _short(g: E.Graph, did: str, names: list[str]) -> str:
    """The public name with the fewest parts; of those the defining module's (`dulwich.stash.Stash`,
    not `dulwich.cli.Stash`, which only imports it), then the shortest."""
    home = g.defs[did].module + "."
    return min(names, key=lambda n: (n.count("."), not n.startswith(home), len(n), n))


def strict(files: dict[str, str], fq_call: str | None, root_cause: list[dict[str, str]],
           harmful_calls: list[str] | str | None, module: str | None = None) -> dict:
    """Does the release connect a public entry point to the root cause and the root cause to the
    seed's harmful call, over calls the resolver is sure of (`call` edges) alone?

    `harmful_calls` is the seed's `sink.harmful_calls`: callee names, or "entry" (entering the
    root-cause function is the harm). The entry is `fq_call`; when it has no path to a root
    cause, the outermost public def that has one, to a root cause that reaches the harm: of
    those no other such def calls, the one farthest from the root cause, then the shortest name.
    `module` is the seed's `sink.module`: when `fq_call` is a public name there, only that def is
    the entry, not a class of the same name elsewhere in the release."""
    out: dict = {"passed": False, "why": None,
                 "entry": {"fq_call": fq_call, "module": None, "id": None, "fallback": False,
                           "first_choice": fq_call},
                 "hop1": None, "hop2": None}
    calls = [harmful_calls] if isinstance(harmful_calls, str) else list(harmful_calls or [])
    if not calls:
        return out | {"why": "the seed names no harmful call"}
    g = E.build(files)
    E._class_edges(g)
    up = {d: _sure(lst) for d, lst in g.callers.items()}
    down = {d: _sure(lst) for d, lst in forward(g).items()}
    rc = list(dict.fromkeys(did for ent in root_cause for p, q in ent.items() if (did := E.locate(g, p, q))))
    if not rc:
        return out | {"why": "no root cause located in the release"}

    def harm(root: str) -> dict | None:
        if harmful_calls == HARMFUL_ENTRY:
            return {"path": [root], "inside_root_cause": True, "call": HARMFUL_ENTRY}
        for did, path in _reach(down, root).items():
            for n in calls:
                if holds_call(g, did, {n}):
                    return {"path": path, "inside_root_cause": did == root, "call": n}
        return None

    hop2 = {r: harm(r) for r in rc}
    pub = E.public_names(g)

    def settle(did: str, path: list[str], fq: str | None, module: str, fallback: bool) -> dict:
        h2 = hop2[path[-1]]
        out["entry"].update(fq_call=fq, module=module, id=did, fallback=fallback)
        out["hop1"] = {"path": path, "edges": ["call"] * (len(path) - 1)}
        out["hop2"], out["passed"] = h2, h2 is not None
        if h2 is None:
            out["why"] = (f"no call-only path from the root cause {path[-1]} to a harmful call "
                          f"({', '.join(calls)})")
        return out

    # the seed's own entry; of the root causes it reaches, one that reaches the harm first
    ents = [d for d, names in pub.items() if fq_call and E.matches({"id": d, "names": names}, fq_call)]
    if module and fq_call:
        full = {f"{module}.{fq_call}", f"{module}.{fq_call.split('.')[-1]}"}
        ents = [d for d in ents if full & set(pub[d])] or ents
    hits = [(hop2[r] is None, len(path), e, path) for e in ents
            for r, path in _reach(down, e).items() if r in hop2]
    if hits:
        _, _, e, path = min(hits)
        named = [n for n in pub[e] if E.matches({"id": e, "names": [n]}, fq_call)]
        return settle(e, path, fq_call, _as_fq_call(g, e, _short(g, e, named))[1], False)

    # the fallback
    first = f"{fq_call} has no call-only path to a root cause" if fq_call else "the seed has no fq_call"
    good = [r for r in rc if hop2[r]]
    if not good:
        return out | {"why": f"{first}, and no root cause has one to a harmful call ({', '.join(calls)})"}
    to_root: dict[str, list[str]] = {}
    for r in good:
        for did, path in _reach(up, r).items():
            if did in pub and (did not in to_root or len(path) < len(to_root[did])):
                to_root[did] = path[::-1]
    if not to_root:
        return out | {"why": f"{first}, and no other public function has one"}
    name = {d: _short(g, d, pub[d]) for d in to_root}
    e = min(_outermost(set(to_root), up, down),
            key=lambda d: (-len(to_root[d]), name[d].count("."), len(name[d]), name[d]))
    return settle(e, to_root[e], *_as_fq_call(g, e, name[e]), True)


# ------------------------------------------------------------------ CLI

def _sink_args(spec: str) -> tuple[list[tuple[str, str]], list[str]]:
    """`--sink path.py:Qual.name` is a def, `--sink pickle.load` a call."""
    if ":" in spec:
        p, q = spec.split(":", 1)
        return [(p, q)], []
    return [], [spec]


def run_seed(seed_dir: Path, sink_from: Path | None = None, sinks: list[str] | None = None,
             engines: tuple[str, ...] = ENGINES) -> dict:
    import yaml

    from .vulnfuncs import release_files
    s = yaml.safe_load((seed_dir / "seed.yaml").read_text())
    lib, sink = s["library"], s["sink"]
    dist, ver = lib["purl"].split("/")[-1], lib["affected_version"]
    row = {"seed": seed_dir.name, "dist": dist, "version": ver}
    sdefs, scalls, frame, src = [], [], None, []
    hc = sink.get("harmful_calls")
    if isinstance(hc, list):
        scalls += hc
        src.append("harmful_calls")
    found = (sink_from / seed_dir.name / "found.json") if sink_from else None
    if found is not None and found.is_file():
        f = json.loads(found.read_text())
        if f.get("found") and f.get("sink"):
            sdefs.append((f["sink"][0], f["sink"][1]))
            frame = (f["entry"][0], f["entry"][1]) if f.get("entry") else None
            src.append(f"sink-find ({found})")
            row["sink_find_effect"] = f.get("effect")
        else:
            row["sink_find"] = "not found" + (f" ({f['error']})" if f.get("error") else "")
    for spec in sinks or []:
        d, c = _sink_args(spec)
        sdefs, scalls = sdefs + d, scalls + c
        src.append("--sink")
    row["sink_source"] = src
    files = release_files(dist, ver)
    if not files:
        return row | {"verdict": "none", "error": f"no wheel source for {dist}=={ver}"}
    return row | check(files, sink.get("fq_call"), sink.get("vulnerable_functions") or [], sdefs, scalls, frame,
                       engines)


def run_strict(seed_dir: Path) -> dict:
    """`strict` on one seed folder, with the harmful calls the seed names."""
    import yaml

    from .vulnfuncs import release_files
    s = yaml.safe_load((seed_dir / "seed.yaml").read_text())
    lib, sink = s["library"], s["sink"]
    dist, ver = lib["purl"].split("/")[-1], lib["affected_version"]
    row = {"seed": seed_dir.name, "dist": dist, "version": ver}
    files = release_files(dist, ver)
    if not files:
        return row | {"passed": False, "why": f"no wheel source for {dist}=={ver}"}
    return row | strict(files, sink.get("fq_call"), sink.get("vulnerable_functions") or [],
                        sink.get("harmful_calls"), sink.get("module"))


def strict_chain(r: dict) -> str:
    """A passed strict verdict's chain on one line: entry -> root cause -> harmful call."""
    h1, h2 = r["hop1"], r["hop2"]

    def through(path):
        return f" (through {' -> '.join(p.split(':', 1)[1] for p in path)})" if path else ""
    return (f"{r['entry']['fq_call']}{through(h1['path'][1:-1])} -> {h1['path'][-1]} -> "
            f"{h2['call']}{through(h2['path'][1:])}")


def _strict_line(r: dict) -> str:
    if not r["passed"]:
        return f"{r['seed']}: FAIL: {r['why']}"
    e = r["entry"]
    first = f" [fallback, module {e['module']}; first choice {e['first_choice']}]" if e["fallback"] else ""
    return f"{r['seed']}: PASS{first}: {strict_chain(r)}"


def _line(r: dict) -> str:
    if r.get("error"):
        return f"{r['seed']}: error: {r['error']}"
    h1, h2 = r["entry_to_root_cause"], r["root_cause_to_sink"]

    def by(h):
        if "engines" not in h:
            return ""
        v = h["engines"]
        return " [" + ", ".join(f"{e} {'yes' if x else 'no' if x is False else '-'}" for e, x in v.items()) + "]"

    def show(h):
        if h.get("found"):
            if h.get("inside_root_cause"):
                return f"found: {h['path'][0]} [inside the root cause]"
            if h.get("cost") is not None and h.get("engines", {}).get("ast", True):
                head = f"found (cost {h['cost']:g}{', weak' if h['weak'] else ''})"
            else:
                head = "found"
            where = " -> ".join(h.get("path") or []) or ", ".join(
                f"{i['in']}:{i['line']}" for i in (h.get("pysa") or {}).get("issues", [])[:2])
            return f"{head}{by(h)}: {where}"
        if h.get("skipped"):
            extra = ""
            if h.get("dangerous_calls_reached"):
                extra = "; dangerous calls reached: " + ", ".join(
                    sorted({c["call"] for c in h["dangerous_calls_reached"]}))
            return f"not checked ({h['skipped']}){extra}"
        near = ", ".join(c["def"] for c in h["closest"][:3]) or "none"
        return (f"NOT found{by(h)}: reached {h['reached']} defs, {h['unresolved_calls']['count']} unresolved calls, "
                f"{h['cost_cut_edges']} edges past cost {h['max_cost']:g}; closest: {near}")
    notes = []
    if r["entry"].get("missing"):
        notes.append(f"entry {r['entry']['given']} not in the release")
    if r["root_cause"]["missing"]:
        notes.append("root cause not in the release: " + ", ".join(m["spec"] for m in r["root_cause"]["missing"]))
    if r["root_cause"].get("relocated"):
        notes.append("root cause found by name only: " + ", ".join(m["located"] for m in r["root_cause"]["relocated"]))
    return (f"{r['seed']}: {r['verdict']}{' (weak)' if r.get('weak') else ''}"
            + (f"  [{'; '.join(notes)}]" if notes else "") + "\n"
            f"   entry {r['entry']['given']} -> root cause: {show(h1)}\n"
            f"   root cause -> sink [{', '.join(r['sink_source']) or 'none'}]: {show(h2)}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds seed chain-check",
                                 description="V_stat for the library: does the affected release's own code connect "
                                             "the seed's entry point to its root cause, and the root cause to its "
                                             "sink? Static; logs what it saw when a hop is not found.")
    ap.add_argument("seeds", nargs="+", type=Path, help="v2 seed folders")
    ap.add_argument("--sink-from", type=Path,
                    help="a sink-find --out folder: the sink frame in <dir>/<seed>/found.json")
    ap.add_argument("--sink", action="append", default=[],
                    help="a sink to check too: path.py:Qual.name (a def) or a call name (pickle.load)")
    ap.add_argument("--engines", default=",".join(ENGINES),
                    help=f"comma list of {', '.join(ENGINES)} (default all); ast always runs, it writes the log")
    ap.add_argument("--strict", action="store_true",
                    help="pass or fail each seed (#190): its public entry reaches the root cause, and that the "
                         "harmful call the seed names, over sure calls only (no guessed edge; the ast graph "
                         "alone, --engines is not used); else the outermost public function that does")
    ap.add_argument("--json", action="store_true", help="print every seed's full record as JSON")
    ap.add_argument("--out", type=Path, help="write the full records (JSON list) here")
    a = ap.parse_args(argv)
    engines = tuple(dict.fromkeys(["ast", *[e.strip() for e in a.engines.split(",") if e.strip()]]))
    bad = [e for e in engines if e not in ENGINES]
    if bad:
        ap.error(f"unknown engine(s): {', '.join(bad)}")
    if a.strict and (a.sink or a.sink_from):
        ap.error("--strict takes the harmful call from the seed: not with --sink or --sink-from")
    rows = []
    for d in a.seeds:
        try:
            r = run_strict(d) if a.strict else run_seed(d, a.sink_from, a.sink, engines)
        except Exception as e:                      # one bad seed does not stop a batch
            why = f"{type(e).__name__}: {e}"
            r = {"seed": d.name, "passed": False, "why": why} if a.strict else \
                {"seed": d.name, "verdict": "none", "error": why}
        rows.append(r)
        if not a.json:
            print((_strict_line if a.strict else _line)(r), flush=True)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(rows, indent=1))
    if a.json:
        json.dump(rows, sys.stdout, indent=1)
        print()
    elif len(rows) > 1 and a.strict:
        print(f"\n{len(rows)} seeds: {sum(r['passed'] for r in rows)} passed")
    elif len(rows) > 1:
        from collections import Counter
        c = Counter(r["verdict"] for r in rows)
        print(f"\n{len(rows)} seeds: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
