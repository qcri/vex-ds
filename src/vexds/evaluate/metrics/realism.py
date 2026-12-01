#!/usr/bin/env python3
r"""Size, complexity and reach of the apps in built datasets.

One program per seed with a sample: its affected (synth) program, assembled as
the verifiers see it. Everything is read with the stdlib (`ast`, `tokenize`);
nothing is installed or run.

Metrics per program, over the app's own code (the scaffolding run_harness.py,
poc.py, gen_payload.py and conftest.py, test files, and the wrapper sources a
transitive build stages under `_vexds_*/` are left out):
  loc            lines holding code: no blank lines, comments or docstrings
  files          .py files
  functions      function and method definitions
  cc_mean/max    McCabe cyclomatic complexity per function
  imports        import statements
  ast_nodes      AST nodes
  dep_closure    pinned packages (requirements.lock, else requirements.txt)
  call_depth     app functions on the shortest path from an entry point to the
                 call that leaves the app towards the vulnerable library, plus
                 one for the wrapper package of a transitive seed. None when no
                 such path is found; `depth_note` says why.

The call that leaves the app is the seed's `fq_call` (direct) or one of its
`reach_via` calls (transitive), matched on its last name and on the library
(or wrapper) it comes from. Receivers are followed through imports, aliases,
submodule imports, objects built from the library, `with ... as`, `for` loops
and `self.<attr>`. Entry points are route handlers (`@app.route`, `@router.get`,
...), `do_GET`-style handler methods, else app.py's functions and module code.
First-party calls are linked by name, so the depth can only come out short.

    vexds report realism --out results/realism \
        --part synthetic-direct=datasets/freeze-2026-11/synthetic-direct \
        --part realworld-direct=datasets/freeze-2026-11/realworld-direct
"""

from __future__ import annotations

import argparse
import ast
import csv
import io
import json
import re
import statistics
import tempfile
import tokenize
from collections import deque
from pathlib import Path

from vexds.spec.models import load_stored_seed
from vexds.store import progstore

KINDS = ["synthetic-direct", "synthetic-transitive", "realworld-direct", "realworld-transitive"]
_SCAFFOLDING = {"run_harness.py", "poc.py", "gen_payload.py", "conftest.py"}
_ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket", "head", "options"}
_HANDLER_METHODS = {"do_GET", "do_POST", "do_PUT", "do_PATCH", "do_DELETE", "do_HEAD"}
_DECISIONS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.Assert,
              ast.comprehension, ast.match_case)
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


# ---- files ---------------------------------------------------------------------------

def app_files(prog: Path) -> list[Path]:
    """The app's own .py files."""
    out = []
    for p in sorted(prog.rglob("*.py")):
        rel = p.relative_to(prog).parts
        if (p.name in _SCAFFOLDING or "__pycache__" in rel or any(x.startswith("_vexds") for x in rel)
                or any(x in ("tests", "test") for x in rel[:-1])
                or p.name.startswith("test_") or p.name.endswith("_test.py")):
            continue
        out.append(p)
    return out


def _parse(f: Path) -> ast.Module | None:
    try:
        return ast.parse(f.read_text(errors="replace"))
    except (SyntaxError, ValueError):
        return None


def dep_closure(prog: Path) -> int | None:
    for name in ("requirements.lock", "requirements.txt"):
        f = prog / name
        if f.is_file():
            return sum(1 for ln in f.read_text().splitlines()
                       if ln.strip() and not ln.strip().startswith(("#", "-")))
    return None


# ---- size and complexity --------------------------------------------------------------

def loc(src: str) -> int:
    """Lines holding code: not blank, not only a comment, not a docstring."""
    lines, prev = set(), None
    skip = (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
            tokenize.ENDMARKER, tokenize.ENCODING)
    # A statement starts after these; NL (a line break inside brackets) and comments do not end one.
    starts = (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING)
    try:
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type in skip:
                prev = t if t.type in starts else prev
                continue
            if t.type == tokenize.STRING and (prev is None or prev.type in starts):
                prev = t                             # a string statement on its own: a docstring
                continue
            lines.update(range(t.start[0], t.end[0] + 1))
            prev = t
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return sum(1 for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    return len(lines)


def cyclomatic(fn: ast.AST) -> int:
    """McCabe: 1 + branches, loops, handlers, comprehension ifs and extra boolean operands.
    Nested functions and classes are left out: `measure` counts each def on its own."""
    n = 1
    todo = list(ast.iter_child_nodes(fn))
    while todo:
        node = todo.pop()
        if isinstance(node, (*_FUNCS, ast.ClassDef)):
            continue
        todo.extend(ast.iter_child_nodes(node))
        if isinstance(node, _DECISIONS):
            n += 1 + (len(node.ifs) if isinstance(node, ast.comprehension) else 0)
        elif isinstance(node, ast.BoolOp):
            n += len(node.values) - 1
    return n


# ---- call depth -------------------------------------------------------------------------

def targets(seed) -> tuple[set[str], set[str], bool]:
    """(modules the call may come from, last names it may have, transitive?).

    Direct: the library and the last name of `fq_call`. Transitive: the wrapper
    calls in `reach_via`; their first name is the wrapper's module when it is not
    a class (`pdfplumber.open`, but `Page.extract_text`)."""
    loc_ = seed.cve.location
    transitive = bool(loc_.transitive or loc_.reach_via)
    calls = list(loc_.reach_via) if transitive else [loc_.fq_call]
    modules = {(loc_.module or "").split(".")[0]} - {""}
    if transitive:
        modules |= {c.split(".")[0] for c in calls if "." in c and not c.split(".")[0][:1].isupper()}
    return modules, {c.split(".")[-1] for c in calls}, transitive


class _Module:
    """One file: its import bindings, and per function the calls it makes."""

    def __init__(self, tree: ast.Module, first_party: set[str]):
        self.first_party = first_party
        self.names: dict[str, str] = {}             # local name -> dotted path ("fp:" = first-party)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.names[a.asname] = self._mark(a.name)
                    else:
                        top = a.name.split(".")[0]
                        self.names[top] = self._mark(top)
            elif isinstance(node, ast.ImportFrom):
                base = "fp:" if node.level else self._mark(node.module or "")
                for a in node.names:
                    if a.name != "*":
                        self.names[a.asname or a.name] = (f"{base}.{a.name}" if node.module or not node.level
                                                          else f"fp:{a.name}")
        self._bind(tree.body, self.names, {})

    def _mark(self, module: str) -> str:
        return f"fp:{module}" if module.split(".")[0] in self.first_party else module

    def resolve(self, expr: ast.AST, names: dict[str, str], attrs: dict[str, str]) -> str | None:
        """The dotted path an expression stands for, or None."""
        if isinstance(expr, ast.Name):
            return names.get(expr.id)
        if isinstance(expr, ast.Attribute):
            if isinstance(expr.value, ast.Name) and expr.value.id == "self" and f"self.{expr.attr}" in attrs:
                return attrs[f"self.{expr.attr}"]
            base = self.resolve(expr.value, names, attrs)
            return f"{base}.{expr.attr}" if base else None
        if isinstance(expr, ast.Call):
            base = self.resolve(expr.func, names, attrs)
            return f"{base}()" if base else None
        if isinstance(expr, ast.Subscript):
            base = self.resolve(expr.value, names, attrs)
            return f"{base}[]" if base else None
        if isinstance(expr, ast.Await):
            return self.resolve(expr.value, names, attrs)
        return None

    def _bind(self, body: list[ast.stmt], names: dict[str, str], attrs: dict[str, str]) -> None:
        """Names bound in a body (not in nested defs) to something we can resolve. Two
        passes, so `a = lib.X(); b = a.y()` resolves in either order."""
        stmts = []
        todo = list(body)
        while todo:
            s = todo.pop()
            if isinstance(s, (*_FUNCS, ast.ClassDef)):
                continue
            stmts.append(s)
            for field in ("body", "orelse", "finalbody", "handlers"):
                todo.extend(getattr(s, field, None) or [])
        for _ in range(2):
            for s in stmts:
                pairs = []
                if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None:
                    pairs = [(t, s.value) for t in (s.targets if isinstance(s, ast.Assign) else [s.target])]
                elif isinstance(s, (ast.With, ast.AsyncWith)):
                    pairs = [(i.optional_vars, i.context_expr) for i in s.items if i.optional_vars is not None]
                elif isinstance(s, (ast.For, ast.AsyncFor)):
                    pairs = [(s.target, ast.Subscript(value=s.iter, slice=ast.Constant(0)))]
                for target, value in pairs:
                    path = self.resolve(value, names, attrs)
                    if not path:
                        continue
                    if isinstance(target, ast.Name):
                        names[target.id] = path
                    elif (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                          and target.value.id == "self"):
                        attrs[f"self.{target.attr}"] = path

    def functions(self, tree: ast.Module, rel: str):
        """(qualified name, is an entry point, [(resolved path or None, last name)]) per function,
        plus the module body as `<module>`."""
        class_attrs: dict[ast.ClassDef, dict[str, str]] = {}
        for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
            attrs: dict[str, str] = {}
            for fn in [n for n in cls.body if isinstance(n, _FUNCS)]:
                self._bind(fn.body, dict(self.names), attrs)
            class_attrs[cls] = attrs
        out = []

        def visit(node, prefix, attrs):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.ClassDef):
                    visit(child, f"{prefix}{child.name}.", class_attrs.get(child, {}))
                elif isinstance(child, _FUNCS):
                    names = dict(self.names)
                    self._bind(child.body, names, attrs)
                    out.append((f"{rel}:{prefix}{child.name}", _is_entry(child), self._calls(child, names, attrs)))
                    visit(child, f"{prefix}{child.name}.", attrs)

        visit(tree, "", {})
        module_body = ast.Module(body=[s for s in tree.body if not isinstance(s, (*_FUNCS, ast.ClassDef))],
                                 type_ignores=[])
        out.append((f"{rel}:<module>", False, self._calls(module_body, self.names, {})))
        return out

    def _calls(self, node, names, attrs) -> list[tuple[str | None, str]]:
        calls = []
        todo = list(ast.iter_child_nodes(node))
        while todo:
            n = todo.pop()
            if isinstance(n, (*_FUNCS, ast.ClassDef, ast.Lambda)):
                continue                             # their own entry; a lambda is followed by name only
            if isinstance(n, ast.Call):
                last = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
                path = self.resolve(n.func, names, attrs)
                if isinstance(n.func, ast.Name) and path and not path.endswith(("()", "[]")):
                    last = path.rsplit(".", 1)[-1].removeprefix("fp:")   # `full_load as parse` -> full_load
                if last:
                    calls.append((path, last))
            todo.extend(ast.iter_child_nodes(n))
        return calls


def _is_entry(fn) -> bool:
    if fn.name in _HANDLER_METHODS:
        return True
    for d in fn.decorator_list:
        d = d.func if isinstance(d, ast.Call) else d
        if isinstance(d, ast.Attribute) and d.attr in _ROUTE_DECORATORS:
            return True
    return False


def call_depth(prog: Path, files: list[Path], seed) -> tuple[int | None, str]:
    """(depth, note). See the module docstring for what is counted."""
    modules, last_names, transitive = targets(seed)
    if not modules or not last_names:
        return None, "the seed names no library call"
    # The app's own module names: top-level dirs and files, and every file's stem (an
    # app run from a sub-dir imports its siblings by bare name).
    first_party = ({p.stem if p.is_file() else p.name for p in prog.iterdir()
                    if not p.name.startswith(("_vexds", "."))}
                   | {f.stem for f in files} | {f.parent.name for f in files if f.name == "__init__.py"})
    first_party -= modules                           # an app dir named like the library is still the library
    graph: dict[str, list[str]] = {}
    leaves: set[str] = set()
    by_name: dict[str, list[str]] = {}
    entries, app_py = [], []
    for f in files:
        tree = _parse(f)
        if tree is None:
            continue
        rel = str(f.relative_to(prog))
        mod = _Module(tree, first_party)
        for qual, is_entry, calls in mod.functions(tree, rel):
            by_name.setdefault(qual.rsplit(".", 1)[-1].split(":")[-1], []).append(qual)
            out = graph.setdefault(qual, [])
            for path, last in calls:
                if path and not path.startswith("fp:"):
                    root = path.split(".")[0]
                    if root in modules and last in last_names:
                        leaves.add(qual)
                    continue                         # a third-party call: no first-party edge
                out.append(last)
            if is_entry:
                entries.append(qual)
            elif rel == "app.py":
                app_py.append(qual)
    start = entries or app_py or list(graph)
    seen, dq = set(start), deque((q, 1) for q in start)
    while dq:
        qual, depth = dq.popleft()
        if qual in leaves:
            return depth + (1 if transitive else 0), "route handler" if entries else "app.py"
        for name in graph.get(qual, ()):
            for nxt in by_name.get(name, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    dq.append((nxt, depth + 1))
    if not leaves:
        return None, f"no call to {'/'.join(sorted(last_names))} from {'/'.join(sorted(modules))} found"
    return None, "the call is not reachable from an entry point by name"


# ---- one program, one dataset ------------------------------------------------------------

def measure(prog: Path, seed) -> dict:
    files = app_files(prog)
    n_loc = funcs = imports = nodes = 0
    ccs = []
    for f in files:
        n_loc += loc(f.read_text(errors="replace"))
        tree = _parse(f)
        if tree is None:
            continue
        for node in ast.walk(tree):
            nodes += 1
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                imports += 1
            elif isinstance(node, _FUNCS):
                funcs += 1
                ccs.append(cyclomatic(node))
    depth, note = call_depth(prog, files, seed)
    return {"loc": n_loc, "files": len(files), "functions": funcs,
            "cc_mean": round(statistics.mean(ccs), 2) if ccs else 0.0, "cc_max": max(ccs, default=0),
            "imports": imports, "ast_nodes": nodes, "dep_closure": dep_closure(prog),
            "call_depth": depth, "depth_note": note}


def programs(dataset: Path, workdir: Path, only: set[str] | None = None):
    """(seed dir, assembled affected program, seed) per seed with an admitted affected program."""
    for seed_dir in sorted(p for p in dataset.iterdir() if (p / progstore.SEED_FILE).is_file()):
        if only is not None and seed_dir.name not in only:
            continue
        synth = progstore.store_path(seed_dir, progstore.STORE_D, progstore.lineage_name("synth"))
        if not progstore.code_dir(synth).is_dir():
            continue
        try:
            ctx = progstore.assemble_context(synth, workdir / seed_dir.name, expect_affected=True,
                                             justification=None)
        except progstore.PreReworkProgramError as exc:
            raise SystemExit(str(exc))
        yield seed_dir, ctx, load_stored_seed((seed_dir / progstore.SEED_FILE).read_text())


def measure_parts(parts: list[tuple[str, Path]], only: set[str] | None = None) -> list[dict]:
    rows = []
    with tempfile.TemporaryDirectory(prefix="vexds-realism-") as td:
        for i, (kind, ds) in enumerate(parts):
            for seed_dir, ctx, seed in programs(ds, Path(td) / str(i), only):
                rows.append({"kind": kind, "seed": seed_dir.name, **measure(ctx, seed)})
    return rows


# ---- table ---------------------------------------------------------------------------------

METRICS = [("loc", "Lines of code", "{:.0f}"), ("files", "Python files", "{:.0f}"),
           ("functions", "Functions", "{:.0f}"), ("cc_mean", "Cyclomatic complexity, mean", "{:.1f}"),
           ("cc_max", "Cyclomatic complexity, max", "{:.0f}"), ("imports", "Import statements", "{:.0f}"),
           ("ast_nodes", "AST nodes", "{:.0f}"), ("dep_closure", "Pinned dependencies", "{:.0f}"),
           ("call_depth", "Call chain length", "{:.0f}")]
COLUMNS = [("synthetic-direct", "Synthetic, direct"), ("synthetic-transitive", "Synthetic, transitive"),
           ("realworld", "Real-world")]


def _column(row: dict) -> str:
    return "realworld" if row["kind"].startswith("realworld") else row["kind"]


def _num(fmt: str, x: float) -> str:
    """`fmt` applied to x; an integer gets a LaTeX thousands separator (2{,}692), as the paper writes numbers."""
    s = fmt.format(x)
    return s if "." in s else re.sub(r"(\d)(?=(\d{3})+(?!\d))", r"\1{,}", s)


def table(rows: list[dict], generated_by: str) -> str:
    cols = [(c, t) for c, t in COLUMNS if any(_column(r) == c for r in rows)]
    L = [f"% Generated by `{generated_by}`.",
         r"\begin{table}[tbp]", r"  \centering", r"  \footnotesize", r"  \setlength{\tabcolsep}{4pt}",
         r"  \caption{Size and complexity of the consumers (the \textsf{affected} program of each seed with a "
         r"sample), median [min--max]. Lines of code leave out blank lines, comments and docstrings; "
         r"cyclomatic complexity is McCabe's, per function; test files and our test harness are left out. "
         r"Call chain length: consumer functions on the shortest path from an entry point (a route or request "
         r"handler) to the vulnerable call, plus one for the intermediate package $M$ of a transitive consumer.}",
         r"  \label{tab:complexity}", r"  \begin{tabular}{@{}l " + "c" * len(cols) + "@{}}", r"    \toprule",
         "    & " + " & ".join(f"\\textbf{{{t}}} ($n={sum(_column(r) == c for r in rows)}$)" for c, t in cols)
         + r" \\",
         r"    \midrule"]
    for key, name, fmt in METRICS:
        cells = []
        for c, _ in cols:
            n = sum(_column(r) == c for r in rows)
            xs = [r[key] for r in rows if _column(r) == c and r.get(key) is not None]
            cell = (f"{_num(fmt, statistics.median(xs))} [{_num(fmt, min(xs))}--{_num(fmt, max(xs))}]"
                    if xs else "--")
            if xs and len(xs) < n:
                cell += f" ({len(xs)}/{n})"
            cells.append(cell)
        L.append(f"    {name} & " + " & ".join(cells) + r" \\")
    L += [r"    \bottomrule", r"  \end{tabular}", r"\end{table}", ""]
    return "\n".join(L)


def write_csv(rows: list[dict], path: Path) -> None:
    fields = ["kind", "seed"] + [k for k, _, _ in METRICS] + ["depth_note"]
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def _kv(text: str) -> tuple[str, str]:
    k, sep, v = text.partition("=")
    if not sep or k not in KINDS or not v:
        raise argparse.ArgumentTypeError(f"expected KIND=DATASET with KIND one of {', '.join(KINDS)}")
    return k, v


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", type=_kv, action="append", required=True, metavar="KIND=DATASET")
    ap.add_argument("--out", type=Path, default=None, help="dir for realism_per_program.csv and realism_table.tex")
    args = ap.parse_args(argv)
    rows = measure_parts([(k, Path(d)) for k, d in args.part])
    print(json.dumps(rows, indent=1))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        write_csv(rows, args.out / "realism_per_program.csv")
        (args.out / "realism_table.tex").write_text(table(rows, "vexds report realism"))
        print(f"wrote {args.out}/realism_per_program.csv + realism_table.tex")


if __name__ == "__main__":
    main()
