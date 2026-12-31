"""The chain tracer (collector 1 of V_dyn): runs inside the program P, before P's code, and
writes the vulnerability chain of one run (entry point -> root cause -> sink, the feature-off
sites, the errors that escape P, Lib's audit events) to one JSON-lines file.

Spec: wiki/decisions/2026-12-21-vdyn-chain-observations.md ("The tracer (collector 1)").
Interface (config and events): handoff/2026-12-21-vdyn-chain.md, "Interface between WP1 and
WP2/WP3".

Runs in the app's own interpreter, Python 3.8 to 3.13: standard library only, Python 3.8
syntax, and it never imports vexds, the app or the library Lib (Lib's presence is
`importlib.util.find_spec(lib_top)`; its functions are found by parsing its source with `ast`).

Starting it
-----------
vexds is not installed in E(P): the driver copies this file into the workdir.

1. As the launcher of a script or module (CLI apps and servers alike)::

       VEXDS_CHAIN_CONFIG=/app/_vexds_chain.json python tracer.py app.py ARG...
       VEXDS_CHAIN_CONFIG=/app/_vexds_chain.json python tracer.py -m pkg.mod ARG...

   `main()` installs the tracer, then runs app.py as `__main__` (runpy) with the sys.argv and
   sys.path[0] that `python app.py ARG...` (or `python -m pkg.mod ARG...`) would give it. An
   error escaping the app propagates as it would without the tracer (traceback, exit 1).
2. From a bootstrap that runs before the app (a sitecustomize.py, or the driver's runner)::

       import tracer; tracer.install()                    # config path from VEXDS_CHAIN_CONFIG
       tracer.install("/app/_vexds_chain.json")

   `install()` never raises; it returns False when the tracer could not start (no config, an
   unreadable config: a `start` event with `error` is written when `out` is known).

A framework that catches an error and answers it itself (http.server's handle_error, Flask's
got_request_exception, ...) can report it with `record_error(exc)` (via `handler`). V_dyn's
bootstrap (`bootstrap.py`, copied beside this file) also writes the http statuses P sends
(`record_status`) and the moment P's own code starts (`record_run`).

How it traces
-------------
- Python 3.8 to 3.11: `sys.settrace` (and `threading.settrace`, and a wrapped
  `_thread.start_new_thread` for a thread started without `threading`). Its global function sees every
  Python call; it returns a local tracer only for the code objects of the chain functions and of
  the code holding a sink call or a site, and None (no further events) everywhere else. Opcode
  events are switched on (`f_trace_opcodes`) only in code holding a sink call, line events
  (`f_trace_lines`) only in code holding a site.
  settrace, not setprofile, for the calls: its global function already sees every call (one
  callback per call, where setprofile adds one per return and per C call), and only a local
  trace function gets the `exception` event that names the error a chain function is left by.
  A generator's activation is one call (first start to end): resumes and yields are no events.
  A native thread (started by C code, not through `_thread`) has no trace function: its
  calls are not seen up to 3.11.
- Python 3.12+: `sys.monitoring` with its own tool id (every thread, native ones too): PY_START (DISABLE returned for every code
  object that is not a chain function), PY_UNWIND (global by nature), and, set locally on the
  code objects that need them, PY_RETURN, CALL (a sink; DISABLE returned at every other call
  instruction) and LINE (a site); DISABLE once a watched point is past its cap. If no tool id is
  free, the settrace path is used.
- A sink is hit when its call happens, not when its line starts (Mohannad's #189 review, 2):
  at the call instruction itself, once the callee and the arguments are evaluated, whatever the
  callee is (Python or C) and whether or not it raises. `f(a) if a else None`, a call after
  `and`/`or`, a one-line `if` or a comprehension over nothing is no hit. The instruction is
  found by compiling the source again with each sink call moved to a line of its own
  (`_call_forms`). Limits: from 3.11 on, a sink that is itself a decorator (`@f(x)`), and from
  3.12 on one that is a `with` item, is hit a second time when the decorator is applied or the
  block exits (one instruction more at the same place; never without the first). A code object
  that does not match its source compiled again falls back to the call's lines, as does the
  settrace path on 3.12+.
- Functions are matched by file (realpath) and first line (the first decorator's line, which
  is co_firstlineno for a decorated def, or the def line) and co_name, resolved from the
  source with `ast` at start. The entry point (`fq_call`) is followed through re-exports
  (`from .env import Template`, `import a.b as c`, star imports, `X = Y`) and base classes. When
  that fails, it is resolved at run time, once an object is at fq_call in sys.modules
  (looked up through `__dict__` only, no getattr hooks run), whatever its code's name:
  `safe_load = _inst.load` is traced from its first call. While an entry point is pending, the
  look is made whenever code of its own top package (Lib's; M's for a pending consumer call)
  starts, and when a module body or a `__getattr__` of it ends, and at no other call
  (Catherine's #189 review, A). So an object defined elsewhere (another distribution's function
  Lib re-exports) is found when the Lib code that binds it ends. One with no Python code (a C function), or put there outside
  Lib's code and never seen, resolves `found: false` without `pending`: its calls are not
  measured, not "never made". On 3.12+ `sys.monitoring.restart_events()` follows a
  resolution. A call made before the object is at fq_call is not one of its calls.

The config (JSON): `out`, `lib_top`, `lib_dist` (Lib's distribution: its RECORD says which
frames are Lib's for `via_lib`), `entry` {fq_call, class_ctor}, `consumer_call` [fq, ...],
`capture_args`, `root_cause` [{file, function}], `sink`, `site_files`, `read_canary`,
`delete_canary`, `caps`, `consumer_ctor` [Head, ...]. `consumer_call` names the consumer calls c_P (P's own calls, which
the mutations change: Args and VCCA's constant are read there; decision page 12-22): equal
to `entry.fq_call` for a direct seed, whose calls are then recorded once, under `entry`; the
wrapper M.f (module-qualified, in M's package) for a transitive seed, under the role
`consumer_call`, resolved like the entry point. `capture_args` (the harmless run): a c_P
argument that is an existing file or a loopback URL has its bytes saved (D6/P8, `arg_file`).
`consumer_ctor`: the class each c_P is a method of; its constructor's calls are recorded under
the role `consumer_ctor` (args, hashes, copies as for c_P): VCCA's constants for the receiver
built on another line (`d = Head(...)`, then `d.name(x)`) come from them. `sink` is "entry" (entering a root
cause is the sink) or {"functions": [{file, function}], "calls": [callee text, ...]}: the sink
lines are the calls in those functions whose callee text is listed, whether or not the
functions are root causes (the sink need not lie inside F_c; Jawed, 2026-12-21). A sink
function that is a feature-off stub resolves `stub`; one found with no such call `holds_none`.
With `"under_root_cause": true` in `sink`, a hit in a sink function that is not a root cause
carries `under_rc`: whether a root-cause call was on the thread's stack when it ran (its
hits are capped apart by that value; decision page 2026-12-28-sink-functions). The root
cause is not on the stack when it hands the work to another thread, runs it through
`asyncio.gather`, or returns a lazy generator or a function that is called afterwards: such a
seed needs `reached: later`.

Events (one JSON object per line, appended with one os.write each: nothing is buffered, so a
killed process or os._exit loses nothing written before):
every event has `ev`, `seq` (from 0, per process), `t` (time.time_ns()) and `pid`. A forked
child keeps tracing: it writes a `fork` event (seq restarts at 0) and its own pid.

  start    py, lib_found, backend, lib_dirs                (or error, when install failed)
  resolve  role, fn, found, + file, line, ... or reason     (one per configured item; see below)
  call     role, fn, id, args {name: capped repr},          (role entry / consumer_call /
           arg_sha {name: sha256 of the whole repr | null},  consumer_ctor / root_cause)
           args_short [names shortened]
  arg_file role, fn, id, arg (+ key: a dict argument's entry), (capture_args, at c_P only)
           saved_as, size, sha256, ext | size, too_big | fetch_failed; + url, source_url
           for a loopback URL. The copy is `saved_as` beside `out`.
  return   role, fn, id, result (repr)
  raise    role, fn, id, exc, msg                           (the call was left by an exception)
  cap      role, fn, limit (+ file, line for a line)        (calls or hits past calls_per_function)
  line     role, fn, file, line (+ callee for a sink,       (every hit up to calls_per_function)
           + under_rc for a sink outside the root cause)
  error    exc, msg, file, line, via                        (excepthook / thread / handler)
  audit    event, args, via_lib (+ canary, delete)          (open of a read canary, removal or
                                                             move of a delete marker, processes,
                                                             sockets, unpickling; capped)
  fork     ppid
  status   code                                             (record_status: an http status P sent)
  run      app, transport                                   (record_run: P's code starts)
  end      dropped {"role fn": n, "role file:line": n}      (atexit, informational)
"""

import ast
import atexit
import io
import itertools
import json
import os
import re
import sys
import time
import types

try:
    import _thread
except ImportError:  # pragma: no cover - CPython always has it
    _thread = None

ENV = "VEXDS_CHAIN_CONFIG"
DEFAULT_CAPS = {"calls_per_function": 50, "repr_chars": 300}

_CO_GEN = 0x20 | 0x80 | 0x200          # CO_GENERATOR | CO_COROUTINE | CO_ASYNC_GENERATOR
_MODULE_KEY = (None, "<module>")
_COMP_NAMES = {ast.ListComp: "<listcomp>", ast.SetComp: "<setcomp>", ast.DictComp: "<dictcomp>"}
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


# --------------------------------------------------------------------------------------------
# Static rules on the source (the one copy: the runner's own copies go with the probes).
# --------------------------------------------------------------------------------------------

def is_off_raise(st):
    """Exactly `raise NotImplementedError("feature disabled")`: the feature-off mutations'
    site (wiki/decisions/2026-10-21-feature-off-expected-error.md)."""
    if not isinstance(st, ast.Raise) or st.cause is not None:
        return False
    c = st.exc
    return (isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
            and c.func.id == "NotImplementedError" and not c.keywords
            and len(c.args) == 1 and isinstance(c.args[0], ast.Constant)
            and c.args[0].value == "feature disabled")


def callee_text(func):
    """The dotted text of a call's func expression (`jinja2.Template`, `self.loader.load`);
    None for any other shape (a call on a call's result, a subscript)."""
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if not isinstance(func, ast.Name):
        return None
    parts.append(func.id)
    return ".".join(reversed(parts))


def def_node(tree, qual):
    """The def a qualname names, walked one exact name at a time through the module's classes
    and defs (`FullConstructor.construct_python_object` never matches `..._object_new`).
    `<locals>` parts are skipped. None when absent or not a def."""
    body, node = tree.body, None
    for part in qual.split("."):
        if part == "<locals>":
            continue
        node = None
        for n in body:
            if isinstance(n, (ast.ClassDef,) + _FUNCS) and n.name == part:
                node = n          # the last definition wins, as at run time
        if node is None:
            return None
        body = node.body
    return node if isinstance(node, _FUNCS) else None


def is_stub(node):
    """A def whose whole body is the feature-off raise (a VCNP dummy of a root cause)."""
    return len(node.body) == 1 and is_off_raise(node.body[0])


def first_lines(node):
    """The lines a def's (or class's) code object may start on: the def line, and the first
    decorator's line (co_firstlineno of a decorated def on 3.8+)."""
    lines = {node.lineno}
    decorators = getattr(node, "decorator_list", None)
    if decorators:
        lines.add(min(d.lineno for d in decorators))
    return lines


def code_keys(node):
    """(co_firstlineno, co_name) of the code object a scope node compiles to."""
    if isinstance(node, ast.Module):
        return [_MODULE_KEY]
    if isinstance(node, _FUNCS + (ast.ClassDef,)):
        return [(ln, node.name) for ln in sorted(first_lines(node))]
    if isinstance(node, ast.Lambda):
        return [(node.lineno, "<lambda>")]
    if isinstance(node, ast.GeneratorExp):
        return [(node.lineno, "<genexpr>")]
    return [(node.lineno, _COMP_NAMES[type(node)])]


def sink_calls(root, names):
    """The calls inside the def `root` whose callee text equals one of `names` (exact, not a
    suffix), in line order, each as (call, scope, comps): `scope` is the innermost def, lambda,
    class or generator expression nested in `root` whose body holds the call (None: root's own
    code), `comps` the list/set/dict comprehensions around it inside that scope (their own code
    objects up to 3.11). A nested body runs only when it is entered (fsspec's
    `lambda temp=v, **kw: jinja2.Template(temp).render(**kw)` runs its call only when called),
    so the call counts only in that code. Only root's body is walked: its decorators and
    defaults run when it is defined, not when it is called."""
    out = []

    def visit(n, scope, comps):
        if isinstance(n, ast.Call) and callee_text(n.func) in names:
            out.append((n, scope, comps))
        if isinstance(n, _FUNCS + (ast.ClassDef,)):
            for field, value in ast.iter_fields(n):
                inner = field == "body"
                for c in _children(value):
                    visit(c, n if inner else scope, () if inner else comps)
            return
        if isinstance(n, ast.Lambda):
            visit(n.args, scope, comps)
            visit(n.body, n, ())
            return
        if isinstance(n, (ast.GeneratorExp,) + tuple(_COMP_NAMES)):
            gens = n.generators
            visit(gens[0].iter, scope, comps)           # evaluated in the enclosing code
            if isinstance(n, ast.GeneratorExp):
                in_scope, in_comps = n, ()
            else:
                in_scope, in_comps = scope, comps + (n,)
            visit(gens[0].target, in_scope, in_comps)
            for c in gens[0].ifs:
                visit(c, in_scope, in_comps)
            for g in gens[1:]:
                visit(g, in_scope, in_comps)
            for field in ("elt", "key", "value"):
                if getattr(n, field, None) is not None:
                    visit(getattr(n, field), in_scope, in_comps)
            return
        for c in ast.iter_child_nodes(n):
            visit(c, scope, comps)

    for st in root.body:
        visit(st, None, ())
    return sorted(out, key=lambda x: (x[0].lineno, x[0].col_offset))


def _all_codes(code):
    """A code object and every one nested in it."""
    yield code
    for k in code.co_consts:
        if hasattr(k, "co_code"):
            for c in _all_codes(k):
                yield c


def _call_ops():
    """The opcodes that make a call. 3.11 has two per call, PRECALL then CALL: the first."""
    import opcode
    names = ("CALL_FUNCTION", "CALL_FUNCTION_KW", "CALL_FUNCTION_EX", "CALL_METHOD", "CALL_KW",
             "PRECALL" if "PRECALL" in opcode.opmap else "CALL")
    return frozenset(opcode.opmap[n] for n in names if n in opcode.opmap)


def _call_offsets(code, ops):
    """The offsets of a code object's call instructions, in order."""
    co = code.co_code
    return [i for i in range(0, len(co), 2) if co[i] in ops]


def _form(code, offsets):
    """What tells one code object from another of the same line and name (two lambdas on one
    line), and is the same when its source is compiled again with other line numbers."""
    co = code.co_code
    return (tuple(co[i] for i in offsets), code.co_names, code.co_varnames, code.co_freevars)


def _call_forms(tree, path, calls):
    """Which call instructions are the sink calls: `calls` = [(ast.Call, mark)] in the module
    `tree`. Compiles the tree with each sink call on a line of its own, past the file's end,
    so that the call instructions on that line are that call's: exact on every version (3.8 to
    3.10 keep no column positions, and `and`/`or`/`if` share a line). Returns
    {(co_firstlineno, co_name): [(form, {n: [mark]})]}, n counting the code object's call
    instructions; every code object of the module is there. {} when it does not compile."""
    import dis
    last = max([getattr(n, "end_lineno", None) or 0 for n in ast.walk(tree)] or [0])
    ops, marks, lines, moved, out = _call_ops(), {}, {}, [], {}
    try:
        for call, mark in calls:
            seen = id(call) in lines                  # a call in two of the sink's functions
            own = lines.setdefault(id(call), last + 1 + len(lines))
            marks.setdefault(own, []).append(mark)
            if seen:
                continue
            # The callee too: a method call's instruction takes the attribute's last line.
            for n in (call, call.func):
                moved.append((n, n.lineno, n.col_offset, n.end_lineno, n.end_col_offset))
                n.lineno = n.end_lineno = own
                n.col_offset, n.end_col_offset = 0, 1
        for code in _all_codes(compile(tree, path, "exec", dont_inherit=True)):
            starts = list(dis.findlinestarts(code))
            offsets, at, k, line = _call_offsets(code, ops), {}, 0, None
            for n, offset in enumerate(offsets):
                while k < len(starts) and starts[k][0] <= offset:
                    line = starts[k][1]
                    k += 1
                if line in marks:
                    at[n] = marks[line]
            out.setdefault((code.co_firstlineno, code.co_name), []).append(
                (_form(code, offsets), at))
    except Exception:
        return {}
    finally:
        for n, line, col, end, end_col in reversed(moved):
            n.lineno, n.col_offset, n.end_lineno, n.end_col_offset = line, col, end, end_col
    return out


def _guard_test(test):
    """A feature-off guard's test: `False` (the dead guard) or `<name> is not None` (CNP)."""
    if isinstance(test, ast.Constant) and test.value is False:
        return True
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
            and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None)


def off_raises(tree):
    """The sites of t in a module, as (stmt, scope, qualname): the feature-off raise where the
    mutations put it (wiki/decisions/2026-10-21-feature-off-expected-error.md), by structure:
    the single statement of the `else:` of a guard `if False:` / `if <name> is not None:`,
    the single statement of an `except ImportError:`, or the whole body of a def (a VCNP
    stub). An exact raise anywhere else is the app's own code, not a site. `scope` is the
    innermost def or class holding it (the module when none)."""
    out = []

    def visit(n, scope, qual):
        if isinstance(n, ast.If) and _guard_test(n.test) and len(n.orelse) == 1 \
                and is_off_raise(n.orelse[0]):
            out.append((n.orelse[0], scope, qual))
        elif isinstance(n, ast.ExceptHandler) and isinstance(n.type, ast.Name) \
                and n.type.id == "ImportError" and len(n.body) == 1 and is_off_raise(n.body[0]):
            out.append((n.body[0], scope, qual))
        for c in ast.iter_child_nodes(n):
            if isinstance(c, _FUNCS + (ast.ClassDef,)):
                inner = c.name if scope is tree else qual + "." + c.name
                if isinstance(c, _FUNCS) and is_stub(c):
                    out.append((c.body[0], c, inner))
                visit(c, c, inner)
            else:
                visit(c, scope, qual)

    visit(tree, tree, "<module>")
    return sorted(out, key=lambda x: x[0].lineno)


def _children(value):
    for c in (value if isinstance(value, list) else [value]):
        if isinstance(c, ast.AST):
            yield c


def _bindings(stmts, name):
    """How a module (or class) body binds `name`, in source order: ("node", def/class),
    ("from", module, level, original), ("import", module), ("expr", value), ("star", module,
    level). Conditional and try/except bodies are included; function bodies are not."""
    out = []

    def scan(body):
        for st in body:
            if isinstance(st, _FUNCS + (ast.ClassDef,)):
                if st.name == name:
                    out.append(("node", st))
            elif isinstance(st, ast.ImportFrom):
                for a in st.names:
                    if a.name == "*":
                        out.append(("star", st.module, st.level or 0))
                    elif (a.asname or a.name) == name:
                        out.append(("from", st.module, st.level or 0, a.name))
            elif isinstance(st, ast.Import):
                for a in st.names:
                    if a.asname == name:
                        out.append(("import", a.name))
                    elif a.asname is None and a.name.split(".")[0] == name:
                        out.append(("import", name))
            elif isinstance(st, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == name for t in st.targets):
                    out.append(("expr", st.value))
            elif isinstance(st, ast.AnnAssign):
                if (isinstance(st.target, ast.Name) and st.target.id == name
                        and st.value is not None):
                    out.append(("expr", st.value))
            elif isinstance(st, ast.If):
                scan(st.body)
                scan(st.orelse)
            elif isinstance(st, ast.Try):
                scan(st.body)
                for h in st.handlers:
                    scan(h.body)
                scan(st.orelse)
                scan(st.finalbody)
            elif isinstance(st, ast.With):
                scan(st.body)

    scan(stmts)
    return out


def installed_dirs(path=None):
    """The sys.path entries of installed distributions (site-packages / dist-packages): the
    library's files are looked up there only, so a wrapper staged beside app.py never stands
    in for Lib."""
    out = []
    for p in (sys.path if path is None else path):
        if not p:
            continue
        norm = p.replace(os.sep, "/")
        if "/site-packages" in norm or "/dist-packages" in norm:
            out.append(p)
    return out


class Resolver(object):
    """Finds defs in the installed sources, without importing anything."""

    MAX_DEPTH = 16

    def __init__(self, dirs):
        self.dirs = list(dirs)
        self._trees = {}

    def tree(self, path):
        if path not in self._trees:
            try:
                with open(path, "rb") as fh:
                    self._trees[path] = ast.parse(fh.read(), path)
            except (OSError, SyntaxError, ValueError) as e:
                self._trees[path] = e
        t = self._trees[path]
        return t if isinstance(t, ast.Module) else None

    def find_file(self, rel):
        for d in self.dirs:
            p = os.path.join(d, rel)
            if os.path.isfile(p):
                return p
        return None

    def module_file(self, modname):
        parts = modname.split(".")
        for d in self.dirs:
            base = os.path.join(d, *parts)
            init = os.path.join(base, "__init__.py")
            if os.path.isfile(init):
                return init
            if os.path.isfile(base + ".py"):
                return base + ".py"
        return None

    def _is_namespace(self, modname):
        parts = modname.split(".")
        return any(os.path.isdir(os.path.join(d, *parts)) for d in self.dirs)

    @staticmethod
    def _absolute(modname, path, module, level):
        if not level:
            return module
        pkg = modname if os.path.basename(path) == "__init__.py" else modname.rpartition(".")[0]
        parts = pkg.split(".") if pkg else []
        if level > 1:
            parts = parts[:max(0, len(parts) - (level - 1))]
        base = ".".join(parts)
        if module:
            return base + "." + module if base else module
        return base

    # A found object: (kind, modname, path, node, qual, owner); kind "def" / "class" /
    # "module"; owner (module, class qualname) when a method was found in a base class of the
    # class the path named.

    def resolve(self, fq):
        """The object a dotted path names, or (None, reason)."""
        parts = fq.split(".")
        reasons = []
        for i in range(len(parts) - 1, 0, -1):
            mod = ".".join(parts[:i])
            if self.module_file(mod) is None and not self._is_namespace(mod):
                continue
            found, why = self.attr(mod, parts[i:], 0)
            if found is not None:
                return found, None
            reasons.append(why)
        if not reasons:
            return None, "no module of %s under site-packages" % fq
        return None, reasons[0]

    def attr(self, modname, attrs, depth):
        if depth > self.MAX_DEPTH:
            return None, "re-export chain too deep at %s" % modname
        path = self.module_file(modname)
        if not attrs:
            return ("module", modname, path, None, "", None), None
        if path is None:
            sub = modname + "." + attrs[0]
            if self.module_file(sub) or self._is_namespace(sub):
                return self.attr(sub, attrs[1:], depth + 1)
            return None, "module %s not found under site-packages" % modname
        tree = self.tree(path)
        if tree is None:
            return None, "cannot parse %s" % path
        name, rest = attrs[0], attrs[1:]
        binds = _bindings(tree.body, name)
        why = "%s binds no %s" % (modname, name)
        for b in reversed([b for b in binds if b[0] != "star"]):
            found, why2 = self._follow(modname, path, b, depth)
            if found is not None:
                found, why2 = self._descend(found, rest, depth)
                if found is not None:
                    return found, None
            why = why2 or why
        sub = modname + "." + name
        if self.module_file(sub) or self._is_namespace(sub):
            return self.attr(sub, rest, depth + 1)
        for b in [b for b in binds if b[0] == "star"]:
            found, _ = self.attr(self._absolute(modname, path, b[1], b[2]), attrs, depth + 1)
            if found is not None:
                return found, None
        return None, why

    def _follow(self, modname, path, b, depth):
        if b[0] == "node":
            node = b[1]
            kind = "class" if isinstance(node, ast.ClassDef) else "def"
            return (kind, modname, path, node, node.name, None), None
        if b[0] == "from":
            mod = self._absolute(modname, path, b[1], b[2])
            return self.attr(mod, [b[3]], depth + 1)
        if b[0] == "import":
            return self.attr(b[1], [], depth + 1)
        if b[0] == "expr":
            chain = callee_text(b[1])
            if chain is None:
                return None, "%s is bound to an expression" % modname
            return self.attr(modname, chain.split("."), depth + 1)
        return None, "unknown binding"

    def _descend(self, found, rest, depth):
        if not rest:
            return found, None
        kind, modname, path, node, qual, owner = found
        if kind == "module":
            return self.attr(modname, rest, depth + 1)
        if kind == "def":
            return None, "%s.%s is a function, not a class or module" % (modname, qual)
        member = self.member(found, rest[0], depth + 1)
        if member is None:
            return None, "class %s.%s has no %s" % (modname, qual, rest[0])
        return self._descend(member, rest[1:], depth + 1)

    def member(self, cls, name, depth, _seen=None):
        """A def or class `name` in the class `cls` or, depth first, in its bases."""
        kind, modname, path, node, qual, owner = cls
        if depth > self.MAX_DEPTH:
            return None
        seen = _seen if _seen is not None else set()
        if (path, qual) in seen:
            return None
        seen.add((path, qual))
        for b in reversed(_bindings(node.body, name)):
            if b[0] == "node":
                k = "class" if isinstance(b[1], ast.ClassDef) else "def"
                return (k, modname, path, b[1], qual + "." + b[1].name, None)
        for base in node.bases:
            chain = callee_text(base)
            if chain is None or chain in ("object", "builtins.object"):
                continue
            found, _ = self.attr(modname, chain.split("."), depth + 1)
            if found is None or found[0] != "class":
                continue
            m = self.member(found, name, depth + 1, seen)
            if m is not None:
                # Found in a base: it is the named class's member only when self is one.
                return m[:5] + (owner or (modname, qual),)
        return None


# --------------------------------------------------------------------------------------------
# Run-time state.
# --------------------------------------------------------------------------------------------

class _Code(object):
    """What the tracer does with one code object: its chain roles, its watched lines (sites)
    and the sink calls in it."""
    __slots__ = ("roles", "lines", "exact", "sinks", "forms")

    def __init__(self):
        self.roles = []          # [_Role]
        self.lines = {}          # line -> [mark], mark = (role, fn, file, report_line, callee)
        self.exact = None        # the code object itself, for one resolved at run time
        self.sinks = []          # [(first line, last line, mark)]
        self.forms = {}          # its file's `_call_forms`


class _Watch(object):
    """What is watched in one code object: `points` {offset of a call instruction: [mark]}
    and `lines` {line: [mark]}; `tracer`: settrace's local tracer for them."""
    __slots__ = ("code", "points", "lines", "tracer")

    def __init__(self, code, points, lines):
        self.code, self.points, self.lines, self.tracer = code, points, lines, None


class _Role(object):
    __slots__ = ("role", "fn", "owner", "entry_sink")

    def __init__(self, role, fn, owner=None, entry_sink=None):
        self.role, self.fn, self.owner, self.entry_sink = role, fn, owner, entry_sink


class _Act(object):
    """One activation of a chain function (a generator's lasts until it finishes)."""
    __slots__ = ("aid", "roles", "code", "gen", "exc", "at", "local")

    def __init__(self, aid, roles, code):
        self.aid, self.roles, self.code = aid, roles, code
        self.gen = bool(code.co_flags & _CO_GEN)
        self.exc = None          # settrace: the last exception seen in the frame
        self.at = None           # and the last instruction a generator ran since then
        self.local = None


_UNSEEN = object()
_MISSING = object()

_FD = None
_PID = 0
_SEQ = [0]
_LOCK = None
_CAPS = dict(DEFAULT_CAPS)
_TABLES = {}             # realpath -> {(firstlineno, co_name): _Code}
_FILES = {}              # co_filename -> table or None (cache)
_ACTIVE = {}             # id(frame) -> _Act
_COUNTS = {}             # (role, fn) -> calls seen
_LINE_COUNTS = {}        # (role, file, line[, under_rc]) -> hits seen
_RC_DEFS = set()         # (realpath, qualname) of the root causes found
_OFF_RC = set()          # (realpath, line) of the sink calls outside the root cause, under_root_cause
_PENDING = []            # calls left to resolve at run time: [(role, fq, reason)]
_PENDING_SEEN = {}       # pending call -> the object with no Python code last seen at it
_PENDING_FILES = {}      # co_filename -> `_pending_code` (cache)
_SPLITS = {}             # fq -> [(module name, [attribute, ...]), ...], longest module first
_NEXT_ID = itertools.count()
_REPR = None
_LIB_DIRS = ()           # realpath prefixes ("/x/site-packages/yaml/") or files
_LIB_FILES = frozenset() # realpaths of Lib's distribution's own files (its RECORD), when known
_LIB_FILE = {}           # co_filename -> on Lib's side (cache)
_INSTALLED = [False]
_BACKEND = [None]
_TOOL = [None]
_MON_CODES = {}          # id(code) -> code, keeps them alive (monitoring)
_WATCHES = {}            # id(code) -> _Watch (which keeps the code alive)
_ROLE_CODES = {}         # id(code) -> code (monitoring PY_RETURN / PY_UNWIND)
_TLS = None
_CANARY = {"paths": {}, "ids": set()}
_DELETE = set()          # realpaths of the file_delete markers
_AUDIT_LEFT = {"app": 100, "lib": 50, "canary_app": 10, "canary_lib": 10, "delete": 10}
_CONSUMER = set()        # (role, fn) of the consumer calls c_P
_CAPTURE = [False]       # save c_P's file and loopback-URL arguments (the harmless run, D6/P8)
_URL_FILES = {}          # loopback URL -> its record (downloaded once per process)
_OUT_DIR = [None]        # where the trace and the saved copies go


def _realpath(p):
    try:
        return os.path.realpath(p)
    except (OSError, ValueError, TypeError):
        return p


# ---- output ----------------------------------------------------------------------------------

def _emit(ev, fields):
    if _FD is None:
        return
    rec = {"ev": ev, "seq": 0, "t": 0, "pid": _PID}
    rec.update(fields)
    lock = _LOCK
    if lock is not None:
        lock.acquire()
    try:
        rec["seq"] = _SEQ[0]
        _SEQ[0] += 1
        rec["t"] = time.time_ns()
        data = json.dumps(rec, separators=(",", ":"), default=str) + "\n"
        data = data.encode("utf-8", "replace")
        while data:
            n = os.write(_FD, data)
            data = data[n:]
    except Exception:
        pass
    finally:
        if lock is not None:
            lock.release()


_SAFE_REPR = [None]


def _safe_repr_class():
    if _SAFE_REPR[0] is not None:
        return _SAFE_REPR[0]
    import reprlib

    class SafeRepr(reprlib.Repr):
        """reprlib's caps, dispatching only on the exact builtin types (a user class named
        `list` is not iterated) and never raising. `memo` (id -> (object, repr or the
        exception)) holds the reprs the whole repr already made: each object's __repr__ runs
        once per call (`_leaf`)."""
        _BUILTIN = {tuple: "tuple", list: "list", set: "set", frozenset: "frozenset",
                    dict: "dict", str: "str", int: "int"}
        memo = None

        def repr1(self, x, level):
            name = self._BUILTIN.get(type(x))
            if name is not None:
                try:
                    return getattr(self, "repr_" + name)(x, level)
                except Exception:
                    pass
            return self.repr_instance(x, level)

        def repr_instance(self, x, level):
            try:
                s = _leaf(x, self.memo) if self.memo is not None else repr(x)
            except Exception as e:
                return "<%s; repr raised %s>" % (type(x).__name__, type(e).__name__)
            if not isinstance(s, str):
                return "<%s>" % type(x).__name__
            if len(s) > self.maxother:
                i = max(0, (self.maxother - 3) // 2)
                j = max(0, self.maxother - 3 - i)
                s = s[:i] + "..." + s[len(s) - j:]
            return s

    _SAFE_REPR[0] = SafeRepr
    return SafeRepr


def _new_repr(chars, memo=None):
    """The capped repr (reprlib): `chars` characters per string, int or other value, 10
    items per container, 3 levels."""
    r = _safe_repr_class()()
    r.maxstring = r.maxother = r.maxlong = max(16, chars)
    r.maxlevel = 3
    r.maxtuple = r.maxlist = r.maxarray = r.maxdict = r.maxset = r.maxfrozenset = r.maxdeque = 10
    r.memo = memo
    return r


def safe_repr(value):
    """A capped repr that never raises."""
    try:
        s = _REPR.repr(value)
    except Exception as e:
        s = "<%s; repr raised %s>" % (type(value).__name__, type(e).__name__)
    return s[:_CAPS["repr_chars"]]


def _exc_msg(exc):
    try:
        s = str(exc)
    except Exception:
        s = "<str raised>"
    return s[:_CAPS["repr_chars"]]


# ---- chain events ----------------------------------------------------------------------------

#: The most container items one whole repr walks: a value that shares a subvalue at every
#: level (`x = [x, x]` 64 times) has an exponential repr, as the builtin repr does; past this
#: budget the whole repr is not made (None).
FULL_REPR_ITEMS = 500000
_EMPTY = {list: "[]", tuple: "()", dict: "{}", set: "set()", frozenset: "frozenset()"}
#: What the builtin repr prints for a container met again inside itself (a set cannot hold
#: itself: it is unhashable).
_CYCLE = {list: "[...]", tuple: "(...)", dict: "{...}"}


class _Unmade(Exception):
    """The whole repr's item budget (`FULL_REPR_ITEMS`) ran out."""


def _ordered(items):
    """reprlib's order of a dict's keys: sorted when they compare, else as inserted."""
    try:
        return sorted(items)
    except Exception:
        return list(items)


def _leaf(x, memo):
    """repr(x), once per object and call: `memo` keeps (x, repr or the exception it
    raised) by id (x is kept alive, so its id is not reused meanwhile)."""
    hit = memo.get(id(x))
    if hit is not None and hit[0] is x:
        if isinstance(hit[1], BaseException):
            raise hit[1]
        return hit[1]
    try:
        s = repr(x)
        if not isinstance(s, str):
            raise TypeError("repr returned %s" % type(s).__name__)
    except Exception as e:
        memo[id(x)] = (x, e)
        raise
    memo[id(x)] = (x, s)
    return s


#: A memory address in a repr (`<app.Session object at 0x7f..>`): it differs on every run.
_ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")


def _contents():
    """(type, reader of its data) for the types whose data is not in their attributes."""
    return ((dict, lambda x: dict(dict.items(x))), (list, lambda x: list(list.__iter__(x))),
            (tuple, lambda x: tuple(tuple.__iter__(x))), (set, lambda x: set(set.__iter__(x))),
            (frozenset, lambda x: frozenset(frozenset.__iter__(x))),
            (io.BytesIO, io.BytesIO.getvalue), (io.StringIO, io.StringIO.getvalue),
            (memoryview, memoryview.tobytes), (types.MethodType, lambda x: x.__self__))


def _state(x):
    """The data of an object whose repr holds an address: its `__dict__`, its `__slots__`, and
    its contents (`_contents`: a container subclass's items, an in-memory stream's bytes, a
    bound method's object), read through the types' own descriptors, so that no property and
    no `__getattr__` of the user's runs. [] when nothing can be read (a lock, a C object)."""
    t = type(x)
    out, attrs, own_dict = [], {}, False
    for k in type.__dict__["__mro__"].__get__(t):
        d = type.__dict__["__dict__"].__get__(k)
        get = d.get("__dict__")
        if not own_dict and type(get) in (types.GetSetDescriptorType, types.MemberDescriptorType):
            own_dict = True
            attrs.update(get.__get__(x) or {})
        if "__slots__" in d:
            for name, slot in d.items():
                if type(slot) is types.MemberDescriptorType:
                    try:
                        attrs[name] = slot.__get__(x)
                    except AttributeError:
                        pass                             # never set
    if attrs:
        out.append(attrs)
    for base, read in _contents():
        if issubclass(t, base):
            try:
                out.append(read(x))
            except ValueError:
                pass                                     # a closed stream
    return out


class _Walk(object):
    """One whole repr's state: the ids of the containers being printed, the items left,
    the leaf reprs made (`memo`), and whether the capped repr (reprlib, `chars`) would print
    the very same text (`fits`: nothing elided, no cycle, no address dropped). `objects`:
    each object whose data was printed (`_state`), id -> (its number, the object)."""
    __slots__ = ("path", "left", "memo", "fits", "chars", "objects")

    def __init__(self, memo, chars):
        self.objects = {}
        self.path, self.left, self.memo, self.fits = set(), FULL_REPR_ITEMS, memo, True
        self.chars = max(16, chars) if chars else sys.maxsize


def _whole(x, w, depth=0):
    """The whole repr of x: the builtin types walked here (exact types only: a user class
    named `list` is its own repr), at any depth, a set's items sorted by their repr, a
    dict's keys in reprlib's order (sorted when they compare, else as inserted: never the
    hash seed's); a container met again inside itself is `[...]` / `(...)` / `{...}`, as
    the builtin repr prints it (Catherine's #189 review, point 3). Raises when a repr raises,
    on RecursionError (nesting deeper than the stack), or `_Unmade`. `w.fits` turns False
    where reprlib's caps (`_new_repr`) would elide: a string, int or other repr longer than
    `w.chars`, a container past level 3 or holding more than 10 items, a cycle.
    A repr that holds a memory address is printed without it, followed by the object's own
    data (`_by_data`)."""
    t = type(x)
    if t not in _EMPTY:
        if t is str or t is int:
            s = repr(x)
        else:
            s = _leaf(x, w.memo)
            if _ADDRESS.search(s):
                return _by_data(x, s, w, depth)
        if len(s) > w.chars:
            w.fits = False
        return s
    if not x:
        return _EMPTY[t]
    i = id(x)
    if i in w.path:
        w.fits = False
        return _CYCLE[t]
    if depth >= 3 or len(x) > 10:
        w.fits = False
    w.left -= len(x)
    if w.left < 0:
        raise _Unmade()
    w.path.add(i)
    depth += 1
    try:
        if t is dict:
            body = ", ".join("%s: %s" % (_whole(k, w, depth), _whole(x[k], w, depth))
                             for k in _ordered(x))
            return "{" + body + "}"
        if t is set or t is frozenset:
            # By each item's repr: a mixed-type set (no order) or a set of frozensets (a
            # partial order) would follow the hash seed, and its hash change from run to run
            # (Catherine's #189 review).
            body = ", ".join(sorted(_whole(v, w, depth) for v in x))
        else:
            body = ", ".join(_whole(v, w, depth) for v in x)
        if t is list:
            return "[" + body + "]"
        if t is tuple:
            return "(" + body + ("," if len(x) == 1 else "") + ")"
        return ("{" + body + "}") if t is set else ("frozenset({" + body + "})")
    finally:
        w.path.discard(i)


def _by_data(x, s, w, depth):
    """The text of an object whose repr `s` holds an address (the default repr, or a class's
    own): `s` without the address (it names the type) and the object's data (`_state`), so
    that the same data at another address is equal and other data in the same class is not
    (Catherine's #189 review, B; Mohannad's 3c). An object met again is its number: a cycle
    ends, and one shared by many is walked once. With nothing to read (a function, a lock, a
    C object) `s` alone is left, and two such objects are equal whatever C state they hold."""
    w.fits = False
    seen = w.objects.get(id(x))
    if seen is not None:
        return "<#%d>" % seen[0]
    w.objects[id(x)] = (len(w.objects), x)
    return _ADDRESS.sub("", s) + "".join(_whole(d, w, depth) for d in _state(x))


def _full_repr(value, memo=None):
    """The whole value's repr (`_whole`: no depth limit, cycles printed as the builtin repr
    does), or None when it cannot be made: a repr that raises, a nesting deeper than the
    stack allows (RecursionError), or more than `FULL_REPR_ITEMS` items (a flat list over
    500k items too): its hash is then not measured, and Args rejects."""
    try:
        return _whole(value, _Walk({} if memo is None else memo, None))
    except Exception:
        return None


def _reprs(value, memo):
    """(capped repr, whole repr or None, shortened) of one argument, each object's __repr__
    run once (`memo`, shared by the call's arguments; Catherine's #189 review). The whole
    repr is made first; when the capped one would print the same text (`_Walk.fits`, and
    within `repr_chars`), it is that string, not shortened; else reprlib's capped repr, from
    the same leaf reprs, shortened."""
    chars = _CAPS["repr_chars"]
    w = _Walk(memo, chars)
    try:
        full = _whole(value, w)
    except Exception:
        full = None
    if full is not None and w.fits and len(full) <= chars:
        return full, full, False
    try:
        capped = _new_repr(chars, memo).repr(value)
    except Exception as e:
        capped = "<%s; repr raised %s>" % (type(value).__name__, type(e).__name__)
    return capped[:chars], full, True


def _args(frame, code):
    """The call's arguments: {name: capped repr}, {name: sha256 of the whole repr, None when
    that repr failed} and the names whose capped repr is shortened (reprlib elided or the
    character cap cut it): Args compares the hashes, and a shortened repr is no literal."""
    import hashlib
    n = code.co_argcount + code.co_kwonlyargcount
    n += bool(code.co_flags & 0x04) + bool(code.co_flags & 0x08)     # *args, **kwargs
    loc = frame.f_locals
    out, sha, short = {}, {}, []
    memo = {}
    for name in code.co_varnames[:n]:
        if name in ("self", "cls"):
            continue
        try:
            if name not in loc:
                continue
            value = loc[name]
            out[name], full, cut = _reprs(value, memo)
            sha[name] = None if full is None else hashlib.sha256(
                full.encode("utf-8", "backslashreplace")).hexdigest()
            if cut:
                short.append(name)
        except Exception:
            out[name], sha[name] = "<unreadable>", None
            short.append(name)
    return out, sha, short


def _owner_ok(frame, code, owner):
    """self (or cls) is an instance (a subclass) of the class api_c names: a method found in a
    base class counts only when called on that class."""
    if not code.co_argcount:
        return False
    try:
        v = frame.f_locals.get(code.co_varnames[0])
        cls = v if isinstance(v, type) else type(v)
        mod, qual = owner
        for k in cls.__mro__:
            if k.__dict__.get("__module__") == mod and getattr(k, "__qualname__", None) == qual:
                return True
    except Exception:
        pass
    return False


# ---- D6/P8: the files and loopback URLs a consumer call takes --------------------------------

#: The most bytes saved of one file or URL (the old runner's limit, D6/P8): a bigger one is
#: noted (`too_big`), not saved.
MAX_FILE_BYTES = 1 << 20
#: The seconds a loopback URL's download may take (P8).
FETCH_TIMEOUT_S = 5
#: The entries of a dict argument looked at (a `**kwargs` dict: fsspec's storage_options).
MAX_DICT_ENTRIES = 50
#: The prefix of a saved copy's name; the rest is the sha256 of its bytes and the extension.
SAVED_PREFIX = "_vexds_arg_"


class _OffLoopback(Exception):
    """A loopback URL redirected to another host: not followed (P8)."""


def _capture(frame, code, aid, r):
    """D6/P8, at a consumer call c_P of the harmless run (`capture_args`), within the calls
    cap: each argument that is a string naming an existing regular file (D6) or an http(s)
    URL on loopback (P8), and each such string-keyed entry of a dict argument, has its bytes
    saved beside the trace (`_save_bytes`), and one `arg_file` event links (pid, call id,
    argument[, key]) to the copy. Mutation input only (VCCA ships the copy); admission reads
    none of it. Never raises."""
    tls = _TLS
    busy = getattr(tls, "busy", False)
    tls.busy = True               # the tracer's own opens and connections are no audit events
    try:
        n = code.co_argcount + code.co_kwonlyargcount
        n += bool(code.co_flags & 0x04) + bool(code.co_flags & 0x08)     # *args, **kwargs
        loc = frame.f_locals
        for name in code.co_varnames[:n]:
            if name in ("self", "cls") or name not in loc:
                continue
            value = loc[name]
            rec = _arg_file(value)
            if rec is not None:
                rec.update(role=r.role, fn=r.fn, id=aid, arg=name)
                _emit("arg_file", rec)
            elif type(value) is dict:
                for k, x in list(value.items())[:MAX_DICT_ENTRIES]:
                    rec = _arg_file(x) if isinstance(k, str) else None
                    if rec is not None:
                        rec.update(role=r.role, fn=r.fn, id=aid, arg=name, key=k)
                        _emit("arg_file", rec)
    except Exception:
        pass
    finally:
        tls.busy = busy


def _arg_file(value):
    """The record of one value's copy (`_save_bytes`, or `too_big` / `fetch_failed`), None
    when it is neither a file path nor a loopback URL. A read canary or a delete marker is
    never copied (the mutant must not carry the effect's own files)."""
    if not isinstance(value, str) or not value or "\0" in value:
        return None
    if _loopback_url(value):
        return _url_file(value)
    try:
        import stat
        st = os.stat(value)
        if not stat.S_ISREG(st.st_mode):
            return None
        real = _realpath(value)
        if real in _CANARY["paths"] or real in _DELETE:
            return None
        if st.st_size > MAX_FILE_BYTES:
            return {"size": st.st_size, "too_big": True}
        with open(value, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError, TypeError):
        return None
    if len(data) > MAX_FILE_BYTES:
        return {"size": len(data), "too_big": True}
    return _save_bytes(data, os.path.splitext(value)[1])


def _save_bytes(data, ext):
    """A copy beside the trace, named by the sha256 of its bytes (a later run never
    overwrites another's): {saved_as, size, sha256, ext}."""
    import hashlib
    ext = "".join(ch for ch in ext[:10] if ch.isalnum() or ch == ".")
    digest = hashlib.sha256(data).hexdigest()
    saved = SAVED_PREFIX + digest + ext
    with open(os.path.join(_OUT_DIR[0], saved), "wb") as fh:
        fh.write(data)
    return {"saved_as": saved, "size": len(data), "sha256": digest, "ext": ext}


def _loopback_url(value):
    """An http(s) URL whose host is this machine (127.0.0.0/8, ::1, localhost): a file the
    PoC serves itself, the attack's bytes at the same URL (P8, #126 item 7)."""
    try:
        import ipaddress
        from urllib.parse import urlsplit
        u = urlsplit(value)
        host = (u.hostname or "").rstrip(".").lower()
        if u.scheme.lower() not in ("http", "https") or not host:
            return False
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _url_file(url):
    """P8: download a loopback URL once per process, when c_P is called (it is about to read
    it, so the PoC's server is up), straight to the address (no proxy) with a short timeout,
    following a redirect only to loopback. {url, source_url} + the copy, or `too_big`, or
    `fetch_failed` (the exception's type, or `redirect_off_loopback`)."""
    if url in _URL_FILES:
        return dict(_URL_FILES[url])
    import urllib.request
    from urllib.parse import urlsplit

    class LoopbackOnly(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not _loopback_url(newurl):
                raise _OffLoopback(newurl)
            return urllib.request.HTTPRedirectHandler.redirect_request(
                self, req, fp, code, msg, headers, newurl)

    rec = {"url": True, "source_url": url[:2000]}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), LoopbackOnly())
        with opener.open(url, timeout=FETCH_TIMEOUT_S) as resp:
            data = resp.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            rec.update(size=len(data), too_big=True)
        else:
            rec.update(_save_bytes(data, os.path.splitext(urlsplit(url).path)[1]))
    except _OffLoopback:
        rec["fetch_failed"] = "redirect_off_loopback"
    except Exception as e:
        rec["fetch_failed"] = type(e).__name__
    _URL_FILES[url] = rec
    return dict(rec)


def _enter(frame, code, c):
    """A call of a chain function: the call events (capped), the entry sink. The activation,
    or None when no role applies (a base-class method called on another class)."""
    roles = [r for r in c.roles if r.owner is None or _owner_ok(frame, code, r.owner)]
    if not roles:
        return None
    aid = next(_NEXT_ID)
    cap = _CAPS["calls_per_function"]
    recorded = []
    args = None
    for r in roles:
        k = (r.role, r.fn)
        n = _COUNTS.get(k, 0) + 1
        _COUNTS[k] = n
        if n <= cap:
            if args is None:
                args, sha, short = _args(frame, code)
            _emit("call", {"role": r.role, "fn": r.fn, "id": aid, "args": args, "arg_sha": sha,
                           "args_short": short})
            recorded.append(r)
            if _CAPTURE[0] and (r.role, r.fn) in _CONSUMER:
                _capture(frame, code, aid, r)
        elif n == cap + 1:
            _emit("cap", {"role": r.role, "fn": r.fn, "limit": cap})
        if r.entry_sink is not None:
            _hit([("sink", r.fn, r.entry_sink[0], r.entry_sink[1], "entry")])
    return _Act(aid, recorded, code)


def _hit(marks):
    """A watched sink call or site line ran: one `line` event per mark, for every hit up to calls_per_function
    (a sink hit during the request must be seen after startup's), then one `cap` event per
    point. True when every mark of the point is past its cap (monitoring: DISABLE it there, so
    the `end` event's count of dropped hits is a lower bound on 3.12+)."""
    cap = _CAPS["calls_per_function"]
    done = True
    for role, fn, file, line, callee in marks:
        under = _under_rc() if role == "sink" and (file, line) in _OFF_RC else None
        key = (role, file, line) if under is None else (role, file, line, under)
        lock = _LOCK
        if lock is not None:
            lock.acquire()
        try:
            n = _LINE_COUNTS.get(key, 0) + 1
            _LINE_COUNTS[key] = n
            if n <= cap:
                rec = {"role": role, "fn": fn, "file": file, "line": line}
                if callee is not None:
                    rec["callee"] = callee
                if under is not None:
                    rec["under_rc"] = under
                _emit("line", rec)
                done = False
            elif n == cap + 1:
                rec = {"role": role, "fn": fn, "file": file, "line": line, "limit": cap}
                if under is not None:
                    rec["under_rc"] = under
                _emit("cap", rec)
            if under is not None and _LINE_COUNTS.get((role, file, line, not under), 0) <= cap:
                done = False             # still watched for the other bucket's hits (#207 review)
        finally:
            if lock is not None:
                lock.release()
    return done


def _under_rc():
    """Whether a root-cause call is on this thread's stack (a sink outside F_c reached from
    it); None when the stack cannot be read (the hit then counts, as with no check)."""
    try:
        f = sys._getframe(1)
        while f is not None:
            c = _lookup(f.f_code)
            if c is not None and any(r.role == "root_cause" for r in c.roles):
                return True
            f = f.f_back
        return False
    except Exception:
        return None


def _returned(act, value):
    if act.roles:
        try:
            chars = _CAPS["repr_chars"]          # the capped repr only: no hash is kept
            result = _new_repr(chars, {}).repr(value)[:chars]
        except Exception:
            result = "<unreadable>"
        for r in act.roles:
            _emit("return", {"role": r.role, "fn": r.fn, "id": act.aid, "result": result})


def _raised(act, exc):
    if act.roles:
        name = type(exc).__name__ if isinstance(exc, BaseException) else (
            getattr(exc, "__name__", None) or "<unknown>")
        msg = _exc_msg(exc) if isinstance(exc, BaseException) else ""
        for r in act.roles:
            _emit("raise", {"role": r.role, "fn": r.fn, "id": act.aid, "exc": name, "msg": msg})


# ---- code lookup -----------------------------------------------------------------------------

def _index_file(filename):
    table = _TABLES.get(_realpath(filename))
    _FILES[filename] = table
    return table


def _lookup(code):
    """The _Code of a code object, or None."""
    table = _FILES.get(code.co_filename, _UNSEEN)
    if table is _UNSEEN:
        table = _index_file(code.co_filename)
    if table is not None:
        c = table.get((code.co_firstlineno, code.co_name))
        if c is None and code.co_name == "<module>":
            c = table.get(_MODULE_KEY)
        if c is not None and (c.exact is None or c.exact is code):
            return c
    return None


def _watch(c, code):
    """The `_Watch` of a code object, made once."""
    w = _WATCHES.get(id(code))
    if w is not None:
        return w
    points, lines = {}, c.lines
    if c.sinks:
        offsets = _call_offsets(code, _call_ops())
        form = _form(code, offsets)
        same = [at for f, at in c.forms.get((code.co_firstlineno, code.co_name), ()) if f == form]
        if _TOOL[0] is None and sys.version_info >= (3, 12):
            same = []            # settrace there gives no reliable opcode events
        for at in same:
            for n, marks in at.items():
                points.setdefault(offsets[n], []).extend(marks)
        if not same:
            # No call instruction to watch: the call's lines, so that it is not missed.
            lines = {ln: list(marks) for ln, marks in c.lines.items()}
            for first, last, mark in c.sinks:
                for ln in range(first, last + 1):
                    lines.setdefault(ln, []).append(mark)
    w = _WATCHES[id(code)] = _Watch(code, points, lines)
    return w


def _code_for(realfile, keys, exact=None):
    table = _TABLES.setdefault(realfile, {})
    c = None
    for k in keys:
        c = table.get(k)
        if c is not None:
            break
    if c is None:
        c = _Code()
    for k in keys:
        table[k] = c
    if exact is not None:
        c.exact = exact
    return c


def _static_attr(obj, name):
    """obj.name through __dict__ only (no __getattr__ / descriptors run)."""
    if isinstance(obj, type):
        for k in obj.__mro__:
            d = k.__dict__
            if name in d:
                return d[name], k
        return _MISSING, None
    d = getattr(obj, "__dict__", None)
    if isinstance(d, dict) and name in d:
        return d[name], None
    return _MISSING, None


def _unwrap(f):
    for _ in range(20):
        if isinstance(f, (staticmethod, classmethod)):
            f = f.__func__
            continue
        d = getattr(f, "__dict__", None)
        w = d.get("__wrapped__") if isinstance(d, dict) else None
        if w is None:
            break
        f = w
    return f


def _object_at(fq):
    """(the object at fq in sys.modules, the class holding its last part or None, the class
    it was found in or None), looked up through `__dict__` only; the object is _MISSING when
    it is not there (yet)."""
    splits = _SPLITS.get(fq)
    if splits is None:
        parts = fq.split(".")
        splits = _SPLITS[fq] = [(".".join(parts[:i]), parts[i:])
                                for i in range(len(parts) - 1, 0, -1)]
    modules = sys.modules
    for modname, rest in splits:
        obj = modules.get(modname)
        if obj is None:
            continue
        holder = found_in = None
        for a in rest:
            holder = obj if isinstance(obj, type) else None
            obj, found_in = _static_attr(obj, a)
            if obj is _MISSING:
                break
        if obj is not _MISSING:
            return obj, holder, found_in
    return _MISSING, None, None


#: The code that binds a module's names: when it ends, a pending call's object may be there.
_BINDERS = frozenset(["<module>", "__getattr__"])


def _pending_code(frame):
    """Whether the frame runs code of a pending call's own top package: by its module's name,
    so a wrapper M staged beside app.py counts as well as an installed one."""
    filename = frame.f_code.co_filename
    known = _PENDING_FILES.get(filename)
    if known is None:
        name = frame.f_globals.get("__name__")
        top = name.partition(".")[0] if isinstance(name, str) else None
        known = any(top == p[1].partition(".")[0] for p in _PENDING)
        if not filename.startswith("<"):         # `<string>` is any module's generated code
            _PENDING_FILES[filename] = known
    return known


def _runtime_targets(fq):
    """[(code, owner, target qualname)] of the object at fq in sys.modules; [] when it is not
    there (yet)."""
    obj, holder, found_in = _object_at(fq)
    if obj is not _MISSING:
        owner = None
        if holder is not None and found_in is not None and found_in is not holder:
            owner = (holder.__module__, holder.__qualname__)
        if isinstance(obj, type):
            out = []
            for meth in ("__new__", "__init__"):
                f, k = _static_attr(obj, meth)
                f = _unwrap(f)
                code = getattr(f, "__code__", None)
                if code is not None:
                    own = None if k is obj else (obj.__module__, obj.__qualname__)
                    out.append((code, own, getattr(k, "__qualname__", "?") + "." + meth))
            return out
        f = _unwrap(obj)
        code = getattr(f, "__code__", None)
        if code is not None:
            return [(code, owner, getattr(f, "__qualname__", code.co_name))]
        return []
    return []


def _look():
    """Resolve every pending call whose object is now at its fq_call. On 3.12+, the events
    DISABLEd before are restarted once a point resolves."""
    resolved = False
    for p in list(_PENDING):
        role, fq, _reason = p
        obj = _object_at(fq)[0]
        if obj is _MISSING or _PENDING_SEEN.get(p, _MISSING) is obj:
            continue
        targets = _runtime_targets(fq)
        if not targets:
            if callable(obj):                    # not a placeholder (`load = None`)
                _PENDING_SEEN[p] = obj
                _emit("resolve", {"role": role, "fn": fq, "found": False, "reason":
                                  "the %s at %s has no Python code: its calls cannot be traced"
                                  % (type(obj).__name__, fq)})
            continue
        for tcode, owner, target in targets:
            real = _realpath(tcode.co_filename)
            c = _code_for(real, [(tcode.co_firstlineno, tcode.co_name)], exact=tcode)
            c.roles.append(_Role(role, fq, owner))
            _MON_CODES.pop(id(tcode), None)      # prepared before, without this role
            rec = {"role": role, "fn": fq, "found": True, "how": "runtime", "file": real,
                   "line": tcode.co_firstlineno, "target": target}
            if owner is not None:
                rec["owner"] = "%s.%s" % owner
            _emit("resolve", rec)
        _PENDING.remove(p)
        _PENDING_FILES.clear()
        _FILES.clear()
        resolved = True
    if resolved and _TOOL[0] is not None:
        # A code object DISABLEd for PY_START before it became a chain function would never
        # call back again (Catherine's #189 review, point 2).
        try:
            sys.monitoring.restart_events()
        except Exception:
            pass


# ---- Python 3.8 to 3.11: settrace ------------------------------------------------------------

def _opcodes():
    import opcode
    m = opcode.opmap
    ret = frozenset(m[n] for n in ("RETURN_VALUE", "RETURN_CONST") if n in m)
    yld = frozenset(m[n] for n in ("YIELD_VALUE", "YIELD_FROM") if n in m)
    return ret, yld, m.get("YIELD_FROM", -1)


_RET_OPS, _YIELD_OPS, _YIELD_FROM = frozenset(), frozenset(), -1


def _gtrace(frame, event, arg, _files_get=_FILES.get):
    # The hot path: every Python call of the process comes here. Code that is not traced (its
    # file has nothing to trace, or not this code object), and not of a pending call's package:
    # done.
    code = frame.f_code
    table = _files_get(code.co_filename, _UNSEEN)
    if table is None or (table is not _UNSEEN and code.co_name != "<module>"
                         and (code.co_firstlineno, code.co_name) not in table):
        if (not _PENDING or _PENDING_FILES.get(code.co_filename) is False
                or not _pending_code(frame)):
            return None
    try:
        looking = _PENDING and _pending_code(frame)
        if looking:
            _look()
        c = _lookup(code)
        if c is not None:
            return _frame_tracer(frame, code, c)
        if looking and code.co_name in _BINDERS:
            frame.f_trace_lines = False
            return _look_tracer
    except Exception:
        return None


def _look_tracer(frame, event, arg):
    """The local tracer of a `_BINDERS` code while a call is pending: looks when it ends."""
    if event == "return":
        try:
            _look()
        except Exception:
            pass
    return _look_tracer


def _frame_tracer(frame, code, c):
    fid = id(frame)
    act = _ACTIVE.get(fid)
    if act is not None and act.code is code:        # a generator resumed
        act.exc = None
        frame.f_trace_opcodes = bool(_watch(c, code).points)
        return act.local
    act = _enter(frame, code, c) if c.roles else None
    w = _watch(c, code)
    if act is None and not (w.points or w.lines):
        return None
    frame.f_trace_opcodes = bool(w.points)
    frame.f_trace_lines = bool(w.lines)
    if act is None:
        if w.tracer is None:
            w.tracer = _watch_tracer(w.points, w.lines)
        return w.tracer
    act.local = _act_tracer(act, w.points, w.lines)
    _ACTIVE[fid] = act
    return act.local


def _watch_tracer(points, lines):
    def local(frame, event, arg):
        try:
            m = (points.get(frame.f_lasti) if event == "opcode" else
                 lines.get(frame.f_lineno) if event == "line" else None)
            if m is not None:
                _hit(m)
        except Exception:
            pass
        return local
    return local


def _act_tracer(act, points, lines):
    def local(frame, event, arg):
        try:
            if event == "opcode":
                act.at = frame.f_lasti
                m = points.get(act.at)
                if m is not None:
                    _hit(m)
            elif event == "line":
                m = lines.get(frame.f_lineno)
                if m is not None:
                    _hit(m)
            elif event == "exception":
                act.exc = arg[1] if arg[1] is not None else arg[0]
                act.at = None
                if act.gen:
                    frame.f_trace_opcodes = True     # `_leave`: whether it yields after this
            elif event == "return":
                _leave(frame, act, arg)
        except Exception:
            pass
        return local
    return local


def _leave(frame, act, value):
    """A 'return' event: a return, a yield (a generator suspended, not ended), or an exception
    leaving the frame. The frame stopped on a return instruction for a return; on a yield for
    a yield, and also for an exception thrown in at that yield (gen.close(), gen.throw()):
    from 3.10 the frame's last instruction is put back to where the exception was raised after
    any cleanup (with, finally) ran. So once an exception was seen, the frame is suspended only
    when the yield itself is the last instruction that ran since (`act.at`): a generator that
    catches a throw() and yields again is still one call (Catherine's #189 review)."""
    co = act.code.co_code
    i = frame.f_lasti
    op = co[i] if 0 <= i < len(co) else None
    if op in _RET_OPS:
        _ACTIVE.pop(id(frame), None)
        _returned(act, value)
        return
    # Up to 3.10 a frame suspended in `yield from` / `await` stops just before its YIELD_FROM
    # (it runs it again when resumed).
    at = i if op in _YIELD_OPS else (
        i + 2 if i + 2 < len(co) and co[i + 2] == _YIELD_FROM else None)
    if act.gen and at is not None and (act.exc is None or act.at == at):
        return                                       # suspended
    _ACTIVE.pop(id(frame), None)
    _raised(act, act.exc if act.exc is not None else value)


def _trace_raw_threads():
    """settrace (up to 3.11) is per thread: `threading.settrace` covers `threading`'s
    threads, and this wrapper the threads started with `_thread.start_new_thread` itself
    (Catherine's #189 review). `threading` keeps its own reference to the original."""
    orig = getattr(_thread, "start_new_thread", None)
    if orig is None:
        return

    def start_new_thread(function, args, kwargs=None):
        def traced(*a, **k):
            sys.settrace(_gtrace)
            return function(*a, **k)
        if kwargs is None:
            return orig(traced, args)
        return orig(traced, args, kwargs)

    _thread.start_new_thread = start_new_thread
    if getattr(_thread, "start_new", None) is orig:
        _thread.start_new = start_new_thread


# ---- Python 3.12+: sys.monitoring ------------------------------------------------------------

def _mon_prepare(code, c):
    if id(code) in _MON_CODES:
        return
    mon = sys.monitoring
    _MON_CODES[id(code)] = code
    ev = 0
    if c.roles:
        ev |= mon.events.PY_RETURN
        _ROLE_CODES[id(code)] = code
    w = _watch(c, code)
    ev |= (mon.events.CALL if w.points else 0) | (mon.events.LINE if w.lines else 0)
    if ev:
        mon.set_local_events(_TOOL[0], code, ev)


def _mon_start(code, offset):
    try:
        looking = _PENDING and _pending_code(sys._getframe(1))
        if looking:
            _look()
        c = _lookup(code)
        if c is None:
            return None if looking else sys.monitoring.DISABLE
        _mon_prepare(code, c)
        if not c.roles:
            return sys.monitoring.DISABLE
        frame = sys._getframe(1)
        act = _enter(frame, code, c)
        if act is not None:
            _ACTIVE[id(frame)] = act
    except Exception:
        pass
    return None


def _mon_return(code, offset, retval):
    try:
        if id(code) not in _ROLE_CODES:
            if (not _PENDING or code.co_name not in _BINDERS
                    or not _pending_code(sys._getframe(1))):
                return sys.monitoring.DISABLE
            _look()
            return None
        act = _ACTIVE.pop(id(sys._getframe(1)), None)
        if act is not None and act.code is code:
            _returned(act, retval)
    except Exception:
        pass
    return None


def _mon_unwind(code, offset, exc):
    try:
        if id(code) in _ROLE_CODES:
            act = _ACTIVE.pop(id(sys._getframe(1)), None)
            if act is not None and act.code is code:
                _raised(act, exc)
    except Exception:
        pass


def _mon_call(code, offset, callable_, arg0):
    try:
        w = _WATCHES.get(id(code))
        if w is not None:
            m = w.points.get(offset)
            if m is not None and not _hit(m):
                return None
    except Exception:
        pass
    return sys.monitoring.DISABLE


def _mon_line(code, line):
    try:
        w = _WATCHES.get(id(code))
        if w is not None:
            m = w.lines.get(line)
            if m is not None and not _hit(m):
                return None
    except Exception:
        pass
    return sys.monitoring.DISABLE


def _start_monitoring():
    mon = sys.monitoring
    for tool in (3, 4, mon.PROFILER_ID, 5):
        if mon.get_tool(tool) is None:
            try:
                mon.use_tool_id(tool, "vexds-chain")
            except ValueError:
                continue
            break
    else:
        return False
    _TOOL[0] = tool
    E = mon.events
    mon.register_callback(tool, E.PY_START, _mon_start)
    mon.register_callback(tool, E.PY_RETURN, _mon_return)
    mon.register_callback(tool, E.PY_UNWIND, _mon_unwind)
    mon.register_callback(tool, E.CALL, _mon_call)
    mon.register_callback(tool, E.LINE, _mon_line)
    # PY_RETURN of every code only while a call is pending (`_look`); a chain function's own
    # is set on its code (`_mon_prepare`).
    mon.set_events(tool, E.PY_START | E.PY_UNWIND | (E.PY_RETURN if _PENDING else 0))
    return True


# ---- errors escaping P -----------------------------------------------------------------------

#: The attribute that marks an exception already written (the bootstrap's handler and the
#: hook can both see it). A mark on the exception, not a list of them: a list kept every
#: exception, its traceback and frames alive for a server's lifetime (Catherine's #189
#: review). An exception that takes no attribute is remembered among the last few only.
_SEEN_MARK = "_vexds_chain_seen"
_ERRORS_SEEN = []        # the last exceptions that took no mark (at most _SEEN_KEEP)
_SEEN_KEEP = 16


def _seen(exc):
    """Whether `exc` was already written; marks it written."""
    try:
        if getattr(exc, _SEEN_MARK, False):
            return True
        setattr(exc, _SEEN_MARK, True)
        return False
    except Exception:
        pass
    if any(e is exc for e in _ERRORS_SEEN):
        return True
    _ERRORS_SEEN.append(exc)
    del _ERRORS_SEEN[:-_SEEN_KEEP]
    return False


def _error(etype, exc, tb, via):
    if exc is not None and _seen(exc):
        return
    try:
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        file, line = "", 0
        if tb is not None:
            file = _realpath(tb.tb_frame.f_code.co_filename)
            line = tb.tb_lineno
        _emit("error", {"exc": getattr(etype, "__name__", str(etype)),
                        "msg": _exc_msg(exc) if exc is not None else "",
                        "file": file, "line": line, "via": via})
    except Exception:
        pass


def record_error(exc=None, via="handler"):
    """Record an error that escaped P's own code but was answered by a framework (a 500 page,
    http.server's handle_error): the raising frame is the innermost of its traceback.
    Without an argument, the exception being handled (sys.exc_info())."""
    if exc is None:
        exc = sys.exc_info()[1]
    if exc is None:
        return
    _error(type(exc), exc, exc.__traceback__, via)


_STATUS_LEFT = [500]


def record_status(code):
    """Record an http status P sent (the driver's bootstrap hooks http.server's send_response):
    a `status` event, at most 500 per process."""
    if _STATUS_LEFT[0] <= 0:
        return
    try:
        code = int(code)
    except (TypeError, ValueError):
        return
    _STATUS_LEFT[0] -= 1
    _emit("status", {"code": code})


def record_run(app, transport):
    """Record that the driver's bootstrap is about to run P's code (`run` event): P started."""
    _emit("run", {"app": str(app), "transport": str(transport)})


def _hook_errors():
    prev = sys.excepthook

    def excepthook(etype, exc, tb):
        if not (isinstance(etype, type) and issubclass(etype, SystemExit)):
            _error(etype, exc, tb, "excepthook")
        return prev(etype, exc, tb)

    sys.excepthook = excepthook
    try:
        import threading
    except ImportError:  # pragma: no cover
        return
    tprev = threading.excepthook

    def thread_hook(args):
        if args.exc_type is not SystemExit:
            _error(args.exc_type, args.exc_value, args.exc_traceback, "thread")
        return tprev(args)

    threading.excepthook = thread_hook


# ---- audit hook ------------------------------------------------------------------------------

_AUDITED = frozenset([
    "open", "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
    "os.fork", "os.forkpty", "pickle.find_class", "socket.connect",
    "os.remove", "os.rmdir", "shutil.rmtree", "os.rename",
])
# os.unlink raises os.remove; os.replace raises os.rename (src first): moving the marker away
_REMOVALS = frozenset(["os.remove", "os.rmdir", "shutil.rmtree", "os.rename"])


def _lib_code(filename):
    v = _LIB_FILE.get(filename)
    if v is None:
        real = _realpath(filename)
        if _LIB_FILES:
            v = real in _LIB_FILES
        else:
            v = any(real == d or real.startswith(d + os.sep) for d in _LIB_DIRS)
        _LIB_FILE[filename] = v
    return v


def _lib_on_stack(f):
    n = 0
    while f is not None and n < 300:
        if _lib_code(f.f_code.co_filename):
            return True
        f = f.f_back
        n += 1
    return False


def _via_lib(f):
    if not _LIB_DIRS:
        return False
    if f is not None:
        return _lib_on_stack(f)
    # No Python frame: a native thread calling back into Python (pyarrow unpickles in an
    # Arrow pool thread). Lib's doing when another thread is in Lib's code right now.
    me = _thread.get_ident()
    return any(_lib_on_stack(fr) for tid, fr in sys._current_frames().items() if tid != me)


def _opens_for_reading(mode, flags):
    if isinstance(mode, str) and mode:
        return "r" in mode or "+" in mode
    if isinstance(flags, int):
        return (flags & os.O_ACCMODE) in (os.O_RDONLY, os.O_RDWR)
    return True


def _is_canary(path):
    # By identity (device and inode) for the canaries that existed at start, so a relative
    # name after a chdir, a symlink or a hard link counts as well as a traversal; by real
    # path for one created later.
    if _CANARY["ids"]:
        try:
            st = os.stat(path)
            if (st.st_dev, st.st_ino) in _CANARY["ids"]:
                return True
        except (OSError, ValueError, TypeError):
            pass
    return _realpath(path) in _CANARY["paths"]


def _audit_target(event, args):
    if event == "pickle.find_class" and len(args) > 1:
        return "%s.%s" % (args[0], args[1])
    if event == "socket.connect" and len(args) > 1:
        return str(args[1])
    if event == "subprocess.Popen" and len(args) > 1:
        return safe_repr(args[1])
    return str(args[0]) if args else ""


def _removes_marker(path):
    """A removal of `path` takes a file_delete marker: the marker itself, or a folder holding
    it (by real path; resolved before the removal, while it still exists)."""
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    if not isinstance(path, str):
        try:
            path = os.fspath(path)
        except TypeError:
            return False
    real = _realpath(path)
    return any(m == real or m.startswith(real.rstrip(os.sep) + os.sep) for m in _DELETE)


def _audit_write(event, target, via, canary, delete=False):
    # Own budgets for the canary (P's own opens of it and Lib's apart), for the removal of a
    # file_delete marker, and for Lib's events, so a chatty app cannot push the exploit's own
    # event out of the record (#119 review); Lib's other events may also use the app's budget.
    if delete:
        budgets = ("delete",)
    elif canary:
        budgets = ("canary_lib",) if via else ("canary_app",)
    else:
        budgets = ("lib", "app") if via else ("app",)
    for b in budgets:
        if _AUDIT_LEFT[b] > 0:
            _AUDIT_LEFT[b] -= 1
            break
    else:
        return
    rec = {"event": event, "args": target[:200], "via_lib": bool(via)}
    if canary:
        rec["canary"] = True
    if delete:
        rec["delete"] = True
    _emit("audit", rec)


def _audit(event, args):
    if event not in _AUDITED:
        return
    tls = _TLS
    if getattr(tls, "busy", False):
        return
    tls.busy = True
    try:
        try:
            f = sys._getframe(1)
        except ValueError:
            f = None
        if event == "open":
            path = args[0] if args else None
            if isinstance(path, bytes):
                path = os.fsdecode(path)
            if not isinstance(path, str):
                return
            if _CANARY["paths"] and _opens_for_reading(args[1] if len(args) > 1 else None,
                                                       args[2] if len(args) > 2 else None):
                if _is_canary(path):
                    _audit_write("open", path, _via_lib(f), True)
                    return
            # Other opens: only Lib's own, and not the import system's.
            if f is not None and f.f_code.co_filename.startswith("<frozen"):
                return
            if _LIB_DIRS and _via_lib(f):
                _audit_write("open", path, True, False)
            return
        if event in _REMOVALS:
            # Only the removal of a file_delete marker: it times that witness's effect.
            if _DELETE and args and _removes_marker(args[0]):
                _audit_write(event, str(args[0]), _via_lib(f), False, delete=True)
            return
        _audit_write(event, _audit_target(event, args), _via_lib(f), False)
    except Exception:
        pass
    finally:
        tls.busy = False


# ---- set up ----------------------------------------------------------------------------------

def _resolve_config(cfg, lib_found):
    """Resolve the chain (root causes, sinks, entry point, consumer calls, sites) into
    _TABLES, writing one `resolve` event per configured item."""
    res = Resolver(installed_dirs())
    _resolve_root_causes(res, cfg, lib_found)
    if isinstance(cfg.get("sink"), dict):
        _resolve_sinks(res, cfg, lib_found)
    _resolve_calls(res, cfg, lib_found)
    _resolve_sites(res, cfg)


def _resolve_root_causes(res, cfg, lib_found):
    """The root causes (and, with the sink `entry`, entering one is the sink)."""
    sink = cfg.get("sink")
    for rc in cfg.get("root_cause") or []:
        qual = rc.get("function", "")
        real, node, why = _find_def(res, rc.get("file", ""), qual, lib_found, cfg.get("lib_top"))
        if node is None:
            _emit("resolve", {"role": "root_cause", "fn": qual, "found": False, "reason": why})
            if sink == "entry":
                _emit("resolve", {"role": "sink", "fn": qual, "found": False,
                                  "reason": "root cause not found"})
            continue
        _emit("resolve", {"role": "root_cause", "fn": qual, "found": True, "file": real,
                          "line": node.lineno})
        _RC_DEFS.add((real, qual))
        entry_sink = None
        if sink == "entry":
            if is_stub(node):
                _emit("resolve", {"role": "sink", "fn": qual, "found": False, "stub": True,
                                  "reason": "the root cause is a feature-off stub"})
            else:
                entry_sink = (real, node.lineno)
                _emit("resolve", {"role": "sink", "fn": qual, "found": True, "callee": "entry",
                                  "file": real, "line": node.lineno})
        _code_for(real, code_keys(node)).roles.append(_Role("root_cause", qual, None, entry_sink))


def _resolve_sinks(res, cfg, lib_found):
    """The sink's own functions and the calls in them (they need not be root causes)."""
    sink = cfg["sink"]
    names = set(sink.get("calls") or ())
    check = bool(sink.get("under_root_cause"))
    held = {}                     # realpath -> (path, [(call, mark)], [_Code])
    for sf in sink.get("functions") or []:
        qual = sf.get("function", "")
        real, node, why = _find_def(res, sf.get("file", ""), qual, lib_found, cfg.get("lib_top"))
        if node is None:
            _emit("resolve", {"role": "sink", "fn": qual, "found": False, "reason": why})
            continue
        if is_stub(node):
            _emit("resolve", {"role": "sink", "fn": qual, "found": False, "stub": True,
                              "reason": "the sink's function is a feature-off stub"})
            continue
        calls = sink_calls(node, names)
        if not calls:
            _emit("resolve", {"role": "sink", "fn": qual, "found": False, "holds_none": True,
                              "reason": "no call to %s in %s" % (sorted(names), qual)})
        for call, scope, comps in calls:
            text = callee_text(call.func)
            mark = ("sink", qual, real, call.lineno, text)
            end = getattr(call, "end_lineno", None) or call.lineno
            # A call inside a list/set/dict comprehension runs in the comprehension's own
            # code up to 3.11; from 3.12 comprehensions are inlined (PEP 709).
            inner = comps and sys.version_info < (3, 12)
            c = _code_for(real, code_keys(comps[-1] if inner else
                                          (scope if scope is not None else node)))
            c.sinks.append((call.lineno, end, mark))
            if check and (real, qual) not in _RC_DEFS:
                _OFF_RC.add((real, call.lineno))
            path, marked, codes = held.setdefault(real, (res.find_file(sf["file"]), [], []))
            marked.append((call, mark))
            codes.append(c)
            _emit("resolve", {"role": "sink", "fn": qual, "found": True, "callee": text,
                              "file": real, "line": call.lineno})
    for path, marked, codes in held.values():
        forms = _call_forms(res.tree(path), path, marked)
        for c in codes:
            c.forms = forms


def _resolve_calls(res, cfg, lib_found):
    """The entry point api_c, and the consumer calls c_P (P's own calls the mutations
    change): api_c itself for a direct seed, whose calls are then the `entry` role's (one
    record, not two); the wrapper M.f for a transitive one, role `consumer_call`, resolved
    like the entry point (M is P's first-party package: it is looked for whether or not Lib
    is installed)."""
    entry = cfg.get("entry") or {}
    fq = entry.get("fq_call")
    if fq:
        if not lib_found:
            _emit("resolve", {"role": "entry", "fn": fq, "found": False,
                              "reason": "Lib (%s) is not installed" % cfg.get("lib_top")})
        else:
            _resolve_entry(res, fq, bool(entry.get("class_ctor")))
    for cp in cfg.get("consumer_call") or []:
        if cp == fq:
            _CONSUMER.add(("entry", fq))
            continue
        _CONSUMER.add(("consumer_call", cp))
        _resolve_entry(res, cp, bool(entry.get("class_ctor")), role="consumer_call")
    for head in cfg.get("consumer_ctor") or []:
        _resolve_ctor(res, head)


def _resolve_ctor(res, head):
    """The constructor of the class c_P is a method of (`d = Head(...)` then
    `d.name(x)`), role `consumer_ctor`: VCCA's constants for the receiver's arguments are
    read there, as the 11-25 sink-args capture did (dulwich's `ProcessMergeDriver(command=
    ...)`). A Head that is a module (`yaml` of `yaml.load`) or cannot be found statically has
    no constructor: nothing is written. A constructor found in a base class counts only when
    called on Head."""
    found, _why = res.resolve(head)
    if found is None or found[0] != "class":
        return
    _CONSUMER.add(("consumer_ctor", head))
    for meth in ("__new__", "__init__"):
        m = res.member(found, meth, 0)
        if m is None or m[0] != "def":
            continue
        real = _realpath(m[2])
        _code_for(real, code_keys(m[3])).roles.append(_Role("consumer_ctor", head, m[5]))
        rec = {"role": "consumer_ctor", "fn": head, "found": True, "how": "static", "file": real,
               "line": m[3].lineno, "target": "%s.%s" % (m[1], m[4])}
        if m[5] is not None:
            rec["owner"] = "%s.%s" % m[5]
        _emit("resolve", rec)


def _resolve_sites(res, cfg):
    """The sites of t: the feature-off raises in the site files (`off_raises`)."""
    for sf in cfg.get("site_files") or []:
        path = sf if os.path.isabs(sf) else (res.find_file(sf) or os.path.abspath(sf))
        tree = res.tree(path) if os.path.isfile(path) else None
        if tree is None:
            _emit("resolve", {"role": "site_file", "fn": sf, "found": False,
                              "reason": "cannot read or parse %s" % path})
            continue
        real = _realpath(path)
        sites = off_raises(tree)
        _emit("resolve", {"role": "site_file", "fn": sf, "found": True, "file": real,
                          "sites": len(sites)})
        for st, scope, qual in sites:
            mark = ("site", qual, real, st.lineno, None)
            c = _code_for(real, code_keys(scope))
            for ln in range(st.lineno, (getattr(st, "end_lineno", None) or st.lineno) + 1):
                c.lines.setdefault(ln, []).append(mark)
            _emit("resolve", {"role": "site", "fn": qual, "found": True, "file": real,
                              "line": st.lineno})


def _find_def(res, rel, qual, lib_found, lib_top):
    """(realpath, def node, None) of the def `qual` in Lib's file `rel` (inside
    site-packages), or (None, None, why not)."""
    if not lib_found:
        return None, None, "Lib (%s) is not installed" % lib_top
    path = res.find_file(rel) if rel else None
    if path is None:
        return None, None, "%s not found under site-packages" % rel
    if res.tree(path) is None:
        return None, None, "cannot parse %s" % path
    node = def_node(res.tree(path), qual)
    if node is None:
        return None, None, "no def %s in %s" % (qual, rel)
    return _realpath(path), node, None


def _resolve_entry(res, fq, class_ctor, role="entry"):
    """Resolve a called path (api_c, or a consumer call c_P) into _TABLES under `role`; one
    not found statically is left for run time (`_PENDING`)."""
    found, why = res.resolve(fq)
    targets = []
    kind = None
    if found is not None:
        k, modname, path, node, qual, owner = found
        if k == "class":
            kind = "constructor"
            for meth in ("__new__", "__init__"):
                m = res.member(found, meth, 0)
                if m is not None and m[0] == "def":
                    targets.append((m[2], m[3], "%s.%s" % (m[1], m[4]), m[5]))
            if not targets:
                why = "class %s.%s defines no Python __init__ or __new__ (statically)" % (
                    modname, qual)
        elif k == "def":
            kind = "method" if "." in qual else "function"
            targets.append((path, node, "%s.%s" % (modname, qual), owner))
        else:
            why = "%s is a module" % fq
    if not targets:
        _PENDING.append((role, fq, why))
        _emit("resolve", {"role": role, "fn": fq, "found": False, "pending": True,
                          "reason": why + "; resolved at run time when first called"})
        return
    for path, node, target, owner in targets:
        real = _realpath(path)
        _code_for(real, code_keys(node)).roles.append(_Role(role, fq, owner))
        rec = {"role": role, "fn": fq, "found": True, "how": "static", "kind": kind,
               "file": real, "line": node.lineno, "target": target}
        if owner is not None:
            rec["owner"] = "%s.%s" % owner
        if class_ctor != (kind == "constructor"):
            rec["note"] = "class_ctor is %s but fq_call names a %s" % (
                "true" if class_ctor else "false", kind)
        _emit("resolve", rec)


def _dist_files(dist):
    """The realpaths of the distribution's own files from its RECORD (importlib.metadata,
    nothing imported), or None when it has none. A namespace folder (google/, azure/) is
    shared with other distributions, whose frames must not count as Lib's (#105 review)."""
    if not dist:
        return None
    try:
        from importlib import metadata
        d = metadata.distribution(dist)
        files = d.files
    except Exception:
        return None
    if not files:
        return None
    out = set()
    for f in files:
        s = str(f)
        if s.startswith("..") or s.split("/")[0].endswith((".dist-info", ".data")):
            continue
        out.add(_realpath(str(d.locate_file(f))))
    return frozenset(out) or None


def _lib_dirs(lib_top):
    """Whether Lib is installed (find_spec, nothing imported) and its source locations."""
    import importlib.util
    try:
        spec = importlib.util.find_spec(lib_top)
    except (ImportError, ValueError, AttributeError):
        spec = None
    if spec is None:
        return False, ()
    dirs = []
    for d in (spec.submodule_search_locations or ()):
        dirs.append(_realpath(d))
    if not dirs and spec.origin and os.path.isfile(spec.origin):
        dirs.append(_realpath(spec.origin))
    return True, tuple(dirs)


def _after_fork():
    global _PID, _LOCK
    _PID = os.getpid()
    _LOCK = _thread.RLock()
    _SEQ[0] = 0
    _emit("fork", {"ppid": os.getppid()})


def _count_name(k):
    """The `end` event's name of a line count: "role file:line", and for a sink outside the root
    cause " under_rc" or " off_rc" (its key has a fourth part, #207 review)."""
    name = "%s %s:%s" % k[:3]
    return name if len(k) == 3 else name + (" under_rc" if k[3] else " off_rc")


def _at_exit():
    cap = _CAPS["calls_per_function"]
    dropped = {"%s %s" % k: n - cap for k, n in _COUNTS.items() if n > cap}
    dropped.update((_count_name(k), n - cap) for k, n in _LINE_COUNTS.items() if n > cap)
    for p in list(_PENDING):             # the last resolve decides: none after these
        role, fq, why = p
        if callable(_object_at(fq)[0]):
            if p not in _PENDING_SEEN:
                _emit("resolve", {"role": role, "fn": fq, "found": False, "reason":
                                  "the object at %s was put there outside Lib's code: its calls "
                                  "were not traced" % fq})
        else:
            _emit("resolve", {"role": role, "fn": fq, "found": False, "pending": True,
                              "reason": why + "; not seen at run time"})
    del _PENDING[:]
    _emit("end", {"dropped": dropped})


def install(config_path=None):
    """Start the tracer in this interpreter (see the module docstring). False when it could not
    start; never raises."""
    global _FD, _PID, _LOCK, _REPR, _LIB_DIRS, _LIB_FILES, _TLS, _RET_OPS, _YIELD_OPS
    global _YIELD_FROM
    if _INSTALLED[0]:
        return True
    try:
        config_path = config_path or os.environ.get(ENV)
        if not config_path:
            return False
        with open(config_path) as fh:
            cfg = json.load(fh)
        out = cfg["out"]
    except Exception:
        return False
    _PID = os.getpid()
    _LOCK = _thread.RLock()
    try:
        _FD = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    except OSError:
        _FD = None
        return False
    try:
        caps = cfg.get("caps") or {}
        for k in DEFAULT_CAPS:
            if isinstance(caps.get(k), int) and caps[k] > 0:
                _CAPS[k] = caps[k]
        _REPR = _new_repr(_CAPS["repr_chars"])
        _OUT_DIR[0] = os.path.dirname(os.path.abspath(out))
        _CAPTURE[0] = bool(cfg.get("capture_args"))
        import threading
        _TLS = threading.local()
        lib_top = cfg.get("lib_top") or ""
        lib_found, _LIB_DIRS = _lib_dirs(lib_top) if lib_top else (False, ())
        dist_files = _dist_files(cfg.get("lib_dist")) if lib_found else None
        _LIB_FILES = dist_files or frozenset()
        backend = "monitoring" if sys.version_info >= (3, 12) else "settrace"
        _emit("start", {"py": "%d.%d.%d" % sys.version_info[:3], "lib_found": lib_found,
                        "backend": backend, "lib_dirs": list(_LIB_DIRS)})
        if lib_found:
            # Whose frames are Lib's (via_lib): its distribution's RECORD, else its top
            # package's folders (a namespace package then counts its siblings too).
            _emit("resolve", {"role": "lib", "fn": cfg.get("lib_dist") or lib_top,
                              "found": bool(dist_files),
                              **({"files": len(dist_files)} if dist_files else
                                 {"reason": "no RECORD for distribution %r: Lib's files are its top "
                                            "package's folders" % cfg.get("lib_dist")})})
        for p in cfg.get("delete_canary") or []:
            _DELETE.add(_realpath(p))
        for p in cfg.get("read_canary") or []:
            _CANARY["paths"][_realpath(p)] = p
            try:
                st = os.stat(p)
                _CANARY["ids"].add((st.st_dev, st.st_ino))
            except OSError:
                pass
        _resolve_config(cfg, lib_found)
        _hook_errors()
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=_after_fork)
        atexit.register(_at_exit)
        if backend == "monitoring" and not _start_monitoring():
            backend = "settrace"
            _emit("start", {"py": "%d.%d.%d" % sys.version_info[:3], "lib_found": lib_found,
                            "backend": backend, "lib_dirs": list(_LIB_DIRS),
                            "note": "no sys.monitoring tool id free"})
        if backend == "settrace":
            _RET_OPS, _YIELD_OPS, _YIELD_FROM = _opcodes()
            sys.settrace(_gtrace)
            threading.settrace(_gtrace)
            _trace_raw_threads()
        _BACKEND[0] = backend
        sys.addaudithook(_audit)
        _INSTALLED[0] = True
        return True
    except Exception as e:
        _emit("start", {"py": "%d.%d.%d" % sys.version_info[:3],
                        "error": "%s: %s" % (type(e).__name__, str(e)[:300])})
        return False


def main(argv=None):
    """`python tracer.py app.py ARG...` or `python tracer.py -m pkg.mod ARG...`: install the
    tracer, then run the app as __main__."""
    import runpy
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] == "-m" and len(argv) < 2):
        sys.stderr.write("usage: tracer.py APP.py [ARG...] | -m MODULE [ARG...]\n")
        return 2
    # Run as a script, this module is __main__: register it under its file name too, so that
    # `import tracer` in the app (or a runner hooking a framework's error handler) gets this
    # installed instance, not a second, idle copy.
    me = sys.modules.get(__name__)
    if me is not None:
        sys.modules.setdefault(os.path.splitext(os.path.basename(__file__))[0], me)
    install()
    if argv[0] == "-m":
        sys.argv = [argv[1]] + argv[2:]
        sys.path[0] = os.getcwd()
        runpy.run_module(argv[1], run_name="__main__", alter_sys=True)
    else:
        sys.argv = argv
        sys.path[0] = os.path.dirname(os.path.abspath(argv[0]))
        runpy.run_path(argv[0], run_name="__main__")
    return None


if __name__ == "__main__":
    sys.exit(main())
