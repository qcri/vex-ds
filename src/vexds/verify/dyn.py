"""V_dyn: exploitability by running the PoC in the sandbox under coverage instrumentation.

Split out of the former single verify.py; see vexds.verify for the full contract.
"""

from __future__ import annotations

import json
import re
import os
import secrets
import signal
import subprocess
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from vexds.spec.models import POC_ROLE_CLIENT, Seed, VDynSpec, poc_role, poc_time_limit
from vexds.sandbox import Sandbox, wait_for_port, wait_for_port_free
from vexds.verify.probes import (
    ROLE_DECIDES_AFFECTED,
    ROLE_DECIDES_BOTH,
    ROLE_DECIDES_NOT_AFFECTED,
    APP_AUDIT_FILE,
    POC_TRACE_FILE,
    Probe,
    ProbeContext,
    ProbeResult,
    poc_forbidden_ports,
    read_canary_paths,
    tcp_passive_opens,
    benign_probes_for,
    probes_for,
)

#: The liveness probe whose reading becomes `ProbeContext.app_ran` for follow-up probes.
RUNNABLE_PROBE = "runnable"

_SIGTERM_TRACE_GRACE_S = 15

#: How long a server gets after its PoC client returns, before V_dyn stops it. A
#: server never exits on its own, so waiting `v_dyn.timeout_seconds` for it only
#: idled the run; the client has its response by now, and the reach-trace is
#: written on SIGTERM. This assumes the effect has landed once the client has its
#: answer: true for every replayed sample, not for a handler that answers first
#: and does the work in a thread, or a client that gives up before a slow sink
#: finishes (a per-seed setting can come when a seed needs one; #93 review).
_HTTP_SETTLE_S = 2.0

#: How long V_dyn waits for an http app to bind its port is the seed's
#: `v_dyn.start_timeout_seconds` (default 8 s; a staged heavy app sets more). The wait
#: ends as soon as the app's process exits, so only a live app that never binds pays it.


# --------------------------------------------------------------------------
# V_dyn -- run-the-PoC trace witness
# --------------------------------------------------------------------------


@dataclass
class VDynResult:
    ok: bool
    location_reached: bool
    side_effect_observed: bool
    runnable: bool
    server_exit_code: int | None
    duration_s: float
    detail: str
    trace_file_path: str | None = None
    # measurement-only (library reachability diagnostic): whether coverage saw
    # ANY line execute in the CVE'd package's own source (excluding app.py), and
    # whether the package's real vulnerable function ran. Both default False and
    # are NOT part of the admission verdict; see VDynSpec.library_reach_*.
    library_file_reached: bool = False
    library_function_reached: bool = False
    #: One entry per probe that ran, in the order the registry resolved them
    #: (most decisive first). `side_effect_observed` above is the witness
    #: probe's reading, kept as a top-level field because the DB schema, the
    #: paper tables and every existing caller read it there.
    probes: list[ProbeResult] = field(default_factory=list)
    #: What the program reported in each run, for SYNTH's retry feedback (#80):
    #: `stderr` (the app's error output) and `answer` (what the PoC printed, which
    #: holds the app's response; a CLI app's own stdout), each its last
    #: OUTPUT_TAIL_LINES lines and OUTPUT_TAIL_CHARS characters, with the workdir
    #: and the run's nonce removed. Keys `benign_stderr` / `benign_answer` hold
    #: the benign run's. Never part of the verdict.
    app_output: dict = field(default_factory=dict)

    def probe(self, name: str) -> ProbeResult | None:
        for p in self.probes:
            if p.name == name:
                return p
        return None


def _probe_verdict(
    results: list[ProbeResult], *, expect_reached: bool
) -> tuple[bool, list[str]]:
    """The V_dyn verdict, from probe results alone.

    Exactly the pre-probe rule, restated over roles (see probes/base.py):

        affected:      every `decides_both` probe triggered, and every
                       `decides_affected` probe triggered.
        not_affected:  every `decides_not_affected` probe triggered, every
                       `decides_both` probe MEASURED, and NO `decides_both`
                       probe triggered.

    A witness that could not be read (the canary failed to bind, the watch
    directory was never created, `check()` raised) is not "no effect": an unmeasured
    probe is never triggered, so without the `measured` condition it would pass a
    not_affected mutant as clean (PR #33 review).

    `recorded` probes never enter either branch. Every role is one of the four
    (`ProbeResult` refuses any other), so no probe can fall out of both branches.
    Returns the verdict and the names of the probes that decided against it, so
    the detail string can say which property broke instead of just pass/fail.
    """
    def _by(role: str) -> list[ProbeResult]:
        return [r for r in results if r.role == role]

    if expect_reached:
        blocking = [
            r.name for r in _by(ROLE_DECIDES_BOTH) + _by(ROLE_DECIDES_AFFECTED)
            if not r.triggered
        ]
        return (not blocking), blocking
    dead = [r.name for r in _by(ROLE_DECIDES_NOT_AFFECTED) if not r.triggered]
    if dead:
        return False, dead
    blind = [r.name for r in _by(ROLE_DECIDES_BOTH) if not r.measured]
    if blind:
        return False, blind
    fired = [r.name for r in _by(ROLE_DECIDES_BOTH) if r.triggered]
    return (not fired), fired


def _check_all(probes: Iterable[Probe], ctx: ProbeContext) -> list[ProbeResult]:
    """Read every probe off `ctx`. A probe that cannot read its own channel is
    unmeasured, never a silent pass: `measured=False` forces `triggered=False`, so a
    witness that broke rejects an affected program rather than admitting it."""
    results: list[ProbeResult] = []
    for p in probes:
        try:
            results.append(p.check(ctx))
        except Exception as exc:
            results.append(
                ProbeResult(
                    name=p.name, family=p.family, role=p.role,
                    triggered=False, measured=False,
                    evidence={"error": f"{type(exc).__name__}: {exc}"[:200]},
                )
            )
    return results


def _app_ran(results: list[ProbeResult]) -> bool:
    """`VDynResult.runnable`: the PROGRAM ran, i.e. the `runnable` probe's reading.

    Not derived from the roles. `poc_delivered` and, for a feature-off mutant,
    `feature_off_reached` decide not_affected too, but they say whether the attack
    arrived, not whether the app ran: with them, a feature-off mutant whose attack
    missed the raise read as "did not run" (#77), and a started app with a PoC that
    delivered nothing made `blame()` throw a good app away (PR #33 review). The field
    is also recorded in sample.json and the database, where it has always meant "the
    app ran"."""
    return all(r.triggered for r in results if r.name == RUNNABLE_PROBE)


def _probe_summary(results: list[ProbeResult]) -> str:
    """`name=triggered(role)` for every probe, for the verdict detail."""
    return ", ".join(
        f"{r.name}={'?' if not r.measured else r.triggered}({r.role})"
        for r in results
    )


_COVERAGE_RUNNER = textwrap.dedent(
    """
    # Auto-generated wrapper: run app.py under coverage and emit a JSON map of
    # which (filename, funcname) pairs executed. We only need to know whether
    # the configured location was reached.
    import json, os, runpy, sys, ast, signal
    import coverage

    APP = os.environ["VEXDS_APP_PATH"]
    OUT = os.environ["VEXDS_TRACE_PATH"]
    LOCATION_FILE_SUB = os.environ["VEXDS_LOCATION_FILE_SUB"]
    LOCATION_FUNC = os.environ["VEXDS_LOCATION_FUNC"]
    # measurement-only (library reachability diagnostic): the CVE'd package's own
    # source-path substring + real vulnerable function name. Empty string => skip
    # that check (report False). These do NOT affect the admission verdict.
    LIBREACH_FILE_SUB = os.environ.get("VEXDS_LIBREACH_FILE_SUB", "")
    LIBREACH_FUNC = os.environ.get("VEXDS_LIBREACH_FUNC", "")
    _audit_fd = None
    _audit_n = [0]

    # Unhandled errors, for the `benign_handled` probe: an exception a request
    # handler raised (http.server reports it through socketserver's handle_error,
    # then carries on serving) or one that escaped the app's module. Type names
    # only, at most 20.
    _unhandled = []

    # The sink's arguments in the benign run (`benign_sink_args`, D5); set up
    # below, read by _emit (which the SIGTERM handler may call at any time).
    _SINK_QUALNAMES = frozenset(
        q for q in os.environ.get("VEXDS_SINK_QUALNAMES", "").split(",") if q)
    # fq_call's `Head.name`: an inherited method's code is named after the class
    # that defines it (`BaseLabeler.load` for snorkel's `LabelModel.load`), so a
    # call is also the sink when its code is `name` and `self` is a `Head`.
    _SINK_HEAD = os.environ.get("VEXDS_SINK_HEAD", "")
    _SINK_NAME = os.environ.get("VEXDS_SINK_NAME", "")
    _SINK_PKG = os.environ.get("VEXDS_SINK_PKG", "")
    # A transitive app's wrapper M when it is installed (handoff/2026-11-05-transitive-
    # m-as-dependency): the arguments of app.py's call into M are recorded too, as
    # VCCA rewrites that call. Empty for a direct seed.
    _WRAPPER_QUALNAMES = frozenset(
        q for q in os.environ.get("VEXDS_WRAPPER_QUALNAMES", "").split(",") if q)
    _WRAPPER_PKG = os.environ.get("VEXDS_WRAPPER_PKG", "")
    _sink_calls = []
    # The calls past the per-name cap: {qualname: [how many, when the last was]}, so
    # the VCCA check can tell a request-time call it never saw (#124 review).
    _sink_dropped = {}
    # The CVE'd library's import name, in the benign run: whether it is installed
    # in this image (`component_absent`, decisive for component_not_present).
    _COMPONENT = os.environ.get("VEXDS_COMPONENT", "")

    # Where each of those errors was raised: the innermost traceback frame's file
    # and line (the feature-off check accepts only errors raised at its raise
    # line; wiki/decisions/2026-10-21-feature-off-expected-error.md).
    _origins = []

    def _note_error(exc_type, tb=None):
        if len(_unhandled) < 500:
            _unhandled.append(getattr(exc_type, "__name__", str(exc_type)))
            origin = {"type": _unhandled[-1], "file": "", "line": 0}
            try:
                while tb is not None and tb.tb_next is not None:
                    tb = tb.tb_next
                if tb is not None:
                    origin["file"] = os.path.realpath(tb.tb_frame.f_code.co_filename)
                    origin["line"] = tb.tb_lineno
            except Exception:
                pass
            _origins.append(origin)

    # A crash in a thread the app started (a worker, a ThreadingHTTPServer handler
    # that bypasses handle_error) is the app failing too (#57 review, nit).
    import threading
    _thread_hook = threading.excepthook

    def _recording_thread_hook(args):
        if args.exc_type is not SystemExit:
            _note_error(args.exc_type, args.exc_traceback)
        return _thread_hook(args)

    threading.excepthook = _recording_thread_hook

    import socketserver
    _handle_error = socketserver.BaseServer.handle_error

    # The client hanging up is not the app failing (#42 review). But
    # http.client.RemoteDisconnected is a ConnectionResetError raised when the APP,
    # as a client, lost its upstream (an SSRF-style fetch): that one is the app's
    # error (#42 review, round 2).
    import http.client
    _CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)

    def _recording_handle_error(self, request, client_address):
        exc_type, _exc, exc_tb = sys.exc_info()
        gone = (isinstance(exc_type, type) and issubclass(exc_type, _CLIENT_GONE)
                and not issubclass(exc_type, http.client.RemoteDisconnected))
        if not gone:
            _note_error(exc_type, exc_tb)
        return _handle_error(self, request, client_address)

    socketserver.BaseServer.handle_error = _recording_handle_error

    # The status of every response the app sent (`benign_handled`, #49 point 1): an
    # app that catches its own error and answers it with a 500 never reaches
    # handle_error. http.server's send_error and werkzeug's dev server both go
    # through send_response. At most 500.
    import http.server
    _statuses = []
    _send_response = http.server.BaseHTTPRequestHandler.send_response

    def _recording_send_response(self, code, message=None):
        if len(_statuses) < 500:
            try:
                _statuses.append(int(code))
            except (TypeError, ValueError):
                pass
        return _send_response(self, code, message)

    http.server.BaseHTTPRequestHandler.send_response = _recording_send_response

    # Reconstruct sys.argv for the argv/file CLI transports. Absent env (the http
    # and stdin/env transports never set it) => leave sys.argv untouched, so
    # those paths stay byte-identical to before. run_name="__main__" below makes
    # the app see itself as the program, so argv[0] is its own path.
    _argv_json = os.environ.get("VEXDS_APP_ARGV")
    if _argv_json is not None:
        sys.argv = [APP, *json.loads(_argv_json)]

    # Force address reuse for every TCP server the app may spin up. Synthesized
    # apps that use a plain socketserver.TCPServer (allow_reuse_address=False)
    # otherwise leave the fixed verification port in TIME_WAIT, so the next
    # sequential verify's bind fails with EADDRINUSE and is misjudged
    # "did not run". http.server.HTTPServer already sets this True; we extend it
    # to the base class so the raw-TCPServer case is covered too. SO_REUSEADDR
    # still refuses to bind over an actively *listening* socket, so a genuine
    # concurrent-listener collision is not masked.
    import socketserver
    socketserver.TCPServer.allow_reuse_address = True

    # branch=True records ARCS, among them the jump into each function a call
    # makes: (-<first line>, <first body line>). Importing a module records only
    # the module's own entry, so a function counts as reached only when it was
    # called, also when its body sits on its `def` line (#42 review, round 2).
    cov = coverage.Coverage(branch=True, include=["*"], data_file=None)

    def _func_executed_in(fname, funcname, data):
        # True iff a def/async-def named `funcname` in `fname` was ENTERED: the
        # arc data has a jump into its code object, (-first, line) with `first` its
        # first line (the first decorator's, or the `def`'s) and `line` inside it.
        # Line coverage could not tell a call from an import when the body is on
        # the `def` line, nor a `main` that never ran from a module that exited at
        # top level (#42 review, round 2). A function whose first line is line 1
        # shares (-1, ...) with the module's own entry, which jumps to the module's
        # first statement: that one target is not counted (a one-line function on
        # line 1 then never reads as reached; that can only reject, never admit).
        try:
            with open(fname) as fh:
                src = fh.read()
        except OSError:
            return False
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return False
        try:
            entries = [(-a, b) for a, b in (data.arcs(fname) or []) if a < 0]
        except Exception:
            return False
        module_first = _first_line(tree.body[0]) if tree.body else None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == funcname:
                if _entered(node, entries, module_first):
                    return True
        return False

    def _first_line(n):
        return min([n.lineno] + [d.lineno for d in getattr(n, "decorator_list", [])])

    def _entered(node, entries, module_first):
        # The arc data `entries` ((first, line) for each jump into a code object) has
        # a jump into this def: `first` its first line, `line` inside it.
        first = _first_line(node)
        hi = getattr(node, "end_lineno", node.lineno)
        for f, ln in entries:
            if f != first or not node.lineno <= ln <= hi:
                continue
            if first == 1 and ln == module_first:
                continue            # the module's own entry, not a call
            return True
        return False

    def _def_node(tree, qual):
        # The def a qualname names, walked one exact name at a time through the
        # module's classes and defs: `FullConstructor.construct_python_object` is
        # that class's method of exactly that name, never `..._object_new`, and
        # never a same-named function elsewhere in the file. None when absent.
        body, node = tree.body, None
        for part in qual.split("."):
            node = next((n for n in body if isinstance(n, (ast.ClassDef, ast.FunctionDef,
                         ast.AsyncFunctionDef)) and n.name == part), None)
            if node is None:
                return None
            body = node.body
        return node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None

    def _in_installed_dir(p):
        p = p.replace(os.sep, "/")
        return "/site-packages" in p or "/dist-packages" in p

    def _callee(func):
        # The dotted text of a call's func expression (`jinja2.Template`,
        # `urllib.request.urlopen`, `self.loader.load`); None for any other shape
        # (a call on a call's result, a subscript).
        parts = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return None
        parts.append(func.id)
        return ".".join(reversed(parts))

    def _harmful_sites(node, names):
        # The calls inside the def `node` whose callee's dotted text is one of
        # `names`, each with the innermost lambda or def nested in `node` whose body
        # holds it (None when it is `node`'s own code). A lambda's line runs when the
        # lambda is made, not only when it is called (fsspec's `_process_templates`
        # makes `lambda temp=v, **kw: jinja2.Template(temp).render(**kw)`), so a call
        # in a nested body counts only once that body is entered. Defaults and
        # decorators run in the enclosing code.
        scopes = (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)
        out = []

        def walk(n, scope):
            for field, value in ast.iter_fields(n):
                inner = n if field == "body" and n is not node and isinstance(n, scopes) else scope
                for c in (value if isinstance(value, list) else [value]):
                    if not isinstance(c, ast.AST):
                        continue
                    if isinstance(c, ast.Call) and _callee(c.func) in names:
                        out.append((c, inner))
                    walk(c, inner)
        walk(node, None)
        return sorted(out, key=lambda cs: (cs[0].lineno, cs[0].col_offset))

    def _vulnerable_reached(data):
        # The seed's `vulnerable_functions` (VEXDS_VULN_FUNCS: [{file, function}], the
        # file inside site-packages, the function's qualname there) that were ENTERED
        # in this run, by the same arc test as `_func_executed_in` (#136, P5: a VCCA
        # mutant's harmless run must reach one). Looked up in the installed library
        # only (a sys.path entry under site-packages or dist-packages), so a
        # transitive app's wrapper M staged beside app.py never stands in for L.
        # (found, reached, calls) with found/reached as "file:function"; found =
        # those whose def exists.
        # With VEXDS_HARMFUL_CALLS (the seed's `harmful_calls`, a JSON list of call
        # names; #143 review, 2026-11-19), also the harmful call sites: inside each
        # found def, every ast.Call whose callee's dotted text EQUALS one of the names
        # (exact, not a suffix), as "file:line name", and those whose lines ran (any
        # line of the call's own span in coverage's line data). `calls` is then
        # {"found": {function: [site]}, "reached": {function: [site]}}, else None.
        try:
            defs = json.loads(os.environ.get("VEXDS_VULN_FUNCS") or "[]")
        except Exception:
            return [], [], None
        try:
            names = (set(json.loads(os.environ["VEXDS_HARMFUL_CALLS"]))
                     if os.environ.get("VEXDS_HARMFUL_CALLS") else None)
        except Exception:
            names = None
        calls = {"found": {}, "reached": {}} if names is not None else None
        measured = {}
        for fname in data.measured_files():
            measured.setdefault(os.path.realpath(fname), fname)
        found, reached = [], []
        for d in defs:
            rel, qual = d.get("file", ""), d.get("function", "")
            path = next((os.path.join(p, rel) for p in sys.path
                         if p and _in_installed_dir(p) and os.path.isfile(os.path.join(p, rel))),
                        None)
            if not path or not qual:
                continue
            try:
                with open(path) as fh:
                    tree = ast.parse(fh.read())
            except (OSError, SyntaxError, ValueError):
                continue
            node = _def_node(tree, qual)
            if node is None:
                continue
            name = rel + ":" + qual
            found.append(name)
            sites = []
            if names is not None:
                sites = _harmful_sites(node, names)
                calls["found"][name] = ["%s:%d %s" % (rel, c.lineno, _callee(c.func))
                                        for c, _ in sites]
            fname = measured.get(os.path.realpath(path))
            if fname is None:
                continue                    # no line of the file ran
            try:
                entries = [(-a, b) for a, b in (data.arcs(fname) or []) if a < 0]
            except Exception:
                continue
            module_first = _first_line(tree.body[0]) if tree.body else None
            if _entered(node, entries, module_first):
                reached.append(name)
            if sites:
                try:
                    ran = set(data.lines(fname) or [])
                except Exception:
                    ran = set()
                # A site ran when a line of the call's own span did (the call starts
                # on its first line; a statement before it on that line is the
                # line-level limit), inside an entered nested body if it has one.
                hit = ["%s:%d %s" % (rel, c.lineno, _callee(c.func)) for c, scope in sites
                       if any(ln in ran for ln in range(c.lineno, (c.end_lineno or c.lineno) + 1))
                       and (scope is None or _entered(scope, entries, module_first))]
                if hit:
                    calls["reached"][name] = hit
        return found, reached, calls

    def _is_library_file(fname, sub):
        # Does `fname` belong to the CVE'd library L (identified by `sub`)?
        # ANCHORED to a package boundary inside an installed-dependency dir, NOT a
        # bare substring: `"yaml" in fname` also matched "pyyaml", "ruamel/yaml",
        # and a local "myyaml.py", inflating library reach. Require BOTH (1) the
        # declared substring (so subpath specs like "yaml/__init__.py" still pin
        # the file) AND (2) that it live under `.../site-packages/<pkg>/` (or
        # dist-packages), where <pkg> is sub's top-level segment. The staged
        # wrapper M is a LOCAL package under the app workdir, not in
        # site-packages, so it can no longer stand in for L.
        norm = fname.replace(os.sep, "/")
        want = sub.replace(os.sep, "/")
        if want not in norm:
            return False
        pkg = want.split("/")[0]
        if not pkg:
            return False
        for root in ("/site-packages/", "/dist-packages/"):
            if (root + pkg + "/") in norm or (root + pkg + ".py") in norm:
                return True
        return False

    # Emit the trace. CRITICAL: a synthesized app that calls serve_forever()
    # never returns, so it is killed by V_dyn's teardown -- if we only wrote the
    # trace after runpy() returns, a server app's coverage (esp. library-reach)
    # would NEVER be recorded and the library_reach probe would false-reject a
    # genuinely faithful sample. So we also emit from a SIGTERM handler (V_dyn
    # sends SIGTERM first, with a grace period, before SIGKILL). _emit is
    # idempotent so the finally + the signal path can't double-write.
    _emitted = [False]
    # CLI liveness: did the app's module body run to completion (returned, or
    # exited via sys.exit)? Set right around runpy below. Combined with "the
    # location function executed" it is the transport-agnostic app_started
    # signal (see _emit): a program that dies during import/top-level (syntax
    # error, failed import, top-level raise) sets neither and is non-runnable;
    # a program whose main runs -- even if the exploit then crashes the
    # interpreter mid-call -- has executed the location function and stays
    # runnable, so exit code is never conflated with "did not run".
    _completed = [False]

    def _emit():
        if _emitted[0]:
            return
        _emitted[0] = True
        if _audit_fd is not None:
            try:
                os.write(_audit_fd, (json.dumps({"finished": True, "n": _audit_n[0]})
                                     + chr(10)).encode("utf-8"))
            except Exception:
                pass
        try:
            cov.stop()
        except Exception:
            pass
        try:
            data = cov.get_data()
        except Exception:
            return
        try:
            app_real = os.path.realpath(APP)
        except OSError:
            app_real = APP
        reached = False
        for fname in data.measured_files():
            if LOCATION_FILE_SUB not in fname:
                continue
            if _func_executed_in(fname, LOCATION_FUNC, data):
                reached = True
                break
        # CLI liveness breadcrumb (see _completed above). The app "started" if it
        # ran its module body to completion OR its location function executed --
        # i.e. it got past import and into its own logic. A crash during
        # import/top-level satisfies neither, so a broken mutant is non-runnable;
        # an app whose main ran (even one the exploit later crashes) satisfies the
        # second disjunct and stays runnable regardless of exit code.
        app_started = bool(_completed[0] or reached)
        # library reachability (gates the affected verdict unless the probe
        # catalogue excepts the seed): did the CVE'd library's own vulnerable function
        # actually execute, vs. the app re-implementing the sink locally?
        library_file_reached = False
        library_function_reached = False
        library_files_covered = []
        if LIBREACH_FILE_SUB:
            for fname in data.measured_files():
                if not _is_library_file(fname, LIBREACH_FILE_SUB):
                    continue
                if os.path.realpath(fname) == app_real:
                    continue  # never count the app's own file as the library
                executed = set(data.lines(fname) or [])
                if not executed:
                    continue
                library_file_reached = True
                library_files_covered.append(fname)
                if LIBREACH_FUNC and _func_executed_in(fname, LIBREACH_FUNC, data):
                    library_function_reached = True
        off_found, off_reached = _feature_off(data, app_real)
        vuln = _vulnerable_reached(data) if os.environ.get("VEXDS_VULN_FUNCS") else None
        try:
            with open(OUT, "w") as fh:
                json.dump({
                    "location_reached": bool(reached),
                    "app_started": bool(app_started),
                    "library_file_reached": bool(library_file_reached),
                    "library_function_reached": bool(library_function_reached),
                    "library_files_covered": library_files_covered,
                    "unhandled_errors": list(_unhandled),
                    "unhandled_origins": list(_origins),
                    "response_statuses": list(_statuses),
                    "feature_off_found": off_found,
                    "feature_off_reached": off_reached,
                    "feature_off_doorless": _feature_off_doorless(),
                    **({"sink_calls": list(_sink_calls),
                        "sink_calls_dropped": {q: {"n": d[0], "last_t": d[1]}
                                               for q, d in _sink_dropped.items()}}
                       if _SINK_QUALNAMES else {}),
                    **({"component_installed": _installed(_COMPONENT)} if _COMPONENT else {}),
                    **({"vulnerable_functions_found": vuln[0],
                        "vulnerable_functions_reached": vuln[1]} if vuln is not None else {}),
                    **({"harmful_calls_found": vuln[2]["found"],
                        "harmful_calls_reached": vuln[2]["reached"]}
                       if vuln is not None and vuln[2] is not None else {}),
                }, fh)
        except Exception:
            pass

    def _feature_off_lines(src):
        # The feature-off raises in an app (wiki/decisions/2026-10-21-feature-off-
        # expected-error.md): the single statement of the `else:` of an
        # `if False:` (dead guard) or an `if <name> is not None:` (CNP guard),
        # exactly `raise NotImplementedError("feature disabled")`. The same rule as
        # vexds.verify.feature_off.raise_lines, kept self-contained (no vexds here).
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return []

        def guard(t):
            if isinstance(t, ast.Constant) and t.value is False:
                return True
            return (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name)
                    and len(t.ops) == 1 and isinstance(t.ops[0], ast.IsNot)
                    and isinstance(t.comparators[0], ast.Constant)
                    and t.comparators[0].value is None)

        # Also the raise of any `except ImportError:` whose only statement it is: a
        # transitive CNP app's call to M, which may import L only when called (in a
        # guard's body), or CNP's call-only guard when M imports without L (#109).
        lines = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.If) and guard(n.test):
                if len(n.orelse) == 1 and _is_off_raise(n.orelse[0]):
                    lines.add(n.orelse[0].lineno)
            elif isinstance(n, ast.Try):
                lines.update(h.body[0].lineno for h in n.handlers
                             if isinstance(h.type, ast.Name) and h.type.id == "ImportError"
                             and len(h.body) == 1 and _is_off_raise(h.body[0]))
        return sorted(lines)

    def _is_off_raise(st):
        # Exactly `raise NotImplementedError("feature disabled")`
        # (vexds.verify.feature_off.is_feature_off_raise).
        if not isinstance(st, ast.Raise) or st.cause is not None:
            return False
        c = st.exc
        return (isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                and c.func.id == "NotImplementedError" and not c.keywords
                and len(c.args) == 1 and isinstance(c.args[0], ast.Constant)
                and c.args[0].value == "feature disabled")

    def _feature_off_library(defs):
        # VCNP's dummies (wiki/concepts/mutation-vcnp.md): each entry of
        # VEXDS_FEATURE_OFF_DEFS names a library file (path inside site-packages)
        # and the function whose whole body is the feature-off raise. Named, not
        # searched for: a body that only raises NotImplementedError is common in
        # real libraries. [(realpath, line)] of each raise found.
        out = []
        for d in defs:
            rel, qual = d.get("file", ""), d.get("function", "")
            path = next((os.path.join(p, rel) for p in sys.path
                         if p and os.path.isfile(os.path.join(p, rel))), None)
            if not path or not qual:
                continue
            try:
                with open(path) as fh:
                    tree = ast.parse(fh.read())
            except (OSError, SyntaxError):
                continue
            body, node = tree.body, None
            for part in qual.split("."):
                node = next((n for n in body if isinstance(n, (ast.ClassDef, ast.FunctionDef,
                             ast.AsyncFunctionDef)) and n.name == part), None)
                if node is None:
                    break
                body = node.body
            if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and len(node.body) == 1):
                st = node.body[0]
                if _is_off_raise(st):
                    out.append((os.path.realpath(path), st.lineno))
        return out

    def _feature_off(data, app_real):
        # ([found], [reached]) as "file:line": the feature-off raise lines, in the
        # app, in the program's other files VEXDS_FEATURE_OFF_FILES names (a
        # transitive seed's wrapper M, where its mutations put the guard), and in
        # the library functions VEXDS_FEATURE_OFF_DEFS names, and which of them ran
        # in this run. Both empty when there is none.
        places = []
        files = [app_real]
        try:
            for rel in json.loads(os.environ.get("VEXDS_FEATURE_OFF_FILES") or "[]"):
                files.append(os.path.realpath(os.path.join(os.path.dirname(APP), rel)))
        except Exception:
            pass
        for path in dict.fromkeys(files):
            try:
                with open(path) as fh:
                    places += [(path, n) for n in _feature_off_lines(fh.read())]
            except OSError:
                pass
        try:
            places += _feature_off_library(json.loads(os.environ.get("VEXDS_FEATURE_OFF_DEFS") or "[]"))
        except Exception:
            pass
        executed = {}
        for fname in data.measured_files():
            executed[os.path.realpath(fname)] = set(data.lines(fname) or [])
        found = [f + ":" + str(n) for f, n in places]
        reached = [f + ":" + str(n) for f, n in places if n in executed.get(f, set())]
        return found, reached

    def _feature_off_doorless():
        # VCNP whose dummies all lie deeper than the call the app makes (none is
        # fq_call's own def, e.g. pyyaml's FullConstructor.construct_python_object_new):
        # a harmless request need not reach them (`feature_off_handled`).
        try:
            defs = json.loads(os.environ.get("VEXDS_FEATURE_OFF_DEFS") or "[]")
        except Exception:
            return False
        return bool(defs) and not any(d.get("door") for d in defs)

    def _installed(name):
        try:
            import importlib.util
            return importlib.util.find_spec(name) is not None
        except Exception:
            return False

    def _on_sigterm(signum, frame):
        _emit()
        os._exit(0)

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except Exception:
        pass

    # App audit: DIAGNOSTICS (the app_audit probe is recorded-only), with one
    # exception: an `open` of a file_read witness's file decides that witness
    # (file_read_canary, #98). Python's audit hook records when the APP spawns a
    # process, execs, unpickles or opens a network connection -- the evidence that
    # explains WHY an exploit did or did not fire. Installed here, after coverage and this
    # runner's own imports, so only the app and its libraries are watched. Each
    # event is written the moment it happens (os.write raises no audit event), so
    # a server killed on its timeout still leaves its record. The hook can never
    # raise: an exception in an audit hook would abort the audited operation.
    _audit_path = os.environ.get("VEXDS_APP_AUDIT_PATH", "")
    if _audit_path:
        try:
            _audit_fd = os.open(_audit_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.write(_audit_fd, b'{"started": true}' + chr(10).encode())
        except OSError:
            _audit_fd = None
    if _audit_fd is not None:
        _AUDITED = frozenset([
            "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
            "os.fork", "os.forkpty", "pickle.find_class", "socket.connect",
        ])
        _audit_busy = [False]
        # The seed library's own package dirs. An event raised while one of its
        # frames is on the stack is marked `via_lib`: code run from INSIDE the
        # vulnerable library (pyarrow unpickling a schema), not a helper process the
        # app starts on its own (dtale's lscpu). The PoC's allowed native loads need
        # such an event (decision 2026-11-05-poc-native-lib).
        # The distribution's own files, from its RECORD, not its top-level folders: a
        # namespace folder (google/, azure/) is shared with other distributions, whose
        # frames must not count as the seed library's (#105 review).
        _seed_files = set()
        _seed_dist = os.environ.get("VEXDS_APP_SEED_DIST", "")
        if _seed_dist:
            try:
                from importlib import metadata as _md
                _d = _md.distribution(_seed_dist)
                for _f in (_d.files or ()):
                    _s = str(_f)
                    if _s.startswith("..") or _s.split("/")[0].endswith((".dist-info", ".data")):
                        continue
                    _seed_files.add(os.path.realpath(str(_d.locate_file(_f))))
            except Exception:
                _seed_files = set()
        _via_n = [0]

        def _in_seed_lib(f):
            while f is not None:
                fn = f.f_code.co_filename
                if fn and os.path.realpath(fn) in _seed_files:
                    return True
                f = f.f_back
            return False

        def _via_lib():
            try:
                f = sys._getframe(2)
            except ValueError:
                f = None
            if f is not None:
                return _in_seed_lib(f)
            # No Python frame at all: a native thread calling back into Python. pyarrow
            # unpickles an extension type in one of Arrow's C++ pool threads (openml.org,
            # evidently, 2026-11-05: the exploit's events were counted but never written).
            # It is the library's doing when another thread is inside the library's
            # Python code right now (the request thread, in read_table).
            import threading as _th
            me = _th.get_ident()
            return any(_in_seed_lib(fr) for tid, fr in sys._current_frames().items() if tid != me)

        # The file a `file_read` witness watches (#98): an `open` of it for reading is
        # written and marked `via_lib` like the events above, and the probe fires only on
        # a `via_lib` one. A candidate is matched by identity (device and inode, one
        # stat), so a relative name after a chdir, a symlink or a hard link counts as
        # well as a traversal. A write-only open is not a read. Opens from inside the
        # library get their own cap, so the app's own opens cannot crowd them out. The
        # header line says how many seed-library files frames are matched against (none
        # on a CNP mutant, whose library is uninstalled).
        _read_canary = {}
        _read_ids = set()
        for _p in os.environ.get("VEXDS_APP_READ_CANARY", "").split(","):
            if _p.strip():
                _read_canary[os.path.realpath(_p.strip())] = _p.strip()
                try:
                    _st = os.stat(_p.strip())
                    _read_ids.add((_st.st_dev, _st.st_ino))
                except OSError:
                    pass
                os.write(_audit_fd, (json.dumps({"read_canary": _p.strip(),
                                                 "seed_files": len(_seed_files)})
                                     + chr(10)).encode())
        _read_n = {True: 0, False: 0}

        def _opens_for_reading(mode, flags):
            if isinstance(mode, str) and mode:
                return "r" in mode or "+" in mode
            if isinstance(flags, int):
                return (flags & os.O_ACCMODE) in (os.O_RDONLY, os.O_RDWR)
            return True

        def _is_read_canary(path):
            if _read_ids:
                try:
                    st = os.stat(path)
                except (OSError, ValueError):
                    return False
                return (st.st_dev, st.st_ino) in _read_ids
            return os.path.realpath(path) in _read_canary

        def _read_canary_open(args):
            try:
                path = args[0] if args else None
                if isinstance(path, bytes):
                    path = os.fsdecode(path)
                if not isinstance(path, (str, os.PathLike)):
                    return
                path = os.fspath(path)
                mode = args[1] if len(args) > 1 else None
                flags = args[2] if len(args) > 2 else None
                if not _opens_for_reading(mode, flags) or not _is_read_canary(path):
                    return
                try:
                    via = bool(_seed_files) and _via_lib()
                except Exception:
                    via = False
                if _read_n[via] >= 5:
                    return
                _read_n[via] += 1
                rec = {"event": "open", "target": path[:200], "read_canary_hit": True}
                if via:
                    rec["via_lib"] = True
                os.write(_audit_fd, (json.dumps(rec) + chr(10)).encode("utf-8", "replace"))
            except Exception:
                pass

        def _audit_hook(event, args):
            if event == "open" and _read_canary and not _audit_busy[0]:
                _audit_busy[0] = True
                try:
                    _read_canary_open(args)
                finally:
                    _audit_busy[0] = False
                return
            if event not in _AUDITED or _audit_busy[0]:
                return
            _audit_busy[0] = True
            try:
                _audit_n[0] += 1
                try:
                    via = bool(_seed_files) and event != "socket.connect" and _via_lib()
                except Exception:
                    # An attribution failure must not drop the event: it is written, not
                    # marked (a dropped event once hid an exploit's unpickle).
                    via = False
                if via:
                    _via_n[0] += 1
                # Events from inside the library get their own cap, so a chatty app
                # cannot push the exploit's own event out of the record.
                if _audit_n[0] <= 50 or (via and _via_n[0] <= 20):
                    if event == "pickle.find_class":
                        target = "%s.%s" % (args[0], args[1])
                    elif event == "socket.connect":
                        target = str(args[1])
                    elif event == "subprocess.Popen" and len(args) > 1:
                        target = repr(args[1])
                    else:
                        target = str(args[0]) if args else ""
                    rec = {"event": event, "target": target[:200]}
                    if via:
                        rec["via_lib"] = True
                    os.write(_audit_fd, (json.dumps(rec) + chr(10)).encode("utf-8", "replace"))
            except Exception:
                pass
            finally:
                _audit_busy[0] = False

        sys.addaudithook(_audit_hook)

    # The sink's arguments, for the `benign_sink_args` probe (D5): the value the
    # parent's HARMLESS request delivered to the vulnerable call, which the VCCA
    # constant and the IMAE allowlist are built from. Set only for the benign
    # run. A profile hook (independent of coverage's trace hook) records the first
    # calls of a function whose qualified name is the sink's and whose file is the
    # library's own: each parameter's repr (capped) and whether it is a plain
    # literal. A profile hook costs about 2x while active, so it is switched on only
    # once the library's top package has FINISHED importing: heavy imports (torch
    # under monai) run without it and the app still binds its port in time.
    if _SINK_QUALNAMES and _SINK_PKG:
        import threading
        # Per thread: the hook skips its own nested calls (repr, a URL's download),
        # not a sink call another thread makes meanwhile, which would go unrecorded.
        _sink_busy = threading.local()

        def _literal(v):
            try:
                return ast.literal_eval(repr(v)) == v
            except Exception:
                return False

        def _sink_profile(frame, event, arg):
            if event != "call" or getattr(_sink_busy, "busy", False):
                return
            code = frame.f_code
            qualname = getattr(code, "co_qualname", code.co_name)
            wrapper = (qualname in _WRAPPER_QUALNAMES
                       and _is_library_file(code.co_filename, _WRAPPER_PKG))
            inherited = (not wrapper and qualname not in _SINK_QUALNAMES and _SINK_HEAD
                         and code.co_name in (_SINK_NAME, "__init__"))
            if qualname not in _SINK_QUALNAMES and not inherited and not wrapper:
                return
            # The cheap file test first: every `__init__` in the process gets here.
            if not wrapper and not _is_library_file(code.co_filename, _SINK_PKG):
                return
            if inherited:
                # The method, or the constructor (banks' Prompt.__init__ is
                # BasePrompt.__init__), defined in a base class of Head.
                if not _is_head(frame):
                    return
                qualname = _SINK_HEAD + "." + code.co_name
            # The first 50 calls of each name: a sink called on every request must not
            # crowd out its constructor (banks recorded Prompt.text 3 times). The calls
            # past the cap are counted with the time of the last, so a request-time
            # call left unrecorded makes the VCCA check unmeasured (#124 review).
            if sum(c["qualname"] == qualname for c in _sink_calls) >= 50:
                import time as _time
                d = _sink_dropped.setdefault(qualname, [0, 0.0])
                d[0] += 1
                d[1] = _time.monotonic()
                return
            _sink_busy.busy = True     # repr() below may call Python code
            try:
                n = code.co_argcount + code.co_kwonlyargcount
                n += bool(code.co_flags & 0x04) + bool(code.co_flags & 0x08)   # *args, **kwargs
                args = []
                for name in code.co_varnames[:n]:
                    if name in ("self", "cls"):
                        continue
                    v = frame.f_locals.get(name)
                    r = repr(v)
                    # The repr is cut for display; the VCCA check compares the hash
                    # of all of it (two payloads may share their first 2000 chars).
                    import hashlib as _hashlib
                    rec = {"name": name, "repr": r[:2000],
                           "sha256": _hashlib.sha256(r.encode("utf-8", "surrogatepass")).hexdigest(),
                           "literal": len(r) <= 2000 and _literal(v)}
                    f = _sink_file(v)
                    if f:
                        rec["file"] = f
                    elif isinstance(v, dict):
                        ef = _sink_entry_files(v)
                        if ef:
                            rec["entry_files"] = ef
                    args.append(rec)
                # When (CLOCK_MONOTONIC, shared with V_dyn in the container): the VCCA
                # check leaves out the calls made before the request (#109 review).
                import time as _time
                _sink_calls.append({"qualname": qualname, "args": args, "t": _time.monotonic()})
            except Exception:
                pass
            finally:
                _sink_busy.busy = False

        def _is_head(frame):
            # `self` (or `cls`) is an instance (a subclass) of a class named Head.
            try:
                obj = frame.f_locals.get("self", frame.f_locals.get("cls"))
                cls = obj if isinstance(obj, type) else type(obj)
                return any(c.__name__ == _SINK_HEAD for c in cls.__mro__)
            except Exception:
                return False

        def _sink_file(v):
            # D6: an argument that is the path of an existing file. Its bytes are
            # copied beside the trace under a name made from their hash (so a
            # later run never overwrites them); the trace records the name, size
            # and hash, never the bytes. Files over 1 MiB are noted, not copied.
            try:
                if _SINK_FETCH_URLS and isinstance(v, str) and _loopback_url(v):
                    return _sink_url(v)
                if not isinstance(v, (str, bytes, os.PathLike)) or not os.path.isfile(v):
                    return None
                size = os.path.getsize(v)
                if size > 1048576:
                    return {"size": size, "too_big": True}
                with open(v, "rb") as fh:
                    data = fh.read()
                return _save_sink_bytes(data, os.path.splitext(os.fsdecode(v))[1][:10])
            except Exception:
                return None

        def _save_sink_bytes(data, ext):
            # The D6 copy: beside the trace, named from the bytes' hash.
            import hashlib
            digest = hashlib.sha256(data).hexdigest()
            saved = "_vexds_sink_" + digest[:16] + ext
            with open(os.path.join(os.path.dirname(OUT), saved), "wb") as out:
                out.write(data)
            return {"saved_as": saved, "size": len(data), "sha256": digest, "ext": ext}

        # P8 (#126 item 7): an http(s) URL on this machine (127.0.0.0/8, localhost,
        # ::1) is a file the PoC serves itself, and it serves the attack's bytes
        # at the same URL, so the URL is no constant. The benign run downloads it
        # once, when the sink is CALLED (the sink is about to read it, so the
        # PoC's server is up; it may stop right after the app answers), and saves
        # the bytes like a D6 file, which a VCCA mutant ships in the URL's place.
        _SINK_FETCH_URLS = os.environ.get("VEXDS_SINK_FETCH_URLS") == "1"
        _url_files = {}

        def _loopback_url(v):
            import urllib.parse, ipaddress
            try:
                u = urllib.parse.urlsplit(v)
                host = (u.hostname or "").rstrip(".").lower()
                if u.scheme.lower() not in ("http", "https") or not host:
                    return False
                return host == "localhost" or ipaddress.ip_address(host).is_loopback
            except ValueError:
                return False

        def _sink_url(url):
            if url in _url_files:
                return _url_files[url]
            import urllib.request, urllib.parse
            ext = os.path.splitext(urllib.parse.urlsplit(url).path)[1][:10]
            rec = {"url": True, "source_url": url[:2000]}
            try:
                # Straight to the address: a proxy from the environment would not
                # reach this machine's loopback.
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(url, timeout=5) as resp:
                    data = resp.read(1048577)
                if len(data) > 1048576:
                    rec.update(size=len(data), too_big=True)
                else:
                    rec.update(_save_sink_bytes(data, ext))
            except Exception as e:
                rec["fetch_failed"] = type(e).__name__
            _url_files[url] = rec
            return rec

        def _sink_entry_files(d):
            # A `**kwargs` dict (fsspec's `filesystem(protocol, **storage_options)`
            # takes `fo` there): its string-keyed entries that are files or
            # loopback URLs, by key, for VCCA's `**` entries.
            out = {}
            for k, x in list(d.items())[:50]:
                if isinstance(k, str):
                    f = _sink_file(x)
                    if f:
                        out[k] = f
            return out

        def _arm_sink_profile():
            sys.setprofile(_sink_profile)
            threading.setprofile(_sink_profile)

        class _SinkImportWatch:
            # Arms the profile hook when the library's top package (or the wrapper
            # M's, which may import L only inside the wrapper: snorkel) finishes
            # importing, in whichever thread imports it (the app may import it
            # lazily, inside a request handler).
            def find_spec(self, name, path=None, target=None):
                if name not in (_SINK_PKG, _WRAPPER_PKG):
                    return None
                for finder in sys.meta_path:
                    if finder is self or not hasattr(finder, "find_spec"):
                        continue
                    spec = finder.find_spec(name, path, target)
                    if spec is not None:
                        break
                else:
                    return None
                exec_module = getattr(spec.loader, "exec_module", None)
                if exec_module is None:
                    return spec

                def _exec_then_arm(module):
                    try:
                        exec_module(module)
                    finally:
                        _arm_sink_profile()
                spec.loader.exec_module = _exec_then_arm
                return spec

        if _SINK_PKG in sys.modules or (_WRAPPER_PKG and _WRAPPER_PKG in sys.modules):
            _arm_sink_profile()
        else:
            sys.meta_path.insert(0, _SinkImportWatch())

    cov.start()
    try:
        runpy.run_path(APP, run_name="__main__")
        _completed[0] = True
    except SystemExit as _e:
        # Only a CLEAN exit (code 0/None) counts as "the app completed its run".
        # A NONZERO exit after import -- e.g. a not_affected mutant whose mutation
        # breaks argparse so it dies via sys.exit(2) before reaching any app
        # logic -- is a startup/usage failure, NOT a completed run, and must not
        # be mistaken for runnable. This gates only the "ran to completion"
        # breadcrumb; app_started ALSO becomes True if the location function
        # executed (see _emit), so an app that reached its own logic and then
        # exits nonzero still counts as runnable via that disjunct. The exit code
        # only decides runnability when NO app line ran (the broken-mutant case).
        _completed[0] = (_e.code in (0, None))
    except BaseException as _e:
        _note_error(type(_e), _e.__traceback__)
        raise
    finally:
        _emit()
    """
).strip()


def sink_capture_env(seed: Seed) -> dict[str, str]:
    """What the runner needs to recognise the sink (`fq_call`, `Head.name`): the
    library's top package, and the qualified names the call can land on: the
    function `name`, the method `Head.name`, or the class `name`'s constructor;
    plus `Head`'s constructor, where a fluent `Prompt(body).text()` takes the
    input (VCCA replaces the constructor's arguments there)."""
    loc = seed.cve.location
    head, _, name = loc.fq_call.rpartition(".")
    quals = ([name, f"{head}.{name}", f"{name}.__init__", f"{head}.__init__"] if head
             else [name, f"{name}.__init__"])
    env = {"VEXDS_SINK_PKG": loc.module.split(".")[0], "VEXDS_SINK_QUALNAMES": ",".join(quals),
           "VEXDS_SINK_HEAD": head, "VEXDS_SINK_NAME": name}
    if loc.reach_via:
        # The wrapper M's functions, recorded only when M is an installed package
        # (the runner's library-file test): `parse_config` for
        # `config_ingest.parse_config`, `Cls.method` for `pkg.Cls.method`.
        wq = set()
        for w in loc.reach_via:
            parts = w.split(".")
            wq.add(parts[-1])
            if len(parts) > 2:
                wq.add(".".join(parts[-2:]))
        env["VEXDS_WRAPPER_PKG"] = loc.reach_via[0].split(".")[0]
        env["VEXDS_WRAPPER_QUALNAMES"] = ",".join(sorted(wq))
    return env


def vulnerable_functions_env(seed: Seed) -> dict[str, str]:
    """The seed's `vulnerable_functions` for the runner (`VEXDS_VULN_FUNCS`, read in
    the benign run by `vulnerable_function_reached`, #136): each def's file inside
    site-packages and its qualname there, as the seed names them. For a transitive
    seed they are L's, so the runner looks in L's files, never in the wrapper M's.
    Empty when the seed lists none (the runner then does not look).

    With a list of `harmful_calls` (#143 review, 2026-11-19), also
    `VEXDS_HARMFUL_CALLS`, a JSON list of the call names: the runner then finds
    those calls inside each def and reports which of their lines ran. A sibling
    variable, so the defs' format is unchanged; `entry` or no value sets none (the
    probe then reads the function entries, or refuses to judge)."""
    loc = seed.cve.location
    defs = [{"file": f.file, "function": f.function} for f in loc.vulnerable_functions]
    if not defs:
        return {}
    env = {"VEXDS_VULN_FUNCS": json.dumps(defs)}
    if isinstance(loc.harmful_calls, list):
        env["VEXDS_HARMFUL_CALLS"] = json.dumps(list(loc.harmful_calls))
    return env


class _PipeDrain:
    """Reads a process's stdout and stderr in two threads from launch, so it never blocks
    on a full pipe; `collect` gives back what was read, the last `keep` characters (or
    bytes) of each, once the process is gone (#104 review)."""

    def __init__(self, proc: subprocess.Popen, keep: int = 2_000_000):
        import threading
        self._parts: dict[str, list] = {"out": [], "err": []}
        self._keep = keep
        self._threads = [threading.Thread(target=self._read, args=(pipe, self._parts[k]), daemon=True)
                         for k, pipe in (("out", proc.stdout), ("err", proc.stderr)) if pipe is not None]
        for t in self._threads:
            t.start()

    def _read(self, pipe, parts: list) -> None:
        size = 0
        try:
            for chunk in iter(lambda: pipe.read1(65536) if hasattr(pipe, "read1") else pipe.read(65536), None):
                if not chunk:
                    break
                parts.append(chunk)
                size += len(chunk)
                while size > self._keep and len(parts) > 1:
                    size -= len(parts.pop(0))
        except (OSError, ValueError):
            pass

    def collect(self, timeout: float = 2.0):
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))

        def joined(parts):
            parts = list(parts)
            return (b"" if not parts or isinstance(parts[0], bytes) else "").join(parts)
        return joined(self._parts["out"]), joined(self._parts["err"])


def _kill_group(proc: subprocess.Popen, sig: int = signal.SIGTERM) -> None:
    """Signal the app's entire process group, not just the parent.

    The app runs with start_new_session=True (see Sandbox.popen_python), so its
    PID is its own group leader. Signalling the group reaps any children the
    payload spawned (e.g. the `sh`/`touch` from an os.system/subprocess exploit).
    Orphaned children are the root cause of both the shared-canary contamination
    (a late `touch` landing in the next sample's window) and the residual port
    race (a child keeping the fixed port bound). Falls back to killing just the
    parent if the group is already gone."""
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


# --------------------------------------------------------------------------
# (3/5/7) DELIVER -- the poc.py client
#
# Every seed is attacked through ONE path: V_dyn runs the seed's `poc.py`, a
# script the Synth stage wrote (or a fixture ships). For an http seed it is a
# CLIENT run after the app is launched; for stdin/argv/file/env it is a payload
# BUILDER run before. There is no stored payload string and no generated
# fallback: a program with no script has no PoC, so nothing exploits it. See
# wiki/decisions/2026-09-30-synth-targets.md (decisions 15 and 16) and the "poc.py
# client contract" section of wiki/concepts/vdyn-flow.md.
# --------------------------------------------------------------------------

#: The client script V_dyn runs. Listed in `progstore.POC_SCRIPTS`, so it is
#: never a mutation target and never shown to a VEX generator.
POC_CLIENT = "poc.py"
#: What the client saw, captured beside it in the workdir (design point D).
POC_STDOUT = "poc.stdout"
#: How much of the app's output a verdict carries (`VDynResult.app_output`, #80).
OUTPUT_TAIL_LINES = 20
OUTPUT_TAIL_CHARS = 2000
POC_STDERR = "poc.stderr"
POC_NONCE = "poc.nonce"
#: What the app printed (a CLI app's answer, read by `benign_answer`).
APP_STDOUT = "app.stdout"

def _delivery_declaration(seed: Seed) -> dict:
    """How the app must be reached, as the PoC client sees it.

    THE ONE PLACE in V_dyn that reads the seed's delivery fields. The seed
    schema is frozen while the seed YAML is split into app/poc/verifier files;
    when `app.launch` lands (the seed-file split) it replaces the
    body of this accessor and nothing else in the deliver region changes.
    """
    poc = seed.synth.poc
    return {
        "transport": poc.transport,
        "method": poc.method,
        "path": poc.path,
        "content_type": poc.content_type,
        "port": seed.synth.expected_port,
    }


#: The runner every poc.py goes through, and the file it records into (decision
#: 16 of wiki/decisions/2026-09-30-synth-targets.md).
POC_RUNNER_FILE = "_vexds_poc_runner.py"

_POC_AUDIT_RUNNER = textwrap.dedent(
    '''
    """Run a poc.py under Python's audit hook and record what it did.

    The PoC is the ATTACKER: it may talk to the app, but it must not create the
    exploit's effect itself, drive the process, or read the app's source. The
    effect probe reads the container's shared filesystem and cannot tell who wrote
    a file, so this watches the script instead. Only this process is hooked, never
    the app (the app legitimately writes the exploit's file).

    Every flagged event is appended to VEXDS_POC_TRACE as one JSON line the moment
    it happens, so a script that is later killed on its timeout still leaves its
    record. Reading files and printing are never flagged, except the file a
    file_read witness watches (VEXDS_POC_DENY_PATHS, #98): the PoC is told its
    path, and opening it itself would fake the app's read. Network I/O is flagged
    only towards VEXDS_POC_DENY_PORTS (the SSRF canary): the canary records any
    request, so a PoC that fetched it itself would fake the app's SSRF.
    """
    import json, os, runpy, sys

    SCRIPT = os.environ["VEXDS_POC_SCRIPT"]
    TRACE = os.environ["VEXDS_POC_TRACE"]
    # The app's source is every .py file under the workdir except the script and
    # this runner. Reading one at run time is flagged: the model was shown the
    # source to WRITE the script from, and the script must not learn it again.
    ROOT = os.path.realpath(os.environ.get("VEXDS_POC_WORKDIR", os.path.dirname(SCRIPT)))
    EXEMPT = {os.path.realpath(SCRIPT), os.path.realpath(__file__)}
    DENY_PORTS = {int(p) for p in os.environ.get("VEXDS_POC_DENY_PORTS", "").split(",") if p.strip()}
    DENY_PATHS = {os.path.realpath(p.strip())
                  for p in os.environ.get("VEXDS_POC_DENY_PATHS", "").split(",") if p.strip()}

    # The seed's own library may load native code while the PoC BUILDS its payload
    # (a Parquet/Arrow file needs pyarrow, which dlopens on import; Cathrine,
    # 2026-11-05). Such a load is recorded as allowed, not as a violation, only when
    # a frame of that library's own package files is on the stack; the probe then
    # requires the APP to show code execution (wiki/decisions/2026-11-05-poc-native-lib).
    # The distribution's own files from its RECORD, not its top-level folders, which a
    # namespace package shares with other distributions (#105 review).
    NATIVE_FILES = set()
    _dist = os.environ.get("VEXDS_POC_NATIVE_DIST", "")
    if _dist:
        try:
            from importlib import metadata as _md
            _d = _md.distribution(_dist)
            for _f in (_d.files or ()):
                _s = str(_f)
                if _s.startswith("..") or _s.split("/")[0].endswith((".dist-info", ".data")):
                    continue
                NATIVE_FILES.add(os.path.realpath(str(_d.locate_file(_f))))
        except Exception:
            NATIVE_FILES = set()

    def _from_native_lib():
        # A load from a native thread has no Python frame: it is not the library's own
        # Python code, so it stays a violation (and the hook must not raise).
        try:
            f = sys._getframe(2)
        except ValueError:
            return False
        while f is not None:
            fn = f.f_code.co_filename
            if fn and os.path.realpath(fn) in NATIVE_FILES:
                return True
            f = f.f_back
        return False

    # Python 3.8's platform.uname() runs `uname -p` in a subprocess, and the stdlib
    # `uuid` module calls it on import (pandas imports uuid), so every PoC on a 3.8
    # app's interpreter was flagged for a spawn it never made (featurebyte, openml.org,
    # 2026-11-05). Asked once here, before the hook, its answer is cached and no
    # later call spawns (3.9+ reads os.uname() and never spawns).
    try:
        import platform as _platform
        _platform.uname()
    except Exception:
        pass

    # Opened BEFORE the hook is installed and written with os.write, which raises
    # no audit event, so the runner's own bookkeeping is never flagged.
    _fd = os.open(TRACE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(_fd, b'{"started": true}\\n')

    _WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
    _FLAGGED = frozenset({
        "subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
        "os.spawn", "os.exec",
        "os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.symlink", "os.link",
        "os.truncate",
        "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree",
        # A write through native code raises no event of its own, so loading
        # native code is flagged instead.
        "ctypes.dlopen",
        # Looking up a native symbol: once the seed library has imported ctypes (an
        # allowed load), `ctypes.pythonapi.system(...)` needs no dlopen of its own,
        # only this lookup (#105 review, point 1).
        "ctypes.dlsym", "ctypes.dlsym/handle",
        # sqlite3 creates its database file in C, with no `open` event of its own,
        # so opening one is flagged (PR #33 review). A stopgap: the PoC-faithfulness
        # redesign (the PoC runs as a user that cannot write the watched directory)
        # replaces this blacklist.
        "sqlite3.connect",
    })
    _MAX = 50
    _state = {"n": 0, "busy": False}
    _NATIVE_EVENTS = frozenset({"ctypes.dlopen", "ctypes.dlsym", "ctypes.dlsym/handle"})


    def _native_target(event, args):
        # dlopen: (name, flags); dlsym: (library, name); dlsym/handle: (handle, name).
        if event == "ctypes.dlopen":
            return str(args[0] if args else "")
        return "%s:%s" % (args[0] if args else "", args[1] if len(args) > 1 else "")


    def _reads_app_source(path):
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        if not isinstance(path, (str, os.PathLike)):
            return False
        real = os.path.realpath(os.fspath(path))
        return real.endswith(".py") and real.startswith(ROOT + os.sep) and real not in EXEMPT


    def _reads_denied(path):
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        if not isinstance(path, (str, os.PathLike)):
            return False
        return os.path.realpath(os.fspath(path)) in DENY_PATHS


    def _hook(event, args):
        if _state["busy"]:
            return
        _state["busy"] = True
        try:
            if event == "open":
                path, mode, flags = args
                writes = bool(mode) and any(c in str(mode) for c in "wax+")
                if not writes and isinstance(flags, int):
                    writes = bool(flags & _WRITE_FLAGS)
                if writes:
                    target = path
                elif _reads_app_source(path):
                    event, target = "read_app_source", path
                elif DENY_PATHS and _reads_denied(path):
                    event, target = "read_canary", path
                else:
                    return
            elif event in _NATIVE_EVENTS and NATIVE_FILES and _from_native_lib():
                line = json.dumps({"allowed_native": _native_target(event, args)[:200],
                                   "library": _dist})
                os.write(_fd, (line + "\\n").encode("utf-8", "replace"))
                return
            elif event in _NATIVE_EVENTS:
                target = _native_target(event, args)
            elif event in _FLAGGED:
                target = args[0] if args else ""
            elif event == "socket.connect" and DENY_PORTS:
                address = args[1] if len(args) > 1 else None
                if not (isinstance(address, tuple) and len(address) >= 2
                        and address[1] in DENY_PORTS):
                    return
                target = "%s:%s" % (address[0], address[1])
            else:
                return
            _state["n"] += 1
            if _state["n"] <= _MAX:
                line = json.dumps({"event": event, "target": str(target)[:200]})
                os.write(_fd, (line + "\\n").encode("utf-8", "replace"))
        finally:
            _state["busy"] = False


    sys.argv = [SCRIPT] + sys.argv[1:]
    sys.path.insert(0, os.path.dirname(os.path.abspath(SCRIPT)))
    sys.addaudithook(_hook)
    try:
        runpy.run_path(SCRIPT, run_name="__main__")
    finally:
        os.write(_fd, b'{"finished": true}\\n')
    '''
).lstrip()


def _as_text(value) -> str:
    """communicate() returns str, but TimeoutExpired carries the partial output
    as raw bytes; normalise both."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _poc_script(sandbox: Sandbox) -> Path | None:
    """The `poc.py` V_dyn will run, or None when the program has none.

    It is a file already in the workdir -- one the synthesizer wrote for this
    program, or a fixture's own proven exploit -- and V_dyn never writes or
    overwrites it. There is no generated fallback: a program with no script has no
    PoC, so no effect is seen and an affected verdict rejects it.
    """
    script = sandbox.workdir / POC_CLIENT
    return script if script.is_file() else None


def _capture_name(name: str, benign: bool) -> str:
    """Where a run keeps what it saw. The benign run is a SECOND run in the same
    workdir, and the exploit run's captures must survive it, so its files carry
    `benign.`: poc.stdout -> poc.benign.stdout, app.stdout -> app.benign.stdout."""
    if not benign:
        return name
    head, _, rest = name.partition(".")
    return f"{head}.benign.{rest}"


def _stage_audit_runner(sandbox: Sandbox) -> Path:
    runner = sandbox.workdir / POC_RUNNER_FILE
    runner.write_text(_POC_AUDIT_RUNNER)
    return runner


def _audit_env(
    sandbox: Sandbox, script: Path, *, deny_ports: Iterable[int] = (),
    deny_paths: Iterable[str] = (), native_dist: str = ""
) -> dict[str, str]:
    """Which script the audit runner runs, where it records, which ports the
    script must not connect to (`registry.poc_forbidden_ports`) and which files it
    must not open (`registry.read_canary_paths`). The previous
    program's trace is removed first: a run that never reached the runner must
    read as UNMEASURED, not inherit the last program's clean record."""
    trace = sandbox.workdir / POC_TRACE_FILE
    try:
        trace.unlink(missing_ok=True)
    except OSError:
        pass
    return {
        "VEXDS_POC_SCRIPT": str(script),
        "VEXDS_POC_TRACE": str(trace),
        "VEXDS_POC_WORKDIR": str(sandbox.workdir),
        "VEXDS_POC_DENY_PORTS": ",".join(str(p) for p in deny_ports),
        "VEXDS_POC_DENY_PATHS": ",".join(deny_paths),
        # The seed's own library, whose native loads the runner records as allowed.
        "VEXDS_POC_NATIVE_DIST": native_dist,
    }


def _native_dist(seed: Seed) -> str:
    """The distribution whose native loads the PoC may make (the seed's library)."""
    purl = getattr(getattr(seed, "library", None), "purl", "") or ""
    return purl[len("pkg:pypi/"):] if purl.startswith("pkg:pypi/") else ""


def has_poc_script(sandbox: Sandbox) -> bool:
    return _poc_script(sandbox) is not None


#: Bound on the payload builder's output. Its time limit, like the client's, is
#: `spec.models.poc_time_limit`, which the PoC prompt states too.
_POC_PAYLOAD_MAX_BYTES = 1024 * 1024
#: What V_dyn keeps of a builder run, beside the client's poc.stderr/poc.nonce.
POC_PAYLOAD = "poc.payload"
POC_BUILD_STATUS = "poc.build.json"


def _run_poc_payload(
    sandbox: Sandbox, seed: Seed, *, nonce: str, benign: bool = False
) -> tuple[bytes, str]:
    """Run the PoC as a payload BUILDER; return (payload bytes, status).

    For the CLI transports (stdin, argv, file, env) V_dyn puts the input into the
    app, because only V_dyn owns the process. So the script runs BEFORE the app
    exists and prints the payload to stdout and nothing else, as raw bytes (a
    pickle needs no base64). It goes through the same audit runner as a client, so
    the `poc_client` probe judges it too (decision 15).

    A builder that is missing, fails, times out or prints nothing yields an EMPTY
    payload and a status saying why. The app still launches, no effect is seen,
    and the failure is the PoC's. Never raises: a bad builder must not take the
    oracle down.
    """
    status, payload, err = "ok", b"", b""
    try:
        script = sandbox.workdir / POC_CLIENT
        if not has_poc_script(sandbox):
            status = "no-script"
        else:
            proc = sandbox.popen_python(
                _stage_audit_runner(sandbox),
                args=["--benign"] if benign else None,
                env={
                    **_audit_env(sandbox, script, deny_ports=poc_forbidden_ports(seed),
                                 deny_paths=read_canary_paths(seed),
                                 native_dist=_native_dist(seed)),
                    "VEXDS_POC_SPEC": json.dumps(_delivery_declaration(seed)),
                    "VEXDS_POC_PORT_UP": "0",
                    "VEXDS_NONCE": nonce,
                },
                cwd=sandbox.workdir,
                text=False,
            )
            try:
                payload, err = proc.communicate(timeout=poc_time_limit(seed))
                if proc.returncode != 0:
                    status = f"exit {proc.returncode}"
            except subprocess.TimeoutExpired:
                status = "timeout"
                _kill_group(proc, signal.SIGKILL)
                try:
                    _out, err = proc.communicate(timeout=2)
                except Exception:
                    err = b""
            if status == "ok" and not payload:
                status = "empty"
            if status == "ok" and len(payload) > _POC_PAYLOAD_MAX_BYTES:
                status = "too-large"
            if status != "ok":
                payload = b""
    except Exception as exc:  # noqa: BLE001
        status, payload = f"error: {type(exc).__name__}", b""
    for name, data in ((POC_PAYLOAD, payload), ("poc.stderr", err or b""),
                       (POC_NONCE, nonce.encode())):
        try:
            (sandbox.workdir / _capture_name(name, benign)).write_bytes(data)
        except OSError:
            pass
    try:
        (sandbox.workdir / _capture_name(POC_BUILD_STATUS, benign)).write_text(
            json.dumps({"status": status, "bytes": len(payload)}))
    except OSError:
        pass
    return payload, status


@dataclass
class CliPlacement:
    """Where a CLI payload goes: extra environment for the app's launch (its argv
    as JSON and/or an env var) and the bytes to write to its stdin, if any."""

    env: dict[str, str]
    stdin: bytes | None = None


def _place_cli_payload(
    seed: Seed, payload: bytes, workdir: Path
) -> CliPlacement:
    """Place `payload` into the app's stdin, argv, a file or an env var, per the
    seed's transport. Pure apart from writing `workdir/poc.input` for the transports
    that hand the app a PATH.

    argv and the environment can only carry text with no NUL, so a payload that is
    not valid UTF-8, or contains a NUL, becomes EMPTY there rather than mangled
    (the builder prompt tells the model so up front). stdin and a file carry any
    bytes, which is what lets a builder print a pickle with no base64.
    """
    poc = seed.synth.poc
    transport = poc.transport
    try:
        text = payload.decode("utf-8")
        if "\x00" in text:
            raise ValueError("NUL byte")
    except (UnicodeDecodeError, ValueError):
        text = ""

    # A path is needed when the app expects one: the file transport always, or an
    # argv/env template that references it.
    payload_path = workdir / "poc.input"
    if transport == "file" or any("{payload_path}" in a for a in poc.argv_template):
        payload_path.write_bytes(payload)

    def _sub(arg: str) -> str:
        return arg.replace("{payload}", text).replace("{payload_path}", str(payload_path))

    env = {"VEXDS_APP_ARGV": json.dumps([_sub(a) for a in poc.argv_template])}
    if poc.env_var is not None:
        env[poc.env_var] = text if transport == "env" else str(payload_path)
    return CliPlacement(env=env, stdin=payload if transport == "stdin" else None)


def _run_poc_client(
    sandbox: Sandbox,
    seed: Seed,
    *,
    port_up: bool,
    nonce: str,
    benign: bool = False,
) -> None:
    """Fire the PoC client once and capture what it saw into the workdir.

    The exit code is deliberately not the oracle -- a crashing or slow exploit
    that already fired is still a successful exploit -- so every failure here is
    swallowed and the verdict falls through to the coverage trace plus the
    side-effect marker.
    """
    out = err = ""
    try:
        script = _poc_script(sandbox)
        if script is None:
            return          # no PoC: nothing runs, no trace, nothing is vouched for
        env = {
            **_audit_env(sandbox, script, deny_ports=poc_forbidden_ports(seed),
                         deny_paths=read_canary_paths(seed),
                         native_dist=_native_dist(seed)),
            "VEXDS_POC_SPEC": json.dumps(_delivery_declaration(seed)),
            "VEXDS_POC_PORT_UP": "1" if port_up else "0",
            # (C) Run-time nonce. A script can embed it in the payload it builds,
            # so a probe can tell THIS run's effect from a stale marker. A
            # script that ignores it is fine.
            "VEXDS_NONCE": nonce,
        }
        pocp = sandbox.popen_python(
            _stage_audit_runner(sandbox),
            args=["--benign"] if benign else None,
            env=env,
            cwd=sandbox.workdir,
        )
    except Exception:
        # Nothing about staging or launching the client may take down the run:
        # a delivery that never happened shows up as "no side-effect", which the
        # verdict already handles, not as a crashed oracle.
        return
    try:
        out, err = pocp.communicate(
            timeout=poc_time_limit(seed))
    except Exception as exc:
        out, err = _as_text(getattr(exc, "stdout", None)), _as_text(
            getattr(exc, "stderr", None))
        try:
            pocp.kill()
            rest_out, rest_err = pocp.communicate(timeout=2)
            out, err = out + _as_text(rest_out), err + _as_text(rest_err)
        except Exception:
            pass
    # (D) Capture what the PoC saw. V_dyn used to discard this entirely; the
    # response body and the script's own log are what a response-reading probe
    # needs, and writing them costs nothing.
    for name, text in ((POC_STDOUT, out), (POC_STDERR, err), (POC_NONCE, nonce)):
        try:
            (sandbox.workdir / _capture_name(name, benign)).write_text(_as_text(text))
        except OSError:
            pass


# --------------------------------------------------------------------------
# (4/10/11) CHECK and VERDICT
#
# `_extract_ssrf_port` used to live here. It parsed the first http(s) URL out
# of the PoC payload text and listened on whatever port it found, on the theory
# that Synth might have chosen a port the seed did not declare. It is gone:
# the catalogue's canary port is authoritative (probes/net.py::canary_port),
# the same for every seed since P5 of the alignment review. Moving the oracle to
# wherever the payload points let the thing under test choose where the
# witness listened.
#
# `_start_ssrf_canary` moved verbatim to probes/net.py.
# --------------------------------------------------------------------------


def v_dyn(
    sandbox: Sandbox,
    seed: Seed,
    *,
    expect_reached: bool,
    benign: bool = False,
    followup: list[Probe] | None = None,
    parent_output: str | None = None,
    checks_mutant: bool = False,
    justification: str | None = None,
    feature_off_defs: list[dict] | None = None,
    poc_sink_calls: list[dict] | None = None,
    capture_sink_args: bool = False,
) -> VDynResult:
    """One launch-deliver-observe-judge pass. `benign=True` runs the PoC with
    `--benign` (the benign run, see `v_dyn_baselined`); the verdict it returns is
    then not meant to be used, only its readings. `followup` probes (the benign
    run's) are checked after this run's own, from what they observed.
    `poc_sink_calls`: the sink calls a VCCA mutant's PoC run recorded, for its benign
    run's `sink_args_constant` (#109). `capture_sink_args`: record the sink's calls in
    this (attack) run too, for `poc_sink_args` (the fixed-run audit's step 2, #186)."""
    spec: VDynSpec = seed.verification.v_dyn
    app_path = sandbox.workdir / "app.py"
    runner_path = sandbox.workdir / "_vexds_runner.py"
    trace_path = sandbox.workdir / "_vexds_trace.json"
    runner_path.write_text(_COVERAGE_RUNNER)
    # The previous run's trace must not be read as this one's: a runner that dies
    # before writing would otherwise hand on the last run's readings.
    try:
        trace_path.unlink(missing_ok=True)
    except OSError:
        pass

    is_http = poc_role(seed) == POC_ROLE_CLIENT
    # The PoC's trace from a previous program in this sandbox must not be read as
    # this run's (PR #33 review). `_audit_env` removes it, but a client run with no
    # poc.py returns before reaching it, so the last program's clean trace would
    # read as `measured` for a script that never ran. Clear it for every run, and
    # the payload builder's status with it (`poc_delivered` reads that one).
    for stale in (POC_TRACE_FILE, _capture_name(POC_BUILD_STATUS, benign)):
        try:
            (sandbox.workdir / stale).unlink(missing_ok=True)
        except OSError:
            pass
    # Fresh per run, handed to the PoC client in VEXDS_NONCE so a script can
    # embed it in the payload it builds. Nothing reads it back yet; it is the
    # plumbing a probe needs to tell THIS run's effect from a stale marker.
    nonce = secrets.token_hex(8)

    # --- (4) PREPARE the probes ----------------------------------------------
    # The probes this seed's settings resolve to, and the role each plays in
    # the verdict (verify/probes/registry.py). `prepare` runs BEFORE the app is
    # launched: it clears any stale side-effect marker (what an inline unlink
    # did here before) and stands up whatever must already be listening -- for
    # an SSRF seed, the canary HTTP service, so the fetch always lands.
    # `justification`: a not_affected mutant's, for the probes whose role depends on
    # it (`feature_off_reached`); None for an affected program.
    probes: list[Probe] = probes_for(seed, justification)
    ctx = ProbeContext(
        sandbox=sandbox,
        seed=seed,
        spec=spec,
        workdir=sandbox.workdir,
        nonce=nonce,
        is_http=is_http,
        benign=benign,
        expect_reached=expect_reached,
        parent_output=parent_output,
        checks_mutant=checks_mutant,
        poc_sink_calls=poc_sink_calls,
    )
    for p in probes:
        try:
            p.prepare(ctx)
        except Exception:
            # Same rule as PoC staging: a probe that fails to set itself up
            # reports an un-triggered (or unmeasured) reading later; it must
            # never take the oracle down.
            pass

    env = {
        "VEXDS_APP_PATH": str(app_path),
        "VEXDS_TRACE_PATH": str(trace_path),
        "VEXDS_LOCATION_FILE_SUB": spec.location_filename_substring,
        "VEXDS_LOCATION_FUNC": spec.location_function_name,
        # measurement-only (library reachability diagnostic); "" => runner skips.
        "VEXDS_LIBREACH_FILE_SUB": spec.library_reach_file or "",
        "VEXDS_LIBREACH_FUNC": spec.library_reach_function or "",
        # Where the runner records what the APP did (the app_audit probe). The
        # previous program's file is removed first: a run whose runner never got
        # that far must read as UNMEASURED, not inherit the last program's record.
        "VEXDS_APP_AUDIT_PATH": str(sandbox.workdir / APP_AUDIT_FILE),
        # The seed's library, whose frames mark an app event `via_lib`.
        "VEXDS_APP_SEED_DIST": _native_dist(seed),
        # The file a `file_read` witness watches (#98); "" for every other seed.
        "VEXDS_APP_READ_CANARY": ",".join(read_canary_paths(seed)),
    }
    if feature_off_defs:
        # Where a VCNP mutant's feature-off raise is in the library (file inside
        # site-packages + function), read by the runner's `_feature_off`.
        env["VEXDS_FEATURE_OFF_DEFS"] = json.dumps(feature_off_defs)
    from vexds.spec.models import is_transitive
    if is_transitive(seed):
        # A transitive seed's mutations guard the sink in the wrapper M, not in
        # app.py, so the runner looks for the feature-off raise there too (#57
        # review, point 1). Located as V_spec locates it.
        from vexds.verify.spec import resolve_wrapper_file
        wrapper = resolve_wrapper_file(seed, sandbox.workdir)
        if wrapper is not None:
            env["VEXDS_FEATURE_OFF_FILES"] = json.dumps([wrapper[0]])
    from vexds.spec.models import is_provided_app
    if is_provided_app(seed) and (justification or checks_mutant):
        # A real app's mutant guards the calls in any of its files (#109): the runner
        # looks for the raises in all of them (found by structure; the parent has none).
        from vexds.verify.spec import staged_app_files
        env["VEXDS_FEATURE_OFF_FILES"] = json.dumps(sorted(staged_app_files(sandbox.workdir)))
    from vexds.verify.probes.registry import VCCA
    if benign or justification == VCCA or capture_sink_args:
        # The benign run records the sink's arguments (`benign_sink_args`, D5), and
        # so does a VCCA mutant's PoC run (`poc_sink_args`, #109) and the fixed-run
        # audit's attack run (#186).
        env.update(sink_capture_env(seed))
        if benign:
            # Only the harmless run downloads a loopback URL the sink takes (P8):
            # a PoC run's would be the attack's bytes.
            env["VEXDS_SINK_FETCH_URLS"] = "1"
    if benign:
        # Whether the library is installed (`component_absent`).
        env["VEXDS_COMPONENT"] = (seed.cve.location.module or "").split(".")[0]
        env.update(vulnerable_functions_env(seed))
    try:
        (sandbox.workdir / APP_AUDIT_FILE).unlink(missing_ok=True)
    except OSError:
        pass

    # --- CLI payload wiring (non-http transports) -----------------------------
    # For stdin/argv/file/env the payload does not arrive over a socket; it is
    # placed into the child's stdin, argv, or environment. The HTTP path below
    # is untouched, so http seeds are byte-identical to before.
    stdin_mode = None
    placement: CliPlacement | None = None
    builder_ran = False
    if not is_http:
        # The payload is whatever the PoC script prints when run as a BUILDER
        # (decision 15), before the app exists. No script -> an empty payload.
        payload_bytes = b""
        if has_poc_script(sandbox):
            payload_bytes, _build_status = _run_poc_payload(
                sandbox, seed, nonce=nonce, benign=benign)
            builder_ran = True
        placement = _place_cli_payload(seed, payload_bytes, sandbox.workdir)
        env.update(placement.env)
        if placement.stdin is not None:
            stdin_mode = subprocess.PIPE

    # Pre-launch guard (http only): a prior verify in the same sandbox reuses
    # the same fixed port; if its listening socket has not been released yet, this
    # launch would fail with EADDRINUSE and be misjudged "did not run". A CLI app
    # binds no port, so this guard is skipped for CLI transports.
    if is_http:
        wait_for_port_free("127.0.0.1", seed.synth.expected_port, timeout_s=10.0)

    proc = sandbox.popen_python(runner_path, env=env, stdin=stdin_mode)
    # An http app's output is read from the start: nothing else reads it until teardown,
    # and an app that prints more than a pipe holds (64 KiB) before binding would block
    # and never bind (torch/transformers/gradio warnings; #104 review). A CLI app keeps
    # communicate() at teardown, its stdout being its answer.
    drain = _PipeDrain(proc) if is_http else None
    server_exit: int | None = None
    location_reached = False
    app_started = False
    stderr_tail = ""
    app_stderr = ""
    t0 = time.monotonic()

    # Liveness signal (http only). A server that binds its port has demonstrably
    # started (imports resolved, handler constructed) *before* any payload is
    # sent, so this is independent of whether the exploit fires. The budget is
    # generous because a cold first launch pays for importing coverage + the
    # target library before it can bind; too short a window turns a slow start
    # into a spurious "did not run". A real app importing torch + transformers +
    # gradio under coverage takes ~8 s (text-generation-webui, 2026-11-04), so such a
    # seed sets a longer v_dyn.start_timeout_seconds; the wait ends at once if the
    # server exits.
    # For CLI transports there is no port; the "runnable" signal comes from the
    # app_started coverage breadcrumb instead.
    port_up = (
        wait_for_port("127.0.0.1", seed.synth.expected_port,
                      timeout_s=seed.verification.v_dyn.start_timeout_seconds,
                      alive=lambda: proc.poll() is None)
        if is_http else False
    )

    # --- (7) DELIVER (http): run the poc.py CLIENT --------------------------------
    # The script in the workdir: one the synthesizer wrote for this program, or a
    # fixture's own. The client never launches app.py -- V_dyn's coverage runner
    # owns that, and it is what produces library_function_reached.
    #
    # The script runs regardless of the expected_port probe: it may hardcode its
    # OWN port (which can differ from synth.expected_port) and self-waits for
    # health. VEXDS_POC_PORT_UP tells it whether V_dyn saw the app bind.
    try:
        # stdin is LAUNCH WIRING, not delivery: the pipe belongs to V_dyn's own
        # Popen, so only V_dyn can write it -- the same category as argv/env/file,
        # which are placed before launch. Write it, then EOF so a blocking
        # sys.stdin.read() returns. Best-effort: if the app already exited (fast
        # crash) the write raises BrokenPipe -- ignore it.
        if stdin_mode is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.buffer.write(placement.stdin or b"")
                    proc.stdin.close()
            except Exception:
                pass

        # A CLI payload builder already ran, BEFORE launch, above. Only an http
        # client runs here, after launch (and nothing runs without a script).
        if not builder_ran:
            # What reached a listener, for `poc_delivered`: connections accepted while
            # the client ran. The "before" reading comes AFTER V_dyn's own readiness
            # check above, which also connects to the app's port.
            before = tcp_passive_opens() if is_http else None
            # The sink calls before this are the app's startup, not the request's (#109).
            ctx.request_started_at = time.monotonic() if is_http else None
            _run_poc_client(sandbox, seed, port_up=bool(port_up), nonce=nonce, benign=benign)
            after = tcp_passive_opens() if before is not None else None
            if before is not None and after is not None:
                ctx.poc_connections = after - before

        # Give the trace a moment to land, then end the run.
        try:
            proc.wait(timeout=_HTTP_SETTLE_S if is_http else spec.timeout_seconds)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            try:
                # SIGTERM->SIGKILL grace: the app's _emit() SIGTERM handler must
                # finish writing the coverage reach-trace here. For a single-purl
                # seed that is near-instant, so this timeout is never consumed and
                # the verdict is byte-identical regardless of its size. A real
                # TRANSITIVE app, though, has coverage measuring its whole pinned
                # closure (dozens of packages), and _emit's get_data + per-file
                # AST parse over that set does not finish in ~2s -- it gets
                # SIGKILLed mid-emit, losing library_function_reached. The grace
                # is sized to let the reach-trace land for a large closure; fast
                # emitters still return immediately, so 1=2 parity is unaffected.
                proc.wait(timeout=_SIGTERM_TRACE_GRACE_S)
            except subprocess.TimeoutExpired:
                _kill_group(proc, signal.SIGKILL)
        server_exit = proc.returncode
    finally:
        if proc.poll() is None:
            _kill_group(proc, signal.SIGKILL)
        # Best-effort drain so a chatty child can't wedge on a full pipe buffer,
        # and so a startup traceback can be surfaced in the verdict detail.
        try:
            _out, _err = drain.collect(timeout=2) if drain is not None else proc.communicate(timeout=2)
            # A CLI app's stdout is its answer (the `benign_answer` probe).
            try:
                (sandbox.workdir / _capture_name(APP_STDOUT, benign)).write_text(
                    _as_text(_out))
            except OSError:
                pass
            if _err:
                app_stderr = _as_text(_err)
                lines = [ln for ln in app_stderr.strip().splitlines() if ln.strip()]
                stderr_tail = lines[-1][:200] if lines else ""
        except Exception:
            pass
        # Stop observing. This is where the SSRF canary's shutdown used to sit,
        # and it stays BEFORE the reading below on purpose: closing the window
        # first means no late straggler can land between observation and
        # verdict. Anything a probe already recorded (the marker the canary
        # wrote) persists.
        for p in probes:
            try:
                p.stop(ctx)
            except Exception:
                pass

    # --- (10) CHECK -----------------------------------------------------------
    # measurement-only (library reachability diagnostic) fields; default False.
    library_file_reached = False
    library_function_reached = False
    trace: dict = {}
    if trace_path.exists():
        try:
            _trace = json.loads(trace_path.read_text())
            trace = _trace if isinstance(_trace, dict) else {}
            location_reached = bool(trace.get("location_reached", False))
            app_started = bool(trace.get("app_started", False))
            library_file_reached = bool(trace.get("library_file_reached", False))
            library_function_reached = bool(trace.get("library_function_reached", False))
        except json.JSONDecodeError:
            location_reached = False

    # Hand the run's observations to the probes, then read each one off.
    ctx.location_reached = location_reached
    ctx.app_started = app_started
    ctx.library_file_reached = library_file_reached
    ctx.library_function_reached = library_function_reached
    ctx.port_up = bool(port_up)
    ctx.server_exit_code = server_exit
    ctx.trace = trace

    results = _check_all(probes, ctx)

    # The witness probe's reading is what `side_effect_observed` has always
    # meant: "the seed's exploit witness fired". Kept as a top-level field
    # because the DB schema, the paper tables and every existing caller read it
    # there; with one witness per seed this is exactly the old value.
    side_effect = any(r.triggered for r in results if r.role == ROLE_DECIDES_BOTH)
    runnable = _app_ran(results)

    # The follow-up probes read this run's observations, two of them off the
    # probes just checked.
    if followup:
        ctx.effect_seen = side_effect
        ctx.app_ran = runnable
        results.extend(_check_all(followup, ctx))

    # --- (11) VERDICT ---------------------------------------------------------
    # Decided by the probes' ROLES, not by a hard-coded observable; the rule is
    # unchanged (see _probe_verdict). Why the exploit witness and not
    # `location_reached`: some libraries route "safe" call sites through the
    # same internal function as the unsafe ones (yaml.safe_load -> yaml.load(..,
    # Loader=SafeLoader)), so location-reach alone is not a sound proxy for
    # exploitation. It stays recorded and never decides.
    ok, blocking = _probe_verdict(results, expect_reached=expect_reached)
    summary = _probe_summary(results)
    # An affected sample rejected for a dead program, or a not_affected one
    # rejected for the same, is otherwise undiagnosable; surface the stderr tail.
    tail = f"; stderr: {stderr_tail!r}" if stderr_tail else ""

    if expect_reached:
        detail = (
            f"affected: decides_both and decides_affected probes must all trigger; "
            f"{'all did' if ok else 'not triggered: ' + ', '.join(blocking)}. "
            f"probes: {summary}. location_reached={location_reached}"
            + tail
        )
    elif not runnable:
        detail = (
            f"program did not run (port_up={port_up}, app_started={app_started}, "
            f"exit={server_exit}); a non-runnable program cannot be admitted as "
            f"not_affected. probes: {summary}"
            + tail
        )
    else:
        detail = (
            "not_affected: program ran and the witness did not trigger"
            if ok else
            # `blocking` is whichever check failed first: a decides_not_affected
            # probe that did not trigger, a witness not measured, or a witness that
            # triggered. It used to say "required probe(s) triggered" for all three.
            f"not_affected REJECTED by: {', '.join(blocking)}"
        ) + f". probes: {summary}. location_reached={location_reached}"

    return VDynResult(
        ok=ok,
        location_reached=location_reached,
        side_effect_observed=side_effect,
        runnable=runnable,
        server_exit_code=server_exit,
        duration_s=time.monotonic() - t0,
        detail=detail,
        trace_file_path=str(trace_path) if trace_path.exists() else None,
        # measurement-only (library reachability diagnostic); not in the verdict.
        library_file_reached=library_file_reached,
        library_function_reached=library_function_reached,
        probes=results,
        app_output=_app_output(sandbox.workdir, is_http, benign, app_stderr, nonce, results),
    )


def _app_output(workdir: Path, is_http: bool, benign: bool, stderr: str, nonce: str,
                results: list | None = None) -> dict:
    """`VDynResult.app_output` for one run: the app's stderr and its answer (the
    PoC client's stdout for http, the app's own stdout for a CLI), and, when the
    script was flagged, what it did (`poc_actions`), with the workdir and the nonce
    removed from each target. The probe keeps the raw targets as its evidence."""
    name = _capture_name(POC_STDOUT if is_http else APP_STDOUT, benign)
    try:
        answer = (workdir / name).read_text(errors="replace")
    except OSError:
        answer = ""
    out = {"stderr": output_tail(stderr, workdir=workdir, nonce=nonce),
           "answer": output_tail(answer, workdir=workdir, nonce=nonce)}
    client = next((r for r in results or () if r.name == "poc_client"), None)
    actions = [{"event": str(rec.get("event") or ""),
                "target": output_tail(str(rec.get("target") or ""), workdir=workdir, nonce=nonce)}
               for rec in ((client.evidence or {}).get("violations") or [] if client else [])]
    if actions:
        out["poc_actions"] = actions
    return out


#: The audit records a run writes into the workdir. The benign run writes them
#: too, so they are set aside around it: on disk, the plain names stay the exploit
#: run's (the ones its verdict read), and the benign run's get a `.benign` infix.
_AUDIT_RECORDS = (POC_TRACE_FILE, APP_AUDIT_FILE)


def _benign_record_name(name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    return f"{stem}.benign{dot}{ext}" if dot else f"{name}.benign"


def _set_aside(sandbox: Sandbox, names) -> dict[str, bytes | None]:
    kept: dict[str, bytes | None] = {}
    for name in names:
        try:
            kept[name] = (sandbox.workdir / name).read_bytes()
        except OSError:
            kept[name] = None
    return kept


def _restore(sandbox: Sandbox, kept: dict[str, bytes | None]) -> None:
    for name, data in kept.items():
        path = sandbox.workdir / name
        try:
            if path.exists():
                path.replace(sandbox.workdir / _benign_record_name(name))
            if data is not None:
                path.write_bytes(data)
        except OSError:
            pass


def output_tail(text: str, *, workdir: Path | str | None = None, nonce: str = "") -> str:
    """The last OUTPUT_TAIL_LINES non-empty lines of `text`, at most
    OUTPUT_TAIL_CHARS characters, with the workdir path and the nonce removed
    (`VDynResult.app_output`, #80)."""
    if workdir:
        # A whole path only: the container's workdir is `/app`, and a bare replace
        # turned `python/object/apply` into `python/object.ly` (#80 live run).
        root = re.escape(str(workdir).rstrip("/"))
        text = re.sub(rf"{root}/", "", text)
        text = re.sub(rf"{root}(?![\w.-])", ".", text)
    if nonce:
        text = text.replace(nonce, "")
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-OUTPUT_TAIL_LINES:])[-OUTPUT_TAIL_CHARS:]


def _knows_benign(script: Path) -> bool:
    """Whether the script handles `--benign` (`knows_benign_source`)."""
    try:
        return knows_benign_source(script.read_text())
    except OSError:
        return False


def knows_benign_source(source: str) -> bool:
    """Whether a PoC handles `--benign`: the flag appears as a string in its
    code. A comment or docstring mentioning it does not count. SYNTH checks a
    new PoC with it before verifying (#80)."""
    import ast
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and node.body and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    return any(
        isinstance(node, ast.Constant) and isinstance(node.value, str)
        and "--benign" in node.value and id(node) not in docstrings
        for node in ast.walk(tree))


def _benign_run(
    sandbox: Sandbox, seed: Seed, *, expect_affected: bool, parent_output: str | None,
    justification: str | None = None, feature_off_defs: list[dict] | None = None,
    poc_sink_calls: list[dict] | None = None,
) -> tuple[list[ProbeResult], dict]:
    """Run the PoC once more with `--benign` and read the benign run's probes
    (the catalogue's `benign_run`, in their roles for this direction).

    Every reading is unmeasured, and the run is skipped, when there is nothing to
    conclude from: no script, or a script that does not mention `--benign` (a
    fixture's own proven exploit ignores unknown flags, so its "benign" run would
    just exploit again). A run that blows up is unmeasured too.

    Who is at fault when the effect DOES appear: the PoC. The app is never told the
    watched directory or the canary port, so it cannot produce the effect by
    accident; a "harmless" input that does is an exploit.
    """
    probes = benign_probes_for(expect_affected=expect_affected, justification=justification,
                               seed=seed)

    def unmeasured(reason: str) -> tuple[list[ProbeResult], dict]:
        return [p.result(False, measured=False, reason=reason) for p in probes], {}

    script = _poc_script(sandbox)
    if script is None:
        return unmeasured("no poc.py")
    if not _knows_benign(script):
        return unmeasured("poc.py does not handle --benign")
    names = {p.name for p in probes}
    kept = _set_aside(sandbox, _AUDIT_RECORDS)
    try:
        run = v_dyn(sandbox, seed, expect_reached=False, benign=True,
                    followup=probes, parent_output=parent_output,
                    checks_mutant=not expect_affected, feature_off_defs=feature_off_defs,
                    poc_sink_calls=poc_sink_calls)
    except Exception as exc:  # noqa: BLE001 - the benign run must never take the oracle down
        return unmeasured(f"benign run failed: {type(exc).__name__}")
    finally:
        _restore(sandbox, kept)
    return ([r for r in run.probes if r.name in names],
            dict(getattr(run, "app_output", None) or {}))


def v_dyn_baselined(
    sandbox: Sandbox,
    seed: Seed,
    *,
    expect_reached: bool,
    baseline: bool = False,
    parent_output: str | None = None,
    justification: str | None = None,
    feature_off_defs: list[dict] | None = None,
) -> VDynResult:
    """`v_dyn`, plus the benign run when asked and worth taking.

    The benign run happens only when it can matter: the caller asked (an affected
    parent being admitted, or a not_affected mutant; obfuscations preserve a parent
    that was already checked) and the exploit run already PASSED. For a mutant,
    `parent_output` is the parent's answer to the same benign input.

    The readings are appended to the result's probes, so they cross the container
    hop with them, and the verdict is recomputed by role (registry.BENIGN_ROLES).
    A reading that could not measure ABSTAINS rather than rejects: the generic
    rule makes an unmeasured decisive probe fail ("a probe that could not look
    cannot vouch"), which is right for the exploit run, but a fixture script that
    does not know `--benign` must not reject a program.
    """
    res = v_dyn(sandbox, seed, expect_reached=expect_reached,
                justification=None if expect_reached else justification,
                feature_off_defs=feature_off_defs)
    if not (baseline and res.ok):
        return res
    from vexds.verify.probes.registry import (FEATURE_OFF, FEATURE_OFF_HANDLED_PROBE,
                                              POC_SINK_ARGS_PROBE, SINK_CONSTANT_PROBE, VCCA,
                                              VULN_REACHED_PROBE)
    poc_args = res.probe(POC_SINK_ARGS_PROBE)
    readings, output = _benign_run(sandbox, seed, expect_affected=expect_reached,
                                   parent_output=parent_output, justification=justification,
                                   feature_off_defs=feature_off_defs,
                                   poc_sink_calls=(list(poc_args.evidence.get("calls") or [])
                                                   if poc_args is not None and poc_args.measured
                                                   else None))
    res.probes.extend(readings)
    res.app_output.update({f"benign_{k}": v for k, v in output.items()})
    benign = {r.name for r in readings}
    # A feature-off mutant (dead guard, CNP, VCNP) must show the harmless request
    # reaching its raise and nothing else failing: there an unmeasured reading
    # rejects instead of abstaining (#57 review, point 5). So must a VCCA mutant
    # show its sink's arguments unchanged by the attack (#109), and one of the seed's
    # vulnerable functions run on the harmless input (#136, P5): a reading that could
    # not look cannot show the vulnerable code still runs. Where that reading is only
    # recorded (no vulnerable_functions, or the catalogue's library_reach exception),
    # it never decides, measured or not.
    must_measure = ({FEATURE_OFF_HANDLED_PROBE}
                    if not expect_reached and justification in FEATURE_OFF else
                    {SINK_CONSTANT_PROBE, VULN_REACHED_PROBE}
                    if not expect_reached and justification == VCCA
                    else set())
    judged = [r for r in res.probes
              if r.name not in benign or r.measured or r.name in must_measure]
    ok, blocking = _probe_verdict(judged, expect_reached=expect_reached)
    res.detail += "; benign run: " + _probe_summary(readings)
    if not ok:
        res.detail += f"; REJECTED by the benign run: {', '.join(blocking)}"
    res.ok = ok
    return res
