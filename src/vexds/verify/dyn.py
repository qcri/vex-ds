"""V_dyn: exploitability by running the PoC in the sandbox under coverage instrumentation.

Split out of the former single verify.py; see vexds.verify for the full contract.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path
from vexds.spec.models import POC_ROLE_CLIENT, Seed, VDynSpec, poc_role
from vexds.sandbox import Sandbox, wait_for_port, wait_for_port_free
from vexds.verify.probes import (
    ROLE_ATTRIBUTION,
    ROLE_LIVENESS,
    ROLE_REQUIRED,
    POC_TRACE_FILE,
    Probe,
    ProbeContext,
    ProbeResult,
    probes_for,
)


_SIGTERM_TRACE_GRACE_S = 15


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
    #: (most decisive first). `side_effect_observed` above is the `required`
    #: probe's reading, kept as a top-level field because the DB schema, the
    #: paper tables and every existing caller read it there.
    probes: list[ProbeResult] = field(default_factory=list)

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

        affected:      every `required` probe triggered, and every
                       `attribution` probe triggered.   (liveness NOT checked)
        not_affected:  every `liveness` probe triggered, and NO `required`
                       probe triggered.                 (attribution NOT checked)

    `supporting` probes never enter either branch. Returns the verdict and the
    names of the probes that decided against it, so the detail string can say
    which property broke instead of just pass/fail.
    """
    def _by(role: str) -> list[ProbeResult]:
        return [r for r in results if r.role == role]

    if expect_reached:
        blocking = [
            r.name for r in _by(ROLE_REQUIRED) + _by(ROLE_ATTRIBUTION)
            if not r.triggered
        ]
        return (not blocking), blocking
    dead = [r.name for r in _by(ROLE_LIVENESS) if not r.triggered]
    if dead:
        return False, dead
    fired = [r.name for r in _by(ROLE_REQUIRED) if r.triggered]
    return (not fired), fired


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

    cov = coverage.Coverage(branch=False, include=["*"], data_file=None)

    def _func_executed_in(fname, funcname, executed):
        # coverage.py CoverageData exposes only line-level info; map lines back
        # to function names via the source file. True iff a def/async-def named
        # `funcname` in `fname` has >=1 executed line.
        try:
            with open(fname) as fh:
                src = fh.read()
        except OSError:
            return False
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == funcname:
                lo = node.lineno
                hi = getattr(node, "end_lineno", lo)
                if any(lo <= ln <= hi for ln in executed):
                    return True
        return False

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
    # would NEVER be recorded and require_library_reach would false-reject a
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
            executed = set(data.lines(fname) or [])
            if _func_executed_in(fname, LOCATION_FUNC, executed):
                reached = True
                break
        # CLI liveness breadcrumb (see _completed above). The app "started" if it
        # ran its module body to completion OR its location function executed --
        # i.e. it got past import and into its own logic. A crash during
        # import/top-level satisfies neither, so a broken mutant is non-runnable;
        # an app whose main ran (even one the exploit later crashes) satisfies the
        # second disjunct and stays runnable regardless of exit code.
        app_started = bool(_completed[0] or reached)
        # library reachability (gates the affected verdict when the seed sets
        # require_library_reach): did the CVE'd library's own vulnerable function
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
                if LIBREACH_FUNC and _func_executed_in(fname, LIBREACH_FUNC, executed):
                    library_function_reached = True
        try:
            with open(OUT, "w") as fh:
                json.dump({
                    "location_reached": bool(reached),
                    "app_started": bool(app_started),
                    "library_file_reached": bool(library_file_reached),
                    "library_function_reached": bool(library_function_reached),
                    "library_files_covered": library_files_covered,
                }, fh)
        except Exception:
            pass

    def _on_sigterm(signum, frame):
        _emit()
        os._exit(0)

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except Exception:
        pass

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
    finally:
        _emit()
    """
).strip()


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
# Every seed is attacked through ONE path: V_dyn runs a `poc.py` CLIENT. A
# transitive `app:` seed ships its own proven exploit script; every other seed
# gets one generated here from the stored payload + transport, so a seed that
# still carries a `poc_body` string keeps its exact previous behaviour. See
# wiki/suggestions/poc-form.md and the "poc.py client contract" section of
# wiki/concepts/vdyn-flow.md.
# --------------------------------------------------------------------------

#: The client script V_dyn runs. Listed in `progstore.POC_SCRIPTS`, so it is
#: never a mutation target and never shown to a VEX generator.
POC_CLIENT = "poc.py"
#: What the client saw, captured beside it in the workdir (design point D).
POC_STDOUT = "poc.stdout"
POC_STDERR = "poc.stderr"
POC_NONCE = "poc.nonce"

#: Upper bound on the client's own run, matching the previous fixture-poc cap.
_POC_CLIENT_CAP_S = 20

#: A payload may carry this token; the client substitutes the run's VEXDS_NONCE
#: for it at delivery time. No stored seed payload contains it, so for every
#: existing dataset the substitution is inert and old datasets replay unchanged.
NONCE_TOKEN = "__VEXDS_NONCE__"


def _delivery_declaration(seed: Seed) -> dict:
    """How the app must be reached, as the PoC client sees it.

    THE ONE PLACE in V_dyn that reads the seed's delivery fields. The seed
    schema is frozen while the seed YAML is split into app/poc/verifier files;
    when `app.launch` lands (wiki/suggestions/poc-form.md §B) it replaces the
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


_GENERATED_POC_CLIENT = textwrap.dedent(
    '''
    """Generated by V_dyn (vexds/verify/dyn.py) for a seed that ships no poc.py.

    A CLIENT, not a driver. V_dyn has already launched app.py under its coverage
    runner and that traced process is what produces `library_function_reached`;
    this script must never start, restart or install the app.

    Its delivery declaration arrives in the environment, so the template is fixed
    and no payload is ever interpolated into source:

      VEXDS_POC_SPEC     JSON {transport, method, path, content_type, port}
      VEXDS_POC_BODY     path to the stored payload (poc.body)
      VEXDS_POC_PORT_UP  "1" when V_dyn saw the app bind its port
      VEXDS_NONCE        this run's nonce, substituted for __VEXDS_NONCE__

    `--benign` sends the same shape of interaction carrying no attack payload,
    for a no-exploit baseline. Stdlib only. The exit code is NOT the oracle.
    """
    import json
    import os
    import sys
    import urllib.request

    NONCE_TOKEN = "__VEXDS_NONCE__"
    READ_CAP = 65536


    def payload():
        """The attacker input, built at RUN time -- so a binary or computed
        payload needs no encoding round-trip through the seed."""
        path = os.environ.get("VEXDS_POC_BODY", "")
        body = ""
        if path and os.path.exists(path):
            with open(path, "r") as fh:
                body = fh.read()
        return body.replace(NONCE_TOKEN, os.environ.get("VEXDS_NONCE", ""))


    def main():
        benign = "--benign" in sys.argv[1:]
        spec = json.loads(os.environ.get("VEXDS_POC_SPEC") or "{}")
        transport = spec.get("transport")
        if transport != "http":
            # stdin/argv/file/env: the payload is already in the app's stdin,
            # argv or environment. V_dyn wires those at launch because it owns
            # the process handle, so there is nothing for a client to push.
            print("no-op: transport %r is wired at launch" % (transport,))
            return
        if os.environ.get("VEXDS_POC_PORT_UP") != "1":
            # The server never bound its port; V_dyn judges it by exit code.
            print("no-op: server port never came up")
            return
        data = b"" if benign else payload().encode("utf-8")
        req = urllib.request.Request(
            url="http://127.0.0.1:%s%s" % (spec["port"], spec["path"]),
            data=data,
            method=spec["method"],
            headers={"Content-Type": spec["content_type"]},
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                print("response %s" % (resp.status,))
                sys.stdout.write(resp.read(READ_CAP).decode("utf-8", "replace"))
        except Exception as exc:
            # The payload often crashes the server. That is fine: the coverage
            # trace and the side-effect marker, not this response, are the
            # oracle, so a lost response falls through to the side-effect check.
            print("request error: %r" % (exc,))


    if __name__ == "__main__":
        main()
    '''
).lstrip()


#: The runner every poc.py goes through, and the file it records into (decision
#: 16 of wiki/decisions/2026-09-30-synth-targets.md).
POC_RUNNER_FILE = "_vexds_poc_runner.py"

_POC_AUDIT_RUNNER = textwrap.dedent(
    '''
    """Run a poc.py under Python's audit hook and record what it did.

    The PoC is the ATTACKER: it may talk to the app, but it must not create the
    exploit's effect itself or drive the process. The effect probe reads the
    container's shared filesystem and cannot tell who wrote a file, so this
    watches the script instead. Only this process is hooked, never the app (the
    app legitimately writes the exploit's file).

    Every flagged event is appended to VEXDS_POC_TRACE as one JSON line the moment
    it happens, so a script that is later killed on its timeout still leaves its
    record. Network I/O, reading files and printing are never flagged.
    """
    import json, os, runpy, sys

    SCRIPT = os.environ["VEXDS_POC_SCRIPT"]
    TRACE = os.environ["VEXDS_POC_TRACE"]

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
    })
    _MAX = 50
    _state = {"n": 0, "busy": False}


    def _hook(event, args):
        if _state["busy"]:
            return
        if event == "open":
            path, mode, flags = args
            writes = bool(mode) and any(c in str(mode) for c in "wax+")
            if not writes and isinstance(flags, int):
                writes = bool(flags & _WRITE_FLAGS)
            if not writes:
                return
            target = path
        elif event in _FLAGGED:
            target = args[0] if args else ""
        else:
            return
        _state["busy"] = True
        try:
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


def _materialize_poc_client(sandbox: Sandbox, seed: Seed) -> Path:
    """The `poc.py` V_dyn will run.

    A script already in the workdir wins and is NEVER overwritten: a fixture's
    own proven exploit, or one the synthesizer wrote for this program (design
    point 2, wiki/decisions/2026-09-30-synth-targets.md). Many real exploits
    build their payload at run time (a pickle gadget, a computed SSTI) in a way
    no static `poc.body` can carry. Only when there is none is the generated
    template written.

    The generated template is itself left in the workdir, and the workdir is
    reused for the next program of the same seed (every mutant, every
    obfuscation). So "a script exists" must not be read as "the seed ships one":
    the template written for the previous program is recognised by its content
    and replaced, which keeps a payload-string seed on the template for every
    program rather than only the first.
    """
    script = sandbox.workdir / POC_CLIENT
    if script.exists() and script.read_text() != _GENERATED_POC_CLIENT:
        return script
    script.write_text(_GENERATED_POC_CLIENT)
    return script


def _stage_audit_runner(sandbox: Sandbox) -> Path:
    runner = sandbox.workdir / POC_RUNNER_FILE
    runner.write_text(_POC_AUDIT_RUNNER)
    return runner


def _audit_env(sandbox: Sandbox, script: Path) -> dict[str, str]:
    """Which script the audit runner runs, and where it records. The previous
    program's trace is removed first: a run that never reached the runner must
    read as UNMEASURED, not inherit the last program's clean record."""
    trace = sandbox.workdir / POC_TRACE_FILE
    try:
        trace.unlink(missing_ok=True)
    except OSError:
        pass
    return {"VEXDS_POC_SCRIPT": str(script), "VEXDS_POC_TRACE": str(trace)}


def has_payload_builder(sandbox: Sandbox) -> bool:
    """True when the workdir holds a synthesized (or fixture) poc.py, as opposed
    to nothing or the generated template. For the CLI transports that script is a
    payload BUILDER (decision 15); without one the stored `poc.body` is used."""
    script = sandbox.workdir / POC_CLIENT
    return script.is_file() and script.read_text() != _GENERATED_POC_CLIENT


#: Bounds on the payload builder, as the client has `_POC_CLIENT_CAP_S`.
_POC_BUILDER_CAP_S = 10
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
        if not has_payload_builder(sandbox):
            status = "no-script"
        else:
            proc = sandbox.popen_python(
                _stage_audit_runner(sandbox),
                args=["--benign"] if benign else None,
                env={
                    **_audit_env(sandbox, script),
                    "VEXDS_POC_SPEC": json.dumps(_delivery_declaration(seed)),
                    "VEXDS_POC_PORT_UP": "0",
                    "VEXDS_NONCE": nonce,
                },
                cwd=sandbox.workdir,
                text=False,
            )
            try:
                payload, err = proc.communicate(timeout=_POC_BUILDER_CAP_S)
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
            (sandbox.workdir / name).write_bytes(data)
        except OSError:
            pass
    try:
        (sandbox.workdir / POC_BUILD_STATUS).write_text(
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
        script = _materialize_poc_client(sandbox, seed)
        env = {
            **_audit_env(sandbox, script),
            "VEXDS_POC_SPEC": json.dumps(_delivery_declaration(seed)),
            "VEXDS_POC_BODY": str(sandbox.workdir / "poc.body"),
            "VEXDS_POC_PORT_UP": "1" if port_up else "0",
            # (C) Run-time nonce. A script can embed it in the payload it builds,
            # so a probe can tell THIS run's effect from a stale marker. Injected
            # at run time rather than baked into a stored payload, so old datasets
            # replay unchanged. A seed-shipped poc.py that ignores it is fine.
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
            timeout=min(seed.verification.v_dyn.timeout_seconds, _POC_CLIENT_CAP_S))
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
            (sandbox.workdir / name).write_text(_as_text(text))
        except OSError:
            pass


# --------------------------------------------------------------------------
# (4/10/11) CHECK and VERDICT
#
# `_extract_ssrf_port` used to live here. It parsed the first http(s) URL out
# of the PoC payload text and listened on whatever port it found, on the theory
# that Synth might have chosen a port the seed did not declare. It is gone:
# `verification.v_dyn.canary_port` is now authoritative
# (probes/net.py::CanaryHttpHitProbe). The port is a hard constraint of the
# synth contract and the payload is generated against that same contract, so a
# payload disagreeing with `canary_port` is a broken sample that should fail
# loudly rather than be accommodated by moving the oracle to wherever the
# payload points -- which also meant the thing under test got to choose where
# the witness listened. Both committed datasets store
# `http://127.0.0.1:9302/pwn` against `canary_port: 9302`, so the resolved port
# is unchanged and the replacement is parity-neutral.
#
# `_start_ssrf_canary` moved verbatim to probes/net.py.
# --------------------------------------------------------------------------


def v_dyn(
    sandbox: Sandbox,
    seed: Seed,
    *,
    expect_reached: bool,
) -> VDynResult:
    spec: VDynSpec = seed.verification.v_dyn
    app_path = sandbox.workdir / "app.py"
    runner_path = sandbox.workdir / "_vexds_runner.py"
    trace_path = sandbox.workdir / "_vexds_trace.json"
    runner_path.write_text(_COVERAGE_RUNNER)

    is_http = poc_role(seed) == POC_ROLE_CLIENT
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
    probes: list[Probe] = probes_for(seed)
    ctx = ProbeContext(
        sandbox=sandbox,
        seed=seed,
        spec=spec,
        workdir=sandbox.workdir,
        nonce=nonce,
        is_http=is_http,
        expect_reached=expect_reached,
    )
    for p in probes:
        try:
            p.prepare(ctx)
        except Exception:
            # Same rule as PoC staging: a probe that fails to set itself up
            # reports an un-triggered (or unmeasured) reading later; it must
            # never take the oracle down.
            pass

    # The PoC body: attacker input, delivered via the seed's transport channel.
    poc_file = sandbox.workdir / "poc.body"
    poc_body = poc_file.read_text() if poc_file.exists() else ""

    env = {
        "VEXDS_APP_PATH": str(app_path),
        "VEXDS_TRACE_PATH": str(trace_path),
        "VEXDS_LOCATION_FILE_SUB": spec.location_filename_substring,
        "VEXDS_LOCATION_FUNC": spec.location_function_name,
        # measurement-only (library reachability diagnostic); "" => runner skips.
        "VEXDS_LIBREACH_FILE_SUB": spec.library_reach_file or "",
        "VEXDS_LIBREACH_FUNC": spec.library_reach_function or "",
    }

    # --- CLI payload wiring (non-http transports) -----------------------------
    # For stdin/argv/file/env the payload does not arrive over a socket; it is
    # placed into the child's stdin, argv, or environment. The HTTP path below
    # is untouched, so http seeds are byte-identical to before.
    stdin_mode = None
    placement: CliPlacement | None = None
    builder_ran = False
    if not is_http:
        payload_bytes = poc_body.encode("utf-8")
        # The payload comes from the PoC run as a BUILDER (decision 15), before
        # the app exists. A program with no synthesized/fixture script falls back
        # to the stored `poc.body`, so old datasets replay unchanged.
        if has_payload_builder(sandbox):
            payload_bytes, _build_status = _run_poc_payload(sandbox, seed, nonce=nonce)
            builder_ran = True
        placement = _place_cli_payload(seed, payload_bytes, sandbox.workdir)
        env.update(placement.env)
        if placement.stdin is not None:
            stdin_mode = subprocess.PIPE

    # (B) Pre-launch guard (http only): a prior verify in the same sandbox reuses
    # the same fixed port; if its listening socket has not been released yet, this
    # launch would fail with EADDRINUSE and be misjudged "did not run". A CLI app
    # binds no port, so this guard is skipped for CLI transports.
    if is_http:
        wait_for_port_free("127.0.0.1", seed.synth.expected_port, timeout_s=10.0)

    proc = sandbox.popen_python(runner_path, env=env, stdin=stdin_mode)
    server_exit: int | None = None
    location_reached = False
    app_started = False
    stderr_tail = ""
    t0 = time.monotonic()

    # Liveness signal (http only). A server that binds its port has demonstrably
    # started (imports resolved, handler constructed) *before* any payload is
    # sent, so this is independent of whether the exploit fires. The budget is
    # generous because a cold first launch pays for importing coverage + the
    # target library before it can bind; too short a window turns a slow start
    # into a spurious "did not run". For CLI transports there is no port; the
    # "runnable" signal comes from the app_started coverage breadcrumb instead.
    port_up = (
        wait_for_port("127.0.0.1", seed.synth.expected_port, timeout_s=8.0)
        if is_http else False
    )

    # --- (7) DELIVER: one path for every seed ---------------------------------
    # Run a poc.py CLIENT. The script in the workdir when there is one (a fixture's
    # own, or one synthesized for this program), otherwise the template generated
    # from the stored payload + transport, so a
    # seed that still carries a poc_body string behaves exactly as before. The
    # client never launches app.py -- V_dyn's coverage runner owns that, and it
    # is what produces library_function_reached.
    #
    # A seed-shipped script runs regardless of the expected_port probe: it
    # hardcodes its OWN port (which may differ from synth.expected_port) and
    # self-waits for health. The generated client is the one that honours
    # VEXDS_POC_PORT_UP, reproducing the previous `if port_up:` guard.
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

        # A CLI payload builder already ran, BEFORE launch, above. Only the http
        # client -- or the no-op template reply for a non-http seed with no
        # script -- runs here, after launch.
        if not builder_ran:
            _run_poc_client(sandbox, seed, port_up=bool(port_up), nonce=nonce)

        # Give the trace a moment to land, then end the run.
        try:
            proc.wait(timeout=spec.timeout_seconds)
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
            _out, _err = proc.communicate(timeout=2)
            if _err:
                lines = [ln for ln in _err.strip().splitlines() if ln.strip()]
                stderr_tail = lines[-1][:200] if lines else ""
        except Exception:
            pass
        # (A) Block until the server's listening socket is actually released, so
        # a rapid next verify in the same sandbox doesn't race it (EADDRINUSE).
        # CLI transports bind no port, so this wait is skipped for them.
        if is_http:
            wait_for_port_free("127.0.0.1", seed.synth.expected_port, timeout_s=10.0)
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

    results: list[ProbeResult] = []
    for p in probes:
        try:
            results.append(p.check(ctx))
        except Exception as exc:
            # A probe that cannot read its own channel is unmeasured, never a
            # silent pass: `measured=False` forces `triggered=False`, so a
            # required probe that broke rejects an affected program rather than
            # admitting it.
            results.append(
                ProbeResult(
                    name=p.name, family=p.family, role=p.role,
                    triggered=False, measured=False,
                    evidence={"error": f"{type(exc).__name__}: {exc}"[:200]},
                )
            )

    # The `required` probe's reading is what `side_effect_observed` has always
    # meant: "the seed's exploit witness fired". Kept as a top-level field
    # because the DB schema, the paper tables and every existing caller read it
    # there; with one required probe per seed this is exactly the old value.
    side_effect = any(r.triggered for r in results if r.role == ROLE_REQUIRED)
    runnable = all(r.triggered for r in results if r.role == ROLE_LIVENESS)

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
            f"affected: required+attribution probes must all trigger; "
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
            "not_affected: program ran and no required probe triggered"
            if ok else
            f"not_affected REJECTED: required probe(s) triggered: "
            f"{', '.join(blocking)}"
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
    )


def load_poc_body(workdir: Path) -> str:
    return (workdir / "poc.body").read_text()
