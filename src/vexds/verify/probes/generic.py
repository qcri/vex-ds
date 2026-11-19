"""The two probes evaluated for every seed, whatever its CWE.

Neither observes an exploit. `runnable` says the program was alive enough for
"it did not exploit" to mean anything; `library_reach` says the exploit that
did fire went through the real dependency rather than a sink the app
re-implemented locally. Both read signals the coverage runner already emits
into `_vexds_trace.json`, so they add no instrumentation.
"""

from __future__ import annotations

import json
from pathlib import Path

from vexds.spec.models import HARMFUL_ENTRY
from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult


class AppStartedProbe(Probe):
    """`runnable`: the program actually ran.

    STILL TRANSPORT-SPECIFIC, on purpose. The rule is unchanged from the
    pre-probe verdict block:

        http: the server bound its port, or a non-server ran to a clean exit
        CLI : the app executed >=1 line of its OWN code (the app_started
              coverage breadcrumb); the exit code is deliberately ignored,
              because a CLI exploit that crashes the interpreter AFTER firing
              is still a runnable, successful exploit.

    It can only become a genuinely transport-agnostic probe once `app.launch`
    exists (the seed-file split), which is blocked on the frozen
    seed schema. Moving the rule here without generalising it is the point:
    it is now in one place, with one name, instead of inline in the verdict.
    """

    check_key = "app_started"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if ctx.is_http:
            started = bool(ctx.port_up) or ctx.server_exit_code == 0
        else:
            started = bool(ctx.app_started)
        return self.result(
            started,
            transport="http" if ctx.is_http else "cli",
            port_up=bool(ctx.port_up),
            app_started=bool(ctx.app_started),
            server_exit_code=ctx.server_exit_code,
        )


class LibraryReachProbe(Probe):
    """`library_reach`: the CVE'd library's own vulnerable function executed.

    `triggered` is `library_function_reached` -- the signal that gates the
    affected verdict unless probes.yaml lists the seed under `exceptions:`.
    `library_file_reached` (any line of the package ran) is the weaker
    companion and rides along as evidence.

    `measured=False` when the seed declares no `library_reach_file`: the
    coverage runner then skips the whole computation and reports False, which
    means "not measured", NOT "not reached". Conflating the two is exactly the
    reading error wiki/concepts/vdyn-flow.md warns about for the pyyaml
    transitive seed.
    """

    check_key = "library_function_reached"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        measured = bool(ctx.spec.library_reach_file)
        return self.result(
            bool(ctx.library_function_reached),
            measured=measured,
            library_file_reached=bool(ctx.library_file_reached),
            library_reach_file=ctx.spec.library_reach_file,
            library_reach_function=ctx.spec.library_reach_function,
            files_covered=list(ctx.trace.get("library_files_covered") or [])[:8],
        )


#: The file the PoC audit runner (verify/dyn.py::_POC_AUDIT_RUNNER) records into.
POC_TRACE_FILE = "_vexds_poc_trace.jsonl"


class PocClientProbe(Probe):
    """`poc_client`: the PoC stayed a client.

    The PoC is the attacker. It may talk to the app, but it must not create the
    exploit's effect itself (write a file) or drive a process (spawn, exec, load
    native code): the effect probe reads a filesystem the script and the app
    share, so it cannot tell who wrote a file. The PoC runs under an audit hook
    (decision 16 of wiki/decisions/2026-09-30-synth-targets.md) that appends each
    flagged event to a trace; this probe reads it.

    `triggered` means the property HOLDS -- no violation. It carries the
    `decides_affected` role, decisive on the AFFECTED direction only: a
    not_affected verdict judges the app, not the script.

    `measured=False` when the runner left no trace (it never started), which can
    only reject: a script that could not be watched is not vouched for.
    """

    check_key = "poc_client"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        raw = ctx.workdir_text(POC_TRACE_FILE)
        started = finished = False
        violations: list[dict] = []
        allowed: list[dict] = []
        for line in raw.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            started = started or bool(rec.get("started"))
            finished = finished or bool(rec.get("finished"))
            if "event" in rec:
                violations.append({"event": rec["event"], "target": rec.get("target", "")})
            elif "allowed_native" in rec:
                allowed.append({"native": rec["allowed_native"], "library": rec.get("library", "")})
        extra: dict = {}
        holds = started and not violations
        if allowed:
            # The seed's library loaded native code in the PoC (to build its payload):
            # that code can write a file without an audit event, so the effect counts
            # only with code execution seen in the APP, raised from inside the seed's
            # library (`via_lib`): a helper process the app starts on its own (dtale's
            # lscpu, fc-list) does not count (decision 2026-11-05-poc-native-lib).
            app_exec = _app_exec_events(ctx)
            extra = {"allowed_native": allowed[:5], "app_exec_events": app_exec[:5]}
            holds = holds and bool(app_exec)
        return self.result(
            holds,
            measured=started,
            finished=finished,
            n_violations=len(violations),
            violations=violations[:20],
            **extra,
        )


#: App-side audit events that show code ran in the app (an unpickled global, a
#: spawned process, an exec): what an allowed native load in the PoC requires, when
#: the runner marked them `via_lib` (raised with the seed library on the stack).
APP_EXEC_EVENTS = frozenset({"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                             "os.spawn", "os.fork", "os.forkpty", "pickle.find_class"})


#: A `pickle.find_class` is only a global LOOKUP: unpickling an OrderedDict raises one
#: too, and a plain bound method resolves `builtins.getattr`. It counts as code
#: execution only when the global it resolves runs code or starts a process (#105
#: review, narrowed in Jawed's second review): one of these builtins; an exec, spawn or
#: system function of `os`/`posix`/`nt` (not `os.path.join` or `os.getpid`); or
#: anything from a module whose purpose is running code or processes.
EXEC_BUILTINS = frozenset({"exec", "eval", "compile", "__import__", "breakpoint"})
OS_MODULES = frozenset({"os", "posix", "nt"})
OS_EXEC_NAMES = frozenset({"system", "popen", "startfile", "fork", "forkpty"})
OS_EXEC_PREFIXES = ("exec", "spawn", "posix_spawn")
EXEC_MODULES = frozenset({"subprocess", "pty", "runpy", "importlib", "ctypes", "code", "codeop",
                          "commands", "popen2"})


def _runs_code(event: str, target: str) -> bool:
    if event != "pickle.find_class":
        return True
    module, _, name = str(target).rpartition(".")
    if module in ("builtins", "__builtin__"):
        return name in EXEC_BUILTINS
    if module in OS_MODULES:
        return name in OS_EXEC_NAMES or name.startswith(OS_EXEC_PREFIXES)
    return module.split(".")[0] in EXEC_MODULES


def _app_exec_events(ctx: ProbeContext) -> list[dict]:
    out = []
    for line in ctx.workdir_text(APP_AUDIT_FILE).splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if (isinstance(rec, dict) and rec.get("event") in APP_EXEC_EVENTS and rec.get("via_lib")
                and _runs_code(rec["event"], rec.get("target", ""))):
            out.append({"event": rec["event"], "target": rec.get("target", "")})
    return out


#: The file the coverage runner (verify/dyn.py::_COVERAGE_RUNNER) records the APP's
#: audited events into.
APP_AUDIT_FILE = "_vexds_app_audit.jsonl"


class AppAuditProbe(Probe):
    """`app_audit`: what the APP did that is worth knowing -- spawned a process,
    exec'd, unpickled, or opened a network connection.

    DIAGNOSTIC ONLY: the registry gives it the `recorded` role, so it is
    recorded and never decides. It cannot decide: a correct
    `vulnerable_code_cannot_be_controlled_by_adversary` mutant still calls
    subprocess, so requiring it would reject a legitimately not_affected program
    (decision 3 of wiki/decisions/2026-09-29-vdyn-rework.md). Its value is to
    explain a failure -- did the exploit reach `pickle.find_class`, did the sink
    spawn the shell, did the SSRF connect -- after a run has produced data.

    `triggered` means the app did at least one audited thing. `measured=False`
    when the runner left no record, which can only mean "no reading".
    """

    check_key = "app_audit"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        raw = ctx.workdir_text(APP_AUDIT_FILE)
        started = finished = False
        total = 0
        events: list[dict] = []
        by_event: dict[str, int] = {}
        for line in raw.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            started = started or bool(rec.get("started"))
            if rec.get("finished"):
                finished = True
                total = int(rec.get("n") or 0)
            if "event" in rec:
                events.append({"event": rec["event"], "target": rec.get("target", "")})
                by_event[rec["event"]] = by_event.get(rec["event"], 0) + 1
        return self.result(
            bool(events),
            measured=started,
            finished=finished,
            n_events=max(total, len(events)),
            by_event=by_event,
            events=events[:20],
        )


# ---------------------------------------------------------------------------
# poc_delivered: did the PoC's input actually reach the app?
# ---------------------------------------------------------------------------

#: Where V_dyn records a payload builder's run (`dyn.POC_BUILD_STATUS`).
_BUILD_STATUS_FILE = "poc.build.json"


def tcp_passive_opens(net_dir: str = "/proc/net") -> int | None:
    """How many TCP connections listeners in this network namespace have accepted
    so far, from the kernel's own counter (`PassiveOpens` in /proc/net/snmp), or
    None when it cannot be read.

    V_dyn reads it before and after the PoC client runs; a difference means
    something reached a listener (in the sandbox, the app's) during that window.
    It is a counter on purpose. Reading the connection table afterwards is not
    reliable: a client that closes without reading the response, as urllib does,
    ends the connection with a reset and leaves no entry behind. A connection
    that was refused, or that the PoC never opened, does not move the counter.
    The sandbox container has its own network namespace, so nothing else counts."""
    try:
        rows = [ln.split() for ln in (Path(net_dir) / "snmp").read_text().splitlines()
                if ln.startswith("Tcp:")]
        return int(dict(zip(rows[0][1:], rows[1][1:]))["PassiveOpens"])
    except (OSError, IndexError, KeyError, ValueError):
        return None


class PocDeliveredProbe(Probe):
    """`poc_delivered`: the PoC's input reached the app.

    http: a listener accepted a TCP connection while the PoC client ran
    (`ctx.poc_connections`, the change in the kernel's accepted-connection counter
    between V_dyn's readiness check and the end of the client). A connection the
    PoC merely attempted, to a dead port or before the app listened, does not count.
    CLI: the payload builder printed a non-empty payload, which V_dyn then placed
    into the app (V_dyn's `poc.build.json`: status `ok`).

    It decides not_affected, like `runnable`: that verdict needs it, because "no
    effect" only means something when the attack was delivered. Before this probe a
    PoC that crashed on its first line, posted to the wrong port, or did not exist
    confirmed every not_affected mutant (PR #33 review). The affected verdict does
    not read it: the effect itself proves delivery.

    It does NOT ask whether the script exited cleanly. Against a correct
    not_affected mutant the app may answer 500 and the PoC may rightly exit 1.
    `measured=False` when there is nothing to read; that can only reject.
    """

    check_key = "poc_delivered"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if ctx.is_http:
            seen = ctx.poc_connections
            return self.result(
                bool(seen), measured=seen is not None, transport="http",
                accepted_connections=seen)
        name = _BUILD_STATUS_FILE.replace("poc.", "poc.benign.", 1) if ctx.benign else _BUILD_STATUS_FILE
        try:
            info = json.loads(ctx.workdir_text(name) or "{}")
        except ValueError:
            info = {}
        status, size = info.get("status"), int(info.get("bytes") or 0)
        return self.result(
            status == "ok" and size > 0, measured=bool(info), transport="cli",
            builder_status=status, payload_bytes=size)


class LibraryNotReachedProbe(Probe):
    """`library_not_reached`: the CVE'd library's vulnerable function did NOT run in
    this run (`library_reach` read the other way). Decisive for a dead-guard
    (VCNIEP) or CNP mutant (#109): the library must not be reached by a path the
    app's call sites do not show, e.g. a second route into it. Unmeasured when
    the seed declares no `library_reach_file`."""

    check_key = "library_not_reached"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        measured = bool(ctx.spec.library_reach_file)
        return self.result(
            not ctx.library_function_reached,
            measured=measured,
            library_file_reached=bool(ctx.library_file_reached),
            library_reach_file=ctx.spec.library_reach_file,
            library_reach_function=ctx.spec.library_reach_function,
            **({} if measured else {"reason": "the seed names no library_reach_file"}))


class VulnerableFunctionReachedProbe(Probe):
    """`vulnerable_function_reached` (benign run): the seed's vulnerable code ran on
    the harmless input (#136, P5). A VCCA mutant keeps the vulnerable code running
    with a constant; reaching the entry point is not enough when the constant takes a
    path that never enters the vulnerable code (pyyaml: `b'hello: world\\nfoo: 42\\n'`
    reaches `load` but no `FullConstructor.construct_python_*`, which only a
    `!!python/` tag calls).

    The runner looks each of the seed's `vulnerable_functions` up by its file inside
    site-packages and its exact qualname (class, then method). What counts as run
    depends on the seed's `harmful_calls` (#143 review, Jawed 2026-11-19):

    - a list of call names: one of those calls' lines ran. The runner finds, inside
      each def, the calls whose callee's dotted text equals a name and reads coverage's
      line data (`VEXDS_HARMFUL_CALLS`, `trace.harmful_calls_found` / `_reached`).
      Entering the function is not enough: titiler's `_process_gen` is entered with
      `gens=[]`, so its loop body, `jinja2.Template(...)`, never runs. A name found in
      none of the defs leaves the reading unmeasured (the seed or the installed
      library is not what was read).
    - `entry`: the harm runs on every path through the function, so a jump into one
      of the defs (coverage's arc data, the test `library_reach` uses;
      `trace.vulnerable_functions_found` / `_reached`) is the test.
    - absent: unmeasured. The build refuses VCCA for such a seed; nothing here falls
      back to the entry test.

    Unmeasured also when the seed lists no vulnerable_functions, the runner did not
    look, none of the defs exists in the installed library, or the app did not run."""

    check_key = "vulnerable_function_reached"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        loc = ctx.seed.cve.location
        listed = [f"{f.file}:{f.function}" for f in loc.vulnerable_functions]
        if not listed:
            return self.result(False, measured=False,
                               reason="the seed lists no vulnerable_functions")
        harmful = loc.harmful_calls
        if harmful is None:
            return self.result(False, measured=False, listed=listed,
                               reason="the seed gives no sink.harmful_calls (the calls where the "
                                      "harm runs, or `entry`); VCCA is refused for it at build")
        if "vulnerable_functions_found" not in ctx.trace:
            return self.result(False, measured=False, listed=listed,
                               reason="the runner did not look for the vulnerable functions")
        found = list(ctx.trace.get("vulnerable_functions_found") or [])
        entered = list(ctx.trace.get("vulnerable_functions_reached") or [])
        missing = [f for f in listed if f not in found]
        if not found:
            return self.result(False, measured=False, listed=listed,
                               reason="none of the vulnerable functions is in the installed library")
        if harmful == HARMFUL_ENTRY:
            if not entered and not ctx.app_ran:
                return self.result(False, measured=False, found=found, measured_by="entry",
                                   reason="the app did not run")
            return self.result(
                bool(entered), measured_by="entry", reached=entered, found=found,
                **({"missing": missing} if missing else {}),
                **({} if entered else {"reason": "no vulnerable function ran on the harmless input"}))
        evidence = {"measured_by": "harmful_calls", "harmful_calls": list(harmful),
                    "found": found, "entered": entered,
                    **({"missing": missing} if missing else {})}
        if "harmful_calls_found" not in ctx.trace:
            return self.result(False, measured=False, **evidence,
                               reason="the runner did not look for the harmful calls")
        sites = {f: list(v) for f, v in (ctx.trace.get("harmful_calls_found") or {}).items()}
        hit = {f: list(v) for f, v in (ctx.trace.get("harmful_calls_reached") or {}).items() if v}
        evidence.update(harmful_calls_found=sites, harmful_calls_reached=hit)
        seen = {site.rsplit(" ", 1)[-1] for v in sites.values() for site in v}
        absent = [n for n in harmful if n not in seen]
        if absent:
            return self.result(False, measured=False, **evidence, calls_not_found=absent,
                               reason=f"harmful call(s) {', '.join(absent)} not found in any of the "
                                      "vulnerable functions in the installed library")
        if not hit and not ctx.app_ran:
            return self.result(False, measured=False, **evidence, reason="the app did not run")
        return self.result(
            bool(hit), **evidence,
            **({} if hit else {"reason": "no harmful call's line ran on the harmless input"
                                         + (" (the function was entered)" if entered else "")}))
