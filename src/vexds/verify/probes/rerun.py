"""Probes of the follow-up runs: the same PoC against the same app, one thing changed.

The benign run (`poc.py --benign`) and, later, the fixed run (the library at its
fixed version) are full V_dyn runs. Their own effect and liveness probes are
checked first; V_dyn then copies two readings onto the context (`effect_seen`,
`app_ran`) and checks these probes, which only read what that run observed.
"""

from __future__ import annotations

from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult

#: What the runs leave in the workdir (written by verify/dyn.py).
POC_BENIGN_STDOUT = "poc.benign.stdout"
APP_BENIGN_STDOUT = "app.benign.stdout"

#: Answers longer than this are compared and recorded by their first characters.
ANSWER_CAP = 2000
#: The whole benign output a probe reads, the mutant's and the parent's alike (#42 review).
OUTPUT_CAP = 4 * ANSWER_CAP

class NoEffectProbe(Probe):
    """`benign_no_effect`, `fixed_no_effect`: the effect did not appear in this run.

    `triggered` means the check PASSED (no effect). Unmeasured when the app did not
    run and no effect was seen: silence from a program that never ran proves nothing.
    """

    check_key = "no_effect"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        measured = ctx.app_ran or ctx.effect_seen
        return self.result(
            not ctx.effect_seen, measured=measured,
            effect_seen=ctx.effect_seen, app_ran=ctx.app_ran,
            **({} if measured else {"reason": "the app did not run"}))


def server_errors(statuses: list[int]) -> list[int]:
    """The 5xx answers among `statuses`, without 501: http.server sends 501 by
    itself for a method the handler has no `do_<METHOD>` for, e.g. a PoC's GET
    health check against a POST-only app, which is not the app failing."""
    return [s for s in statuses if 500 <= s <= 599 and s != 501]


class RequestHandledProbe(Probe):
    """`benign_handled`: the app handled the harmless input without an unhandled error.

    The coverage runner lists, in the trace's `unhandled_errors`, every exception
    that reached `socketserver.BaseServer.handle_error` (how http.server reports a
    handler that raised) or escaped the app's module. A CLI app must also exit 0.

    An http app must also answer without a server error (#49 point 1): the runner
    records, in `response_statuses`, every status sent through
    `BaseHTTPRequestHandler.send_response`, which sees an error the app catches
    and answers itself with a 500. A 5xx fails the parent and a mutant alike; a
    parent that sent one is rejected, so every admitted parent sent none, and
    comparing a mutant with its parent would add nothing. A server that does not
    go through `send_response` (uvicorn) records no status and is judged on its
    errors only. For the feature-off mutations, which answer a 500 on purpose,
    `feature_off_handled` decides instead (decision
    2026-10-21-feature-off-expected-error).
    """

    check_key = "request_handled"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "unhandled_errors" not in ctx.trace:
            return self.result(False, measured=False, reason="the runner left no trace")
        errors = list(ctx.trace.get("unhandled_errors") or [])
        if ctx.is_http:
            statuses = list(ctx.trace.get("response_statuses") or [])
            if not ctx.poc_connections:
                return self.result(False, measured=False, errors=errors, statuses=statuses,
                                   reason="the input never reached the app")
            failed = server_errors(statuses)
            return self.result(not errors and not failed, errors=errors, statuses=statuses,
                               transport="http",
                               **({"reason": f"the app answered with a server error ({failed[0]})"}
                                  if failed else {}))
        if not ctx.app_started:
            return self.result(False, measured=False, errors=errors,
                               reason="the app did not start")
        code = ctx.server_exit_code
        return self.result(not errors and code == 0, errors=errors, exit_code=code,
                           transport="cli")


def benign_output(ctx: ProbeContext) -> str:
    """Everything the benign run printed (the PoC client's capture for http, the
    app's stdout for a CLI), its last OUTPUT_CAP characters: an error page
    (`send_error`) puts the message above the last line (#42 review). The
    parent's is recorded the same way (`benign_answer`'s
    `output`) and handed to its mutants as `parent_output`."""
    name = POC_BENIGN_STDOUT if ctx.is_http else APP_BENIGN_STDOUT
    return ctx.workdir_text(name).strip()[-OUTPUT_CAP:]


def answer_of(output: str, is_http: bool) -> str:
    """The answer in a benign output: its last printed line (http), or all of it
    (a CLI's stdout), capped. One rule for the mutant's and the parent's."""
    if is_http:
        lines = [ln for ln in output.splitlines() if ln.strip()]
        output = lines[-1] if lines else ""
    return output.strip()[:ANSWER_CAP]


def benign_answer(ctx: ProbeContext) -> str:
    """The app's answer to the benign input. "" when there is none."""
    return answer_of(benign_output(ctx), ctx.is_http)


class SinkArgsProbe(Probe):
    """`benign_sink_args`: the arguments the sink received in the benign run (D5).

    The coverage runner records the first calls of the library's sink function
    while the PoC sends its harmless input (`sink_calls` in the trace): each
    parameter's repr and whether it is a plain literal. That is the value the
    VCCA constant and the IMAE allowlist are built from (taken from the parent's
    benign run). Recorded only. `triggered` = the harmless input reached the sink.
    """

    check_key = "sink_args"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "sink_calls" not in ctx.trace:
            return self.result(False, measured=False,
                               reason="the runner did not capture the sink's arguments")
        calls = list(ctx.trace.get("sink_calls") or [])
        if not calls and not ctx.app_ran:
            return self.result(False, measured=False, reason="the app did not run")
        return self.result(bool(calls), calls=calls,
                           **({} if calls else {"reason": "the harmless input never reached the sink"}))


class ComponentAbsentProbe(Probe):
    """`component_absent`: the CVE'd library cannot be imported in this run's image
    (`importlib.util.find_spec` of its import name is None). Decisive for a
    component_not_present mutant, whose image uninstalls the library; recorded
    for everything else (where it is installed)."""

    check_key = "component_absent"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "component_installed" not in ctx.trace:
            return self.result(False, measured=False, reason="the runner did not check the library")
        installed = bool(ctx.trace["component_installed"])
        return self.result(not installed, installed=installed)


class SameAnswerProbe(Probe):
    """`benign_answer`: the answer to the benign input, and on a mutant, whether it
    equals the parent's, taken from `ctx.parent_output` by the same rule
    (`answer_of`). On the parent it only records; its `output` is what each
    mutant receives as `parent_output`."""

    check_key = "same_answer"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        output = benign_output(ctx)
        answer = answer_of(output, ctx.is_http)
        if ctx.parent_output is None:
            return self.result(bool(answer), measured=bool(answer), answer=answer, output=output)
        expected = answer_of(ctx.parent_output, ctx.is_http)
        measured = bool(answer) and bool(expected)
        return self.result(answer == expected, measured=measured,
                           answer=answer, expected=expected)


def request_calls(ctx: ProbeContext) -> tuple[list[dict], int]:
    """The sink calls this run made while handling the request, and how many it made
    before (the app's startup: ply's `yacc.yacc(outputdir=tempfile.mkdtemp())`, a new
    temp path in every process; #109 review). All of them for a CLI transport."""
    calls = list(ctx.trace.get("sink_calls") or [])
    if ctx.request_started_at is None:
        return calls, 0
    during = [c for c in calls if c.get("t", float("inf")) >= ctx.request_started_at]
    return during, len(calls) - len(during)


def dropped_request_calls(ctx: ProbeContext) -> dict[str, int]:
    """The sink names whose calls the runner stopped recording (past its per-name cap)
    while this run handled the request, with how many it dropped in all: a call there
    was never compared (#124 review). Every drop counts for a CLI transport."""
    out = {}
    for q, d in (ctx.trace.get("sink_calls_dropped") or {}).items():
        if ctx.request_started_at is None or d.get("last_t", float("inf")) >= ctx.request_started_at:
            out[q] = d.get("n", 0)
    return out


class PocSinkArgsProbe(SinkArgsProbe):
    """`poc_sink_args`: the arguments the sink received while the PoC run of a VCCA
    mutant handled the attack (#109), recorded the same way as `benign_sink_args`,
    the app's startup calls left out. Recorded only; its calls go to the benign run,
    where `sink_args_constant` compares them."""

    check_key = "poc_sink_args"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "sink_calls" not in ctx.trace:
            return self.result(False, measured=False,
                               reason="the runner did not capture the sink's arguments")
        calls, startup = request_calls(ctx)
        dropped = dropped_request_calls(ctx)
        if dropped:
            return self.result(False, measured=False, calls=calls, dropped=dropped,
                               reason="the runner dropped sink calls made during the attack")
        return self.result(bool(calls), calls=calls, startup_calls=startup,
                           **({} if calls else {"reason": "the attack never reached the sink"}))


def _call_key(call: dict) -> tuple:
    """A call by its name and each argument's name and full value: the sha256 of the
    whole repr, the repr itself only from a runner that took no hash."""
    return (call.get("qualname"),
            tuple((a.get("name"), a.get("sha256") or a.get("repr")) for a in call.get("args") or []))


class SinkArgsConstantProbe(Probe):
    """`sink_args_constant` (benign run): the sink took the same arguments in the PoC
    run as in the harmless run, i.e. the attack's input did not reach them (#109,
    VCCA's runtime check). Static taint cannot see input that enters inside a
    framework (dtale's `flask.request`), so a VCCA mutant must show it at run time.
    Each call the PoC run recorded must equal (name and full repr, by hash, of every
    argument) one the harmless run recorded; the PoC run must have reached the sink, or the
    vulnerable code did not run and the honest label is VCNIEP. Only the calls made
    while each run handled its request count: a startup call (a fresh temp path) is
    the same code with another per-process value, not the attack's input. Unmeasured
    when either run recorded nothing to compare, or dropped a call made during its
    request (past the runner's per-name cap): a call never seen cannot vouch."""

    check_key = "sink_args_constant"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if ctx.poc_sink_calls is None:
            return self.result(False, measured=False,
                               reason="the PoC run did not capture the sink's arguments")
        if "sink_calls" not in ctx.trace:
            return self.result(False, measured=False,
                               reason="the runner did not capture the sink's arguments")
        if dropped := dropped_request_calls(ctx):
            return self.result(False, measured=False, dropped=dropped,
                               reason="the runner dropped sink calls made during the harmless request")
        poc = list(ctx.poc_sink_calls)
        benign = {_call_key(c) for c in request_calls(ctx)[0]}
        if not poc:
            return self.result(False, reason="the attack never reached the sink")
        differ = [c for c in poc if _call_key(c) not in benign]
        return self.result(not differ, calls=len(poc),
                           **({"differ": differ[:3],
                               "reason": "the sink took other arguments in the PoC run"}
                              if differ else {}))
