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

#: What Python says when an `object()` sentinel is used as a value it is not. The
#: dead-guard mutation binds the guarded names to such a sentinel (`_UNSET`); an
#: app that catches the TypeError and answers with its message handled nothing.
SENTINEL_ERRORS = (
    "'object' object",                  # x[k], x.attr, x(), iter(x), bytes(x)
    "type 'object'",                    # len(x), "a" in x
    "Object of type object is not",     # json.dumps of a response holding x
    "'object' and ",                    # x + "s"
    " and 'object'",                    # "s" - x
    '(not "object")',                   # "s" + x
    "instance, object found",           # "".join([x])
    "passed to object.__format__",      # f"{x:>5}"
    "not 'object'",                     # int(x)
    ", not object",                     # open(x), "%d" % x, "".replace(x, ""), json.loads(x), l[x]
    "non-iterable object object",       # a, b = x
    "<object object at ",               # KeyError: d[x], and any repr(x) in an answer
    '(not \\"object\\")',               # "s" + x, inside a JSON answer (json.dumps escapes the quotes)
)


def shows_sentinel_error(text: str | None) -> bool:
    return bool(text) and any(s in text for s in SENTINEL_ERRORS)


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


class RequestHandledProbe(Probe):
    """`benign_handled`: the app handled the harmless input without an unhandled error.

    The coverage runner lists, in the trace's `unhandled_errors`, every exception
    that reached `socketserver.BaseServer.handle_error` (how http.server reports a
    handler that raised) or escaped the app's module. A CLI app must also exit 0.

    For a mutant (`ctx.checks_mutant`) it also fails when the answer shows a
    misused sentinel (`SENTINEL_ERRORS`) and the parent's answer does not: the app
    caught the error and sent it back, so nothing reached the error handler.
    """

    check_key = "request_handled"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "unhandled_errors" not in ctx.trace:
            return self.result(False, measured=False, reason="the runner left no trace")
        errors = list(ctx.trace.get("unhandled_errors") or [])
        if ctx.is_http:
            if not ctx.poc_connections:
                return self.result(False, measured=False, errors=errors,
                                   reason="the input never reached the app")
            if self._sentinel_answer(ctx):
                return self.result(False, errors=errors, transport="http",
                                   reason="the answer shows a misused sentinel")
            return self.result(not errors, errors=errors, transport="http")
        if not ctx.app_started:
            return self.result(False, measured=False, errors=errors,
                               reason="the app did not start")
        code = ctx.server_exit_code
        if self._sentinel_answer(ctx):
            return self.result(False, errors=errors, exit_code=code, transport="cli",
                               reason="the answer shows a misused sentinel")
        return self.result(not errors and code == 0, errors=errors, exit_code=code,
                           transport="cli")

    @staticmethod
    def _sentinel_answer(ctx: ProbeContext) -> bool:
        return (ctx.checks_mutant and shows_sentinel_error(benign_output(ctx))
                and not shows_sentinel_error(ctx.parent_output))


def benign_output(ctx: ProbeContext) -> str:
    """Everything the benign run printed (the PoC client's capture for http, the
    app's stdout for a CLI), its last OUTPUT_CAP characters. The sentinel check
    reads all of it: an error page (`send_error`) puts the message above the last
    line (#42 review). The parent's is recorded the same way (`benign_answer`'s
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
