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
            return self.result(not errors, errors=errors, transport="http")
        if not ctx.app_started:
            return self.result(False, measured=False, errors=errors,
                               reason="the app did not start")
        code = ctx.server_exit_code
        return self.result(not errors and code == 0, errors=errors, exit_code=code,
                           transport="cli")


def benign_answer(ctx: ProbeContext) -> str:
    """The app's answer to the benign input: the PoC client's last printed line
    (http), or the app's own stdout (CLI). "" when there is none."""
    if ctx.is_http:
        lines = [ln for ln in ctx.workdir_text(POC_BENIGN_STDOUT).splitlines() if ln.strip()]
        text = lines[-1] if lines else ""
    else:
        text = ctx.workdir_text(APP_BENIGN_STDOUT)
    return text.strip()[:ANSWER_CAP]


class SameAnswerProbe(Probe):
    """`benign_answer`: the answer to the benign input, and on a mutant, whether it
    equals the parent's (`ctx.expected_answer`). On the parent it only records."""

    check_key = "same_answer"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        answer = benign_answer(ctx)
        if ctx.expected_answer is None:
            return self.result(bool(answer), measured=bool(answer), answer=answer)
        measured = bool(answer) and bool(ctx.expected_answer)
        return self.result(answer == ctx.expected_answer, measured=measured,
                           answer=answer, expected=ctx.expected_answer)
