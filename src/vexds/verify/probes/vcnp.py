"""VCNP's own probes (wiki/concepts/mutation-vcnp.md, "Current: the dummy
function", a test decided 2026-10-18). Decisive for a VCNP mutant only and
recorded for every other program, like CNP's `component_absent`, so the checks
#42 settled for the other mutants do not move.

- `vcnp_dummy_reached` (the PoC run): a dummy function executed. The request
  still travels the path to where the vulnerable code was; the code is gone.
  That is the line with VCNIEP, whose call is never reached.
- `vcnp_handled` (the harmless run): the app handled the request; the only
  unhandled error it may raise is the dummy's own (`VexdsVcnpRemoved`).

The runner finds the dummies itself (`dyn._COVERAGE_RUNNER`, `_vcnp_dummies`),
by their shape (vexds.verify.vcnp.is_dummy): no target list crosses into the
container.
"""

from __future__ import annotations

from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult
from vexds.verify.vcnp import ERROR_CLASS


class DummyReachedProbe(Probe):
    """`vcnp_dummy_reached`: a body line of a dummy ran in this run. Unmeasured
    when the runner did not look, or when the image holds no dummy (every
    program but a VCNP mutant)."""

    check_key = "dummy_reached"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "vcnp_dummies_found" not in ctx.trace:
            return self.result(False, measured=False, reason="the runner did not look for dummies")
        found = list(ctx.trace.get("vcnp_dummies_found") or [])
        reached = list(ctx.trace.get("vcnp_dummies_reached") or [])
        if not found:
            return self.result(False, measured=False, reason="no dummy in this image")
        return self.result(bool(reached), found=found, reached=reached)


class HandledButDummyProbe(Probe):
    """`vcnp_handled`: the app handled the harmless input, and every unhandled
    error, if any, is the dummy's. HTTP: the input reached the app and nothing
    else went to the error handler (an error answer is fine). CLI: the process
    exited 0, or exited because of the dummy's error. A hang (no exit code) fails.

    The answer may show the dummy's message: that is the dummy doing its job,
    unlike the dead guard's sentinel text, which `benign_handled` rejects."""

    check_key = "handled_but_dummy"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "unhandled_errors" not in ctx.trace:
            return self.result(False, measured=False, reason="the runner left no trace")
        errors = list(ctx.trace.get("unhandled_errors") or [])
        other = [e for e in errors if e != ERROR_CLASS]
        if ctx.is_http:
            if not ctx.poc_connections:
                return self.result(False, measured=False, errors=errors,
                                   reason="the input never reached the app")
            return self.result(not other, errors=errors, transport="http")
        if not ctx.app_started:
            return self.result(False, measured=False, errors=errors,
                               reason="the app did not start")
        code = ctx.server_exit_code
        exited_ok = code == 0 or (code is not None and ERROR_CLASS in errors)
        return self.result(not other and exited_ok, errors=errors, exit_code=code,
                           transport="cli")
