"""The feature-off mutations' probes (wiki/decisions/2026-10-21-feature-off-expected-error.md).

The dead guard (VCNIEP) and CNP turn the app's feature off with a deliberate
`raise NotImplementedError("feature disabled")` (verify/feature_off.py). Decisive
for those mutants, recorded for every other program:

- `feature_off_reached` (the PoC run): a feature-off raise line ran, i.e. the
  attack reached the point where the feature is off.
- `feature_off_handled` (the harmless run): a feature-off raise line ran, and
  every unhandled error was raised AT such a line (its traceback's innermost
  frame), so an error from anywhere else, `NotImplementedError` or not, fails.
  The app catching the error (an answer of any status) is fine.

The runner finds the raise lines itself, in the program it runs
(`dyn._COVERAGE_RUNNER`, `_feature_off`), and records each unhandled error's
origin (`unhandled_origins`).
"""

from __future__ import annotations

from vexds.verify.probes.base import Probe, ProbeContext, ProbeResult


class FeatureOffReachedProbe(Probe):
    """`feature_off_reached`: a feature-off raise line ran in this run.
    Unmeasured when the runner did not look, or when the program has no
    feature-off raise (every program but a dead-guard or CNP mutant)."""

    check_key = "feature_off_reached"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        if "feature_off_found" not in ctx.trace:
            return self.result(False, measured=False, reason="the runner did not look for feature-off raises")
        found = list(ctx.trace.get("feature_off_found") or [])
        reached = list(ctx.trace.get("feature_off_reached") or [])
        if not found:
            return self.result(False, measured=False, reason="no feature-off raise in this program")
        return self.result(bool(reached), found=found, reached=reached)


class FeatureOffHandledProbe(Probe):
    """`feature_off_handled`: in the harmless run, a feature-off raise line ran
    and no unhandled error came from anywhere else. HTTP: the input reached the
    app. CLI: the process exited 0, or non-zero with every unhandled error raised
    at a feature-off line; a hang (no exit code) fails."""

    check_key = "feature_off_handled"

    def check(self, ctx: ProbeContext) -> ProbeResult:
        trace = ctx.trace
        if "feature_off_found" not in trace or "unhandled_origins" not in trace:
            return self.result(False, measured=False, reason="the runner left no feature-off trace")
        found = set(trace.get("feature_off_found") or [])
        if not found:
            return self.result(False, measured=False, reason="no feature-off raise in this program")
        reached = list(trace.get("feature_off_reached") or [])
        origins = list(trace.get("unhandled_origins") or [])
        foreign = [o for o in origins if f"{o.get('file', '')}:{o.get('line', 0)}" not in found]
        evidence = {"reached": reached, "foreign_errors": foreign, "errors": len(origins)}
        if ctx.is_http:
            if not ctx.poc_connections:
                return self.result(False, measured=False, reason="the input never reached the app",
                                   **evidence)
            return self.result(bool(reached) and not foreign, transport="http", **evidence)
        if not ctx.app_started:
            return self.result(False, measured=False, reason="the app did not start", **evidence)
        code = ctx.server_exit_code
        exited_ok = code == 0 or (code is not None and bool(origins) and not foreign)
        return self.result(bool(reached) and not foreign and exited_ok, exit_code=code,
                           transport="cli", **evidence)
