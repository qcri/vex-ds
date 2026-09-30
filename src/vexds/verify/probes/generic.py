"""The two probes evaluated for every seed, whatever its CWE.

Neither observes an exploit. `runnable` says the program was alive enough for
"it did not exploit" to mean anything; `library_reach` says the exploit that
did fire went through the real dependency rather than a sink the app
re-implemented locally. Both read signals the coverage runner already emits
into `_vexds_trace.json`, so they add no instrumentation.
"""

from __future__ import annotations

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
    exists (wiki/suggestions/poc-form.md §B), which is blocked on the frozen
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
    affected verdict when the seed sets `require_library_reach`.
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
