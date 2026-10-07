"""Network probes: the exploit's effect is a request the app should not make."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from vexds.verify.probes.base import ProbeContext, ProbeResult
from vexds.verify.probes.fs import FileExistsProbe


def start_ssrf_canary(port: int, marker_path: str):
    """Internal-only HTTP service: writes marker_path on ANY request, then 200.

    The SSRF exploit reaching it is the witness. Returns the HTTPServer (call
    .shutdown()). Bound to 127.0.0.1 so, under the container's isolated netns,
    it is reachable ONLY from inside -- a sound "reached an internal service"
    signal. Returns None if the bind fails (surfaced as triggered=False).
    """

    class _Canary(BaseHTTPRequestHandler):
        def _hit(self):
            try:
                Path(marker_path).write_text("ssrf-canary-hit\n")
            except OSError:
                pass
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
            except Exception:
                pass

        do_GET = _hit
        do_POST = _hit
        do_PUT = _hit
        do_HEAD = _hit

        def log_message(self, *args):  # silence the default stderr logging
            pass

    try:
        srv = HTTPServer(("127.0.0.1", port), _Canary)
    except OSError:
        return None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def canary_port(spec, params: dict | None = None) -> int:
    """The port the SSRF canary listens on for a seed: `canary_port` when the
    seed sets it, else the catalogue's `default_port`. One function, so the probe
    that listens, the effect line that names the URL and the PoC audit that must
    keep the PoC off it (`registry.poc_forbidden_ports`) cannot disagree."""
    return int(
        spec.canary_port
        or (params or {}).get("default_port")
        or CanaryHttpHitProbe.default_port
    )


class CanaryHttpHitProbe(FileExistsProbe):
    """`ssrf_canary_hit`: the app made a request to an internal-only service.

    An SSRF has no filesystem effect of its own, so the probe stands up a
    canary HTTP server before launch and converts "something inside the
    container fetched it" into the same marker file `fs_marker` watches. The
    observation half is therefore inherited verbatim; only setup and teardown
    differ.

    The port is `verification.v_dyn.canary_port`, and that value is
    AUTHORITATIVE. It used to be parsed out of the PoC payload text
    (`dyn._extract_ssrf_port`) on the theory that Synth might pick a different
    port than the seed declared -- but the port is a hard constraint of the
    synth contract, the payload is regenerated per seed against that same
    contract, and a payload whose URL disagrees with `canary_port` is a broken
    sample that should fail loudly rather than be silently accommodated by
    moving the oracle to wherever the payload points. Parsing the oracle's own
    listening address out of attacker-controlled text also let the thing being
    tested choose where the witness listens.
    """

    check_key = "canary_http_hit"

    #: Kept only for the pathological case of a seed that sets `ssrf_canary`
    #: but no `canary_port`; every real seed declares one.
    default_port = 9301

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._srv = None
        self._port: int | None = None
        # Separate from `_srv`, which `stop` clears: `check` runs after `stop`
        # and still has to report whether there was ever anything listening.
        self._bound = False

    def prepare(self, ctx: ProbeContext) -> None:
        super().prepare(ctx)  # clear a stale marker
        self._port = canary_port(ctx.spec, self.params)
        self._srv = start_ssrf_canary(self._port, ctx.spec.side_effect_path)
        self._bound = self._srv is not None

    def check(self, ctx: ProbeContext) -> ProbeResult:
        res = super().check(ctx)
        res.evidence["canary_port"] = self._port
        res.evidence["canary_bound"] = self._bound
        if not self._bound:
            # The canary never bound, so "no hit" is not an observation: nothing
            # was listening to be hit. Report it as unmeasured rather than as a
            # clean negative, which would read as "the SSRF did not fire".
            res.measured = False
            res.triggered = False
        return res

    def stop(self, ctx: ProbeContext) -> None:
        if self._srv is not None:
            try:
                self._srv.shutdown()
                self._srv.server_close()
            except Exception:
                pass
            self._srv = None
