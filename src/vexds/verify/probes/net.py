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


def canary_port(params: dict | None = None) -> int:
    """The port the SSRF canary listens on: the catalogue entry's `port`, the
    same for every seed (P5 of the alignment review). One function, so the probe
    that listens, the effect line that names the URL and the PoC audit that must
    keep the PoC off it (`registry.poc_forbidden_ports`) cannot disagree."""
    return int((params or {}).get("port") or CanaryHttpHitProbe.default_port)


class CanaryHttpHitProbe(FileExistsProbe):
    """`ssrf_canary_hit`: the app made a request to an internal-only service.

    An SSRF has no filesystem effect of its own, so the probe stands up a
    canary HTTP server before launch and converts "something inside the
    container fetched it" into a marker file the probe then reads; only setup
    and teardown differ from a plain file check.

    The port and the marker path are the catalogue entry's (`port`,
    `marker_path`), the same for every seed (P5 of the alignment review). The
    port used to be per seed, and before that it was parsed out of the PoC
    payload text, which let the thing under test choose where the witness
    listens. The PoC is told the URL (the effect line) but may not fetch it
    itself: the PoC audit flags a connection to this port.
    """

    check_key = "canary_http_hit"

    #: Used only if the catalogue entry gives no `port` / `marker_path`.
    default_port = 9301
    default_marker = "/tmp/vexds_ssrf_canary.hit"

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._srv = None
        self._port: int | None = None
        # Separate from `_srv`, which `stop` clears: `check` runs after `stop`
        # and still has to report whether there was ever anything listening.
        self._bound = False

    def _path(self, ctx: ProbeContext) -> Path:
        return Path(self.params.get("marker_path") or self.default_marker)

    def prepare(self, ctx: ProbeContext) -> None:
        super().prepare(ctx)  # clear a stale marker
        self._port = canary_port(self.params)
        self._srv = start_ssrf_canary(self._port, str(self._path(ctx)))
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
