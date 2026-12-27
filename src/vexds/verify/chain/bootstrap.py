"""V_dyn's bootstrap: starts the program P under the chain tracer, in P's own interpreter.

The driver (`verify/dyn.py`) copies this file into the workdir as `_vexds_boot.py`, and the
tracer beside it as `_vexds_tracer.py`, writes the tracer's config, and launches
`python _vexds_boot.py` with:

    VEXDS_CHAIN_CONFIG  the tracer's config (tracer.py, "Starting it")
    VEXDS_APP_PATH      P's entry script (app.py)
    VEXDS_TRANSPORT     http | stdin | argv | file | env
    VEXDS_APP_ARGV      the CLI arguments V_dyn placed the payload into (JSON list), if any

What it does besides the tracer is the launch wiring the old coverage runner did, none of
it instrumentation of the chain:

- the CLI arguments (sys.argv = [app.py, *VEXDS_APP_ARGV]), sys.path[0] the app's folder;
- every TCP server reuses its address (a raw socketserver.TCPServer would leave the fixed
  port in TIME_WAIT and the next run's bind would fail);
- an error a request handler raises, which http.server answers itself (socketserver's
  handle_error), goes to the tracer's Err (`record_error`), unless the client hung up; and
  every status P sends through http.server's send_response (werkzeug's dev server too) is a
  `status` event (Ok: no 5xx but 501);
- SIGTERM (V_dyn stops a server with it) runs the exit handlers, so the tracer writes its
  `end` and the last `resolve` of an entry point it was still looking for, then exits 0;
- an error escaping the app's module (not SystemExit) is written to Err here as well, so an
  app that replaces sys.excepthook cannot hide it.

Standard library only, Python 3.8 syntax: it runs in E(P) and adds nothing to it.
"""

import json
import os
import runpy
import signal
import sys


def _on_sigterm(signum, frame):
    try:
        import atexit
        atexit._run_exitfuncs()
    finally:
        os._exit(0)


def _hook_http_server(tracer):
    import http.client
    import http.server
    import socketserver

    socketserver.TCPServer.allow_reuse_address = True

    # The client hanging up is not P failing (#42 review); http.client.RemoteDisconnected is
    # a ConnectionResetError raised when P, as a client, lost its upstream (an SSRF-style
    # fetch): that one is P's error (#42 review, round 2).
    gone = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)
    handle_error = socketserver.BaseServer.handle_error

    def recording_handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if exc is not None and not (isinstance(exc, gone)
                                    and not isinstance(exc, http.client.RemoteDisconnected)):
            tracer.record_error(exc)
        return handle_error(self, request, client_address)

    socketserver.BaseServer.handle_error = recording_handle_error
    send_response = http.server.BaseHTTPRequestHandler.send_response

    def recording_send_response(self, code, message=None):
        tracer.record_status(code)
        return send_response(self, code, message)

    http.server.BaseHTTPRequestHandler.send_response = recording_send_response


def main():
    app = os.environ["VEXDS_APP_PATH"]
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import _vexds_tracer as tracer
    tracer.install()
    sys.path.pop(0)
    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):
        pass
    _hook_http_server(tracer)
    argv = os.environ.get("VEXDS_APP_ARGV")
    sys.argv = [app] + (json.loads(argv) if argv else [])
    sys.path[0] = os.path.dirname(os.path.abspath(app))
    tracer.record_run(app, os.environ.get("VEXDS_TRANSPORT", ""))
    try:
        runpy.run_path(app, run_name="__main__")
    except SystemExit:
        raise
    except BaseException as exc:
        # An app may replace sys.excepthook (rich.traceback.install, typer with rich), and
        # the tracer's hook would never see the error escaping P: written here, once (the
        # tracer drops the hook's copy of the same exception).
        tracer.record_error(exc, via="excepthook")
        raise


if __name__ == "__main__":
    main()
