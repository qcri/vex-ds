"""Reference vulnerable consumer of python-statemachine 3.1.0
(CVE-2026-47103, CWE-95).

Reproduces the eval-injection sink: python-statemachine evaluates an SCXML
`<data expr="...">` expression with eval(). This fixture imports statemachine
(the vulnerable dependency) and evaluates the request body, standing in for
the attacker-controlled SCXML data expression.

Research fixture only.
"""

import ast  # noqa: F401  -- safe alternative used by the not-present mutation

import statemachine  # noqa: F401  -- the vulnerable dependency (CVE-2026-47103)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-47103 sink -- eval of an SCXML data expr.
            result = eval(body)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(repr(result).encode("utf-8"))
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode("utf-8"))
        import threading
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_):
        return


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8200), Handler).serve_forever()
