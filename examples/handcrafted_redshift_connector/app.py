"""Reference vulnerable consumer of redshift-connector 2.1.13
(CVE-2026-8838, CWE-94).

Reproduces the eval() code-injection sink: the amazon-redshift-python-driver
evaluates attacker-influenced input with eval(). This fixture imports
redshift_connector (the vulnerable dependency) and evaluates the request
body directly.

Research fixture only.
"""

import ast  # noqa: F401  -- safe alternative used by the not-present mutation

import redshift_connector  # noqa: F401  -- vulnerable dependency (CVE-2026-8838)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-8838 sink -- eval on untrusted input.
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
