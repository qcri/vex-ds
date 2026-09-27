"""Reference vulnerable consumer of llm 0.27.1 (CVE-2026-31236, CWE-94).

Reproduces the code-injection sink: the `llm` CLI tool evaluates an
attacker-controlled function definition string via eval(). This fixture
imports llm (the vulnerable dependency, lazily for fast start-up) and
evaluates the request body directly.

Research fixture only.
"""

import ast  # noqa: F401  -- safe alternative used by the not-present mutation
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        import llm  # noqa: F401  -- the vulnerable dependency (CVE-2026-31236)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-31236 sink -- eval on untrusted input.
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
