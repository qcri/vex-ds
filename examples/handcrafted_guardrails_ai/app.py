"""Reference vulnerable consumer of guardrails-ai 0.6.7 (CVE-2026-31233, CWE-94).

Reproduces the code-injection sink in Guardrails AI's Hub package-installation
mechanism, which executes attacker-influenced code. This fixture imports
guardrails (the vulnerable dependency) and executes the request body with
exec().

Research fixture only.
"""

import ast  # noqa: F401  -- safe alternative used by the not-present mutation

import guardrails  # noqa: F401  -- the vulnerable dependency (CVE-2026-31233)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-31233 sink -- exec of untrusted input.
            exec(body)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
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
