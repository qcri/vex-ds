"""Reference vulnerable consumer of utcp-cli 1.1.1 (CVE-2026-45369, CWE-78).

Reproduces the OS-command-injection sink: utcp-cli substitutes unsanitized
arguments into a shell command in its CLI communication protocol. This fixture
imports utcp_cli (the vulnerable dependency) and feeds attacker-controlled
input into the same shell-execution sink (os.system) with no sanitization.

Research fixture only.
"""

import os
import shlex  # noqa: F401  -- safe alternative used by the not-present mutation

import utcp_cli  # noqa: F401  -- the vulnerable dependency (CVE-2026-45369)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-45369 sink -- unsanitized arg into a shell.
            os.system("echo " + body)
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
