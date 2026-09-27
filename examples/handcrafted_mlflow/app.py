"""Reference vulnerable consumer of MLflow 3.8.0 (CVE-2025-15379, CWE-77).

Reproduces the command-injection sink: MLflow builds and runs a shell command
from unsanitized input. This fixture imports mlflow (the vulnerable
dependency, lazily to keep server start-up fast) and passes attacker input
straight into subprocess with shell=True.

Research fixture only.
"""

import shlex  # noqa: F401  -- safe alternative used by the not-present mutation
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        import mlflow  # noqa: F401  -- the vulnerable dependency (CVE-2025-15379)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2025-15379 sink -- command run via a shell.
            subprocess.run(body, shell=True)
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
