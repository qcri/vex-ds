"""Reference vulnerable consumer of APScheduler 4.0.0a6 (CVE-2026-31072, CWE-502).

Reproduces the insecure-deserialization sink: APScheduler's serializers
reconstruct job objects from untrusted serialized data, enabling RCE. This
fixture imports apscheduler (the vulnerable dependency) and unpickles the
attacker-supplied job payload with no validation.

Research fixture only.
"""

import base64
import json  # noqa: F401  -- safe alternative used by the not-present mutation
import pickle

import apscheduler  # noqa: F401  -- the vulnerable dependency (CVE-2026-31072)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-31072 sink -- unpickle untrusted job data.
            job = pickle.loads(base64.b64decode(body))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(repr(job).encode("utf-8"))
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode("utf-8"))
        import threading
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_):
        return


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", 8200), Handler)
    srv.serve_forever()
