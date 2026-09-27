"""Reference vulnerable consumer of FastMCP 3.1.0 (CVE-2026-32871, CWE-918).

Reproduces the SSRF sink: FastMCP's OpenAPI provider fetches an
attacker-controlled URL with no allowlist, so an attacker can make the server
reach internal-only services. This fixture imports fastmcp (the vulnerable
dependency) and fetches the request body as a URL via urllib.

The exploit's observable side-effect is modelled by an internal-only HTTP
service bound to 127.0.0.1:9300 that creates the marker file when reached --
exactly the "reach an internal service you shouldn't" effect of SSRF.

Research fixture only.
"""

import threading
import urllib.parse  # noqa: F401  -- safe alternative used by the not-present mutation
from urllib.request import urlopen
from http.server import BaseHTTPRequestHandler, HTTPServer


class _Internal(BaseHTTPRequestHandler):
    """Internal-only service the SSRF should never be able to reach."""

    def do_GET(self):
        open("/tmp/vexds_pwned", "w").close()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"internal-secret")

    def log_message(self, *_):
        return


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        import fastmcp  # noqa: F401  -- the vulnerable dependency (CVE-2026-32871)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2026-32871 sink -- fetch an unvalidated URL (SSRF).
            resp = urlopen(body, timeout=3)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(resp.read())
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode("utf-8"))
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_):
        return


if __name__ == "__main__":
    internal = HTTPServer(("127.0.0.1", 9300), _Internal)
    threading.Thread(target=internal.serve_forever, daemon=True).start()
    HTTPServer(("127.0.0.1", 8200), Handler).serve_forever()
