"""Reference vulnerable consumer of kubectl-mcp-tool 1.1.0
(CVE-2025-65719, CWE-94).

Reproduces the code-injection sink: the Kubectl MCP Server can be driven to
execute attacker-controlled code. This fixture imports kubectl_mcp_tool (the
vulnerable dependency) and evaluates the request body directly.

Research fixture only.
"""

import ast  # noqa: F401  -- safe alternative used by the not-present mutation

import kubectl_mcp_tool  # noqa: F401  -- vulnerable dependency (CVE-2025-65719)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: CVE-2025-65719 sink -- eval on untrusted input.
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
