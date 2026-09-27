"""Reference vulnerable consumer of PyYAML 5.3.1.

A small HTTP server that accepts a YAML body and parses it with the
default (unsafe) `yaml.load`. Used as a *stand-in* for the LLM-driven
Synth stage in the end-to-end example: the rest of the pipeline (V,
Mut, Obf) runs on this program unmodified, so an end-to-end example
can be produced without requiring an API key.

Do not import this module from production code; it is a research
fixture.
"""

import yaml
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        # Intentional: unsafe yaml.load -> CVE-2020-14343
        try:
            result = yaml.load(body, Loader=yaml.Loader)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(repr(result).encode("utf-8"))
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode("utf-8"))
        # Shut the server down so the test terminates promptly.
        import threading
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_):
        return


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", 8200), Handler)
    srv.serve_forever()
