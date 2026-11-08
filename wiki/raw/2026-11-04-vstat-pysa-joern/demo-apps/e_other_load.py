# E: input reaches json.load, a *different* library's `load`. yaml.load is never called. Expect: NO path.
import io
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        data = json.load(io.BytesIO(body))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(data).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), H).serve_forever()
