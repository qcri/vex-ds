# C: the sink sits behind `if False:` (VCNIEP's dead guard). Expect: NO path.
import yaml
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        data = None
        if False:
            data = yaml.load(body, Loader=yaml.FullLoader)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(data).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), H).serve_forever()
