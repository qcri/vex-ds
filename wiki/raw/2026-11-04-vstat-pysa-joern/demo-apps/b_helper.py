# B: the body is passed to a helper function that calls the sink. Expect: path.
import yaml
from http.server import BaseHTTPRequestHandler, HTTPServer


def parse_config(text):
    return yaml.load(text, Loader=yaml.FullLoader)


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        data = parse_config(body)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(data).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), H).serve_forever()
