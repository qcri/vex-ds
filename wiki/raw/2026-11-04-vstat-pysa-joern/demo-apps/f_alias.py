# F: yaml.load imported under another name (obf-alias_imports). Expect: path.
from yaml import FullLoader
from yaml import load as parse_config
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        data = parse_config(body, Loader=FullLoader)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(data).encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), H).serve_forever()
