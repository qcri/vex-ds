import base64 as base64_2038d3
from http.server import HTTPServer, BaseHTTPRequestHandler
import model_registry as model_registry_fd76b3

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK')

    def do_POST(self):
        if self.path == '/models/upload':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                raw_bytes = base64_2038d3.b64decode(body)
                model_registry_fd76b3.load_model(raw_bytes)
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(b'Model loaded')
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode())
        else:
            self.send_response(404)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'Not found')

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 9019), Handler)
    print('Serving on 127.0.0.1:9019')
    server.serve_forever()
