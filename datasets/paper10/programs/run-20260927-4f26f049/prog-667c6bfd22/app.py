import base64
from http.server import HTTPServer, BaseHTTPRequestHandler
import model_registry

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK')

    def do_POST(self):
        if self.path == '/models/upload':
            length_264a90 = int(self.headers.get('Content-Length', 0))
            body_c290dc = self.rfile.read(length_264a90)
            try:
                raw_bytes_b28211 = base64.b64decode(body_c290dc)
                model_registry.load_model(raw_bytes_b28211)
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
