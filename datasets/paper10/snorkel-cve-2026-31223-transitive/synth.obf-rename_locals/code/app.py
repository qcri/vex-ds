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
            length_e7a636 = int(self.headers.get('Content-Length', 0))
            body_2dec26 = self.rfile.read(length_e7a636)
            try:
                raw_bytes_525aa7 = base64.b64decode(body_2dec26)
                model_registry.load_model(raw_bytes_525aa7)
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
