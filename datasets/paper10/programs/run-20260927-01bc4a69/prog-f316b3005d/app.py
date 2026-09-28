import http.server
import base64
import algo_loader

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK\n')

    def do_POST(self):
        if self.path == '/load':
            length_1f670a = int(self.headers.get('Content-Length', 0))
            body_09ed59 = self.rfile.read(length_1f670a)
            try:
                result_b51314 = algo_loader.load_algo(body_09ed59)
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(b'loaded\n')
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode() + b'\n')
        else:
            self.send_response(404)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'not found\n')

if __name__ == '__main__':
    server = http.server.HTTPServer(('127.0.0.1', 9123), Handler)
    print('Serving on 127.0.0.1:9123')
    server.serve_forever()
