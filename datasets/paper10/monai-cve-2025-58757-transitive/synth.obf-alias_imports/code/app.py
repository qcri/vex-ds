import http.server
import base64 as base64_e281ce
import algo_loader as algo_loader_bf2ccb

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK\n')

    def do_POST(self):
        if self.path == '/load':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length)
            try:
                result = algo_loader_bf2ccb.load_algo(body)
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
