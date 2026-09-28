import http.server
import config_ingest

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK\n')

    def do_POST(self):
        if self.path == '/ingest':
            length_d42e0e = int(self.headers.get('Content-Length', 0))
            body_654457 = self.rfile.read(length_d42e0e)
            try:
                result_3ee93a = config_ingest.parse_config(body_654457.decode('utf-8'))
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(repr(result_3ee93a).encode('utf-8') + b'\n')
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8') + b'\n')
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == '__main__':
    server = http.server.HTTPServer(('127.0.0.1', 9234), Handler)
    print('Serving on 127.0.0.1:9234')
    server.serve_forever()
