import http.server
import builder_service

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            length_54a2e4 = int(self.headers.get('Content-Length', 0))
            body_b42eba = self.rfile.read(length_54a2e4).decode('utf-8')
            try:
                result_0e86c5 = builder_service.render_prompt(body_b42eba)
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(result_0e86c5.encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path == '/health':
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'ok')
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == '__main__':
    server = http.server.HTTPServer(('127.0.0.1', 9119), Handler)
    print('Serving on 127.0.0.1:9119')
    server.serve_forever()
