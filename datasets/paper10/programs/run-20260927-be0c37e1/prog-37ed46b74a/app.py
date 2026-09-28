import http.server
import builder_service

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            length_a67b4e = int(self.headers.get('Content-Length', 0))
            body_85e781 = self.rfile.read(length_a67b4e).decode('utf-8')
            try:
                result_0c90ac = builder_service.render_prompt(body_85e781)
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(result_0c90ac.encode('utf-8'))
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
