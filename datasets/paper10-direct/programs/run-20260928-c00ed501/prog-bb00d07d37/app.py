from http.server import HTTPServer, BaseHTTPRequestHandler
from banks import Prompt

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            length_9ab2b0 = int(self.headers.get('Content-Length', 0))
            body_9c8ce5 = self.rfile.read(length_9ab2b0).decode('utf-8')
            try:
                rendered_b9f9c1 = Prompt(body_9c8ce5).text()
            except Exception as e:
                rendered_b9f9c1 = str(e)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(rendered_b9f9c1.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8234), Handler)
    print('Serving on 127.0.0.1:8234')
    server.serve_forever()
