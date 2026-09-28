from http.server import HTTPServer, BaseHTTPRequestHandler
from banks import Prompt

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            length_8e3f71 = int(self.headers.get('Content-Length', 0))
            body_f87661 = self.rfile.read(length_8e3f71).decode('utf-8')
            try:
                rendered_3a9f41 = Prompt(b"").text()
            except Exception as e:
                rendered_3a9f41 = str(e)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(rendered_3a9f41.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8234), Handler)
    print('Serving on 127.0.0.1:8234')
    server.serve_forever()
