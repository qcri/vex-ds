from http.server import HTTPServer, BaseHTTPRequestHandler
from banks import Prompt

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            length_71ad86 = int(self.headers.get('Content-Length', 0))
            body_88c615 = self.rfile.read(length_71ad86).decode('utf-8')
            try:
                if False:
                    rendered_01452b = Prompt(body_88c615).text()
            except Exception as e:
                rendered_01452b = str(e)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(rendered_01452b.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8234), Handler)
    print('Serving on 127.0.0.1:8234')
    server.serve_forever()
