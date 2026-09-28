import jinja2.sandbox
from http.server import HTTPServer, BaseHTTPRequestHandler
from banks import Prompt

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            length_c6449c = int(self.headers.get('Content-Length', 0))
            body_7bbf76 = self.rfile.read(length_c6449c).decode('utf-8')
            try:
                rendered_df20f9 = jinja2.sandbox.SandboxedEnvironment()
            except Exception as e:
                rendered_df20f9 = str(e)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(rendered_df20f9.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8234), Handler)
    print('Serving on 127.0.0.1:8234')
    server.serve_forever()
