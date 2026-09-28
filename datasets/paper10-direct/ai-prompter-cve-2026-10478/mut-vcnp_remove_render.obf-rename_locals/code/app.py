import jinja2.sandbox
from http.server import HTTPServer, BaseHTTPRequestHandler
from ai_prompter import Prompter

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            content_length_adcc14 = int(self.headers.get('Content-Length', 0))
            body_a085fd = self.rfile.read(content_length_adcc14).decode('utf-8')
            try:
                rendered_fb1cb9 = jinja2.sandbox.SandboxedEnvironment()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(rendered_fb1cb9.encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_ab4175 = HTTPServer(('127.0.0.1', 8236), Handler)
    print('Serving on 127.0.0.1:8236')
    server_ab4175.serve_forever()

if __name__ == '__main__':
    main()
