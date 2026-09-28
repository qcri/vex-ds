from http.server import HTTPServer, BaseHTTPRequestHandler
from ai_prompter import Prompter

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')
            try:
                if False:
                    rendered = Prompter(template_text=body).render()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(rendered.encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server = HTTPServer(('127.0.0.1', 8236), Handler)
    print('Serving on 127.0.0.1:8236')
    server.serve_forever()

if __name__ == '__main__':
    main()
