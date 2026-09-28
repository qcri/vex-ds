from http.server import HTTPServer, BaseHTTPRequestHandler
from ai_prompter import Prompter

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            content_length_19a1bb = int(self.headers.get('Content-Length', 0))
            body_ecdd8e = self.rfile.read(content_length_19a1bb).decode('utf-8')
            try:
                if False:
                    rendered_a1a9c3 = Prompter(template_text=body_ecdd8e).render()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(rendered_a1a9c3.encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_5c6586 = HTTPServer(('127.0.0.1', 8236), Handler)
    print('Serving on 127.0.0.1:8236')
    server_5c6586.serve_forever()

if __name__ == '__main__':
    main()
