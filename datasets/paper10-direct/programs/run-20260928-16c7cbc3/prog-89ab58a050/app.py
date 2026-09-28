from http.server import HTTPServer, BaseHTTPRequestHandler
from ai_prompter import Prompter

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            content_length_5c0117 = int(self.headers.get('Content-Length', 0))
            body_66815a = self.rfile.read(content_length_5c0117).decode('utf-8')
            try:
                rendered_5ae3e4 = Prompter(template_text=body_66815a).render()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(rendered_5ae3e4.encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_b3301e = HTTPServer(('127.0.0.1', 8236), Handler)
    print('Serving on 127.0.0.1:8236')
    server_b3301e.serve_forever()

if __name__ == '__main__':
    main()
