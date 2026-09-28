import json
from http.server import HTTPServer, BaseHTTPRequestHandler
import chat_service

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK')

    def do_POST(self):
        length_993dcf = int(self.headers.get('Content-Length', 0))
        body_85f234 = self.rfile.read(length_993dcf)
        try:
            result_21f97b = chat_service.handle_message(body_85f234)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(result_21f97b.encode('utf-8') if isinstance(result_21f97b, str) else b'done')
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(e).encode('utf-8'))

def main():
    server_061273 = HTTPServer(('127.0.0.1', 7199), Handler)
    print('Serving on 127.0.0.1:7199')
    server_061273.serve_forever()

if __name__ == '__main__':
    main()
