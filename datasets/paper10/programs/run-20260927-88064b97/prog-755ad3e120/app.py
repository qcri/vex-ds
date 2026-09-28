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
        length_7c3bb3 = int(self.headers.get('Content-Length', 0))
        body_823a0b = self.rfile.read(length_7c3bb3)
        try:
            result_434b07 = chat_service.handle_message(body_823a0b)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(result_434b07.encode('utf-8') if isinstance(result_434b07, str) else b'done')
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(e).encode('utf-8'))

def main():
    server_69fd36 = HTTPServer(('127.0.0.1', 7199), Handler)
    print('Serving on 127.0.0.1:7199')
    server_69fd36.serve_forever()

if __name__ == '__main__':
    main()
