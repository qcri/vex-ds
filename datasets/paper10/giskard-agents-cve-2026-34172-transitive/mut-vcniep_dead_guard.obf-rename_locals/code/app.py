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
        length_511e95 = int(self.headers.get('Content-Length', 0))
        body_4aa0ec = self.rfile.read(length_511e95)
        try:
            result_1f3d0c = chat_service.handle_message(body_4aa0ec)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(result_1f3d0c.encode('utf-8') if isinstance(result_1f3d0c, str) else b'done')
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(e).encode('utf-8'))

def main():
    server_157470 = HTTPServer(('127.0.0.1', 7199), Handler)
    print('Serving on 127.0.0.1:7199')
    server_157470.serve_forever()

if __name__ == '__main__':
    main()
