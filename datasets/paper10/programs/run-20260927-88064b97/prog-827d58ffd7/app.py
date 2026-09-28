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
        length_31d2f2 = int(self.headers.get('Content-Length', 0))
        body_083f16 = self.rfile.read(length_31d2f2)
        try:
            result_93d439 = chat_service.handle_message(body_083f16)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(result_93d439.encode('utf-8') if isinstance(result_93d439, str) else b'done')
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(e).encode('utf-8'))

def main():
    server_46fcaa = HTTPServer(('127.0.0.1', 7199), Handler)
    print('Serving on 127.0.0.1:7199')
    server_46fcaa.serve_forever()

if __name__ == '__main__':
    main()
