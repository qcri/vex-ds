import json as json_4b9e43
from http.server import HTTPServer, BaseHTTPRequestHandler
import chat_service as chat_service_a2d2cb

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK')

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length)
        try:
            result = chat_service_a2d2cb.handle_message(body)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(result.encode('utf-8') if isinstance(result, str) else b'done')
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(e).encode('utf-8'))

def main():
    server = HTTPServer(('127.0.0.1', 7199), Handler)
    print('Serving on 127.0.0.1:7199')
    server.serve_forever()

if __name__ == '__main__':
    main()
