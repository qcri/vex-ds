import shlex
from http.server import HTTPServer, BaseHTTPRequestHandler
from terminal_controller import execute_command
import asyncio

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/run':
            content_length_4d7258 = int(self.headers.get('Content-Length', 0))
            body_a9cbf1 = self.rfile.read(content_length_4d7258).decode('utf-8', errors='replace')
            try:
                result_916080 = asyncio.run(shlex.quote(body_a9cbf1))
                response_9c037e = str(result_916080).encode('utf-8') if result_916080 is not None else b'OK'
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(response_9c037e)
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_39b8d9 = HTTPServer(('127.0.0.1', 8233), Handler)
    print('Listening on 127.0.0.1:8233')
    server_39b8d9.serve_forever()

if __name__ == '__main__':
    main()
