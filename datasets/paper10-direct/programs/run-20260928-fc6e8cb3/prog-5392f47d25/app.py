from http.server import HTTPServer, BaseHTTPRequestHandler
from terminal_controller import execute_command
import asyncio

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/run':
            content_length_b5ada0 = int(self.headers.get('Content-Length', 0))
            body_91cced = self.rfile.read(content_length_b5ada0).decode('utf-8', errors='replace')
            try:
                if False:
                    result_b93b99 = asyncio.run(execute_command(body_91cced))
                response_572bc5 = str(result_b93b99).encode('utf-8') if result_b93b99 is not None else b'OK'
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(response_572bc5)
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_116c90 = HTTPServer(('127.0.0.1', 8233), Handler)
    print('Listening on 127.0.0.1:8233')
    server_116c90.serve_forever()

if __name__ == '__main__':
    main()
