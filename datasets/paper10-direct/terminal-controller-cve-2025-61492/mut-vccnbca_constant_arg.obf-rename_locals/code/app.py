from http.server import HTTPServer, BaseHTTPRequestHandler
from terminal_controller import execute_command
import asyncio

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/run':
            content_length_25a67e = int(self.headers.get('Content-Length', 0))
            body_43ca52 = self.rfile.read(content_length_25a67e).decode('utf-8', errors='replace')
            try:
                result_8e2537 = asyncio.run(execute_command(b""))
                response_15c5ae = str(result_8e2537).encode('utf-8') if result_8e2537 is not None else b'OK'
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(response_15c5ae)
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_c321e7 = HTTPServer(('127.0.0.1', 8233), Handler)
    print('Listening on 127.0.0.1:8233')
    server_c321e7.serve_forever()

if __name__ == '__main__':
    main()
