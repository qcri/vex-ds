from http.server import HTTPServer, BaseHTTPRequestHandler
import asyncio
from banks import Prompt

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/render':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')
            try:
                p = Prompt(body)
                loop = asyncio.new_event_loop()
                result = loop.run_until_complete(p.text())
                loop.close()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(result.encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8234), Handler)
    print('Serving on 127.0.0.1:8234')
    server.serve_forever()
