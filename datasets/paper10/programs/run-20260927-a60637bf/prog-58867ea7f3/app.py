import json as json_8aa9c4
from http.server import HTTPServer, BaseHTTPRequestHandler
import tool_gateway as tool_gateway_03db64

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length).decode('utf-8')
        try:
            result = tool_gateway_03db64.execute_tool(body)
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json_8aa9c4.dumps({'result': str(result)}).encode())
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json_8aa9c4.dumps({'error': str(e)}).encode())

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK')

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8070), Handler)
    print('Serving on 127.0.0.1:8070')
    server.serve_forever()
