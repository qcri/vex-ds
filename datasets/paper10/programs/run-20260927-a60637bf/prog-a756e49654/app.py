import json
from http.server import HTTPServer, BaseHTTPRequestHandler
import tool_gateway

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length_061121 = int(self.headers.get('Content-Length', 0))
        body_d6af5c = self.rfile.read(length_061121).decode('utf-8')
        try:
            result_2f5cdc = tool_gateway.execute_tool(body_d6af5c)
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'result': str(result_2f5cdc)}).encode())
        except Exception as e:
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'error': str(e)}).encode())

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK')

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8070), Handler)
    print('Serving on 127.0.0.1:8070')
    server.serve_forever()
