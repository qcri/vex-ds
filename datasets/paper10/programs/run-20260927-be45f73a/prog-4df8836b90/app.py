import http.server
import ops_console

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'OK\n')

    def do_POST(self):
        if self.path == '/run':
            length_40e6be = int(self.headers.get('Content-Length', 0))
            body_606ac8 = self.rfile.read(length_40e6be).decode('utf-8')
            try:
                result_f62dc0 = ops_console.run_command(body_606ac8)
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(result_f62dc0).encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(e).encode('utf-8'))
        else:
            self.send_response(404)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'Not Found\n')

    def log_message(self, format_4ef344, *args_72c901):
        pass

if __name__ == '__main__':
    server = http.server.HTTPServer(('127.0.0.1', 9119), Handler)
    print('Listening on 127.0.0.1:9119')
    server.serve_forever()
