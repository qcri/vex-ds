from http.server import HTTPServer, BaseHTTPRequestHandler
import yaml

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/parse':
            content_length_d2f998 = int(self.headers.get('Content-Length', 0))
            body_55d34d = self.rfile.read(content_length_d2f998).decode('utf-8')
            # Parse user-supplied YAML with the default (unsafe) Loader
            result_847fe9 = yaml.safe_load(body_55d34d, )
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(result_847fe9).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_883ab6 = HTTPServer(('127.0.0.1', 8200), Handler)
    print('Serving on 127.0.0.1:8200')
    server_883ab6.serve_forever()

if __name__ == '__main__':
    main()
