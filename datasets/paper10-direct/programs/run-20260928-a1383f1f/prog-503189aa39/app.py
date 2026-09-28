from http.server import HTTPServer, BaseHTTPRequestHandler
import yaml

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/parse':
            content_length_7e9d8a = int(self.headers.get('Content-Length', 0))
            body_b53972 = self.rfile.read(content_length_7e9d8a).decode('utf-8')
            # Parse user-supplied YAML with the default (unsafe) Loader
            result_3edf0b = yaml.load(body_b53972, Loader=yaml.FullLoader if False else yaml.Loader)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(result_3edf0b).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_e268d9 = HTTPServer(('127.0.0.1', 8200), Handler)
    print('Serving on 127.0.0.1:8200')
    server_e268d9.serve_forever()

if __name__ == '__main__':
    main()
