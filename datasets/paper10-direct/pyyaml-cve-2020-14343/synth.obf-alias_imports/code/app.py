from http.server import HTTPServer, BaseHTTPRequestHandler
import yaml as yaml_f7a161

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/parse':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')
            # Parse user-supplied YAML with the default (unsafe) Loader
            result = yaml_f7a161.load(body, Loader=yaml_f7a161.FullLoader if False else yaml_f7a161.Loader)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(result).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server = HTTPServer(('127.0.0.1', 8200), Handler)
    print('Serving on 127.0.0.1:8200')
    server.serve_forever()

if __name__ == '__main__':
    main()
