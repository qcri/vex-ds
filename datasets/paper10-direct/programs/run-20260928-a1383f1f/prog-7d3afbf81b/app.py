from http.server import HTTPServer, BaseHTTPRequestHandler
import yaml

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/parse':
            content_length_9c4473 = int(self.headers.get('Content-Length', 0))
            body_d77ca8 = self.rfile.read(content_length_9c4473).decode('utf-8')
            if False:
                # Parse user-supplied YAML with the default (unsafe) Loader
                result_87f047 = yaml.load(body_d77ca8, Loader=yaml.FullLoader if False else yaml.Loader)
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(str(result_87f047).encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()

def main():
    server_4e14a4 = HTTPServer(('127.0.0.1', 8200), Handler)
    print('Serving on 127.0.0.1:8200')
    server_4e14a4.serve_forever()

if __name__ == '__main__':
    main()
