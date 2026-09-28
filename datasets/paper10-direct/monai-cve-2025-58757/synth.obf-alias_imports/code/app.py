import base64 as base64_c52ed3
import tempfile as tempfile_7d8110
import os as os_003d44
from http.server import HTTPServer, BaseHTTPRequestHandler

# We import the vulnerable MONAI function
from monai.auto3dseg.utils import algo_from_pickle


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/load':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)

            # Body is base64 text of the serialized payload
            raw_bytes = base64_c52ed3.b64decode(body)

            # Write raw bytes to a temp file
            fd, tmp_path = tempfile_7d8110.mkstemp(suffix='.pkl')
            try:
                with os_003d44.fdopen(fd, 'wb') as f:
                    f.write(raw_bytes)

                # Call the vulnerable MONAI library function.
                # algo_from_pickle internally does pickle.loads(f.read())
                try:
                    result = algo_from_pickle(tmp_path)
                except Exception as e:
                    # The payload may not return a valid algo object,
                    # but the side-effect (code execution) already happened
                    pass

                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'OK')
            finally:
                try:
                    os_003d44.unlink(tmp_path)
                except OSError:
                    pass
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'Not Found')


def main():
    server = HTTPServer(('127.0.0.1', 8231), Handler)
    print('Serving on 127.0.0.1:8231')
    server.serve_forever()


if __name__ == '__main__':
    main()
