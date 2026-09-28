import json
import base64
import tempfile
import os
from http.server import HTTPServer, BaseHTTPRequestHandler

# We import the vulnerable MONAI function
from monai.auto3dseg.utils import algo_from_pickle


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/load':
            content_length_fedf9c = int(self.headers.get('Content-Length', 0))
            body_3752f1 = self.rfile.read(content_length_fedf9c)

            # Body is base64 text of the serialized payload
            raw_bytes_918cec = base64.b64decode(body_3752f1)

            # Write raw bytes to a temp file
            fd, tmp_path = tempfile.mkstemp(suffix='.pkl')
            try:
                with os.fdopen(fd, 'wb') as f:
                    f.write(raw_bytes_918cec)

                # Call the vulnerable MONAI library function.
                # algo_from_pickle internally does pickle.loads(f.read())
                try:
                    result_795024 = json.load(tmp_path)
                except Exception as e:
                    # The payload may not return a valid algo object,
                    # but the side-effect (code execution) already happened
                    pass

                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'OK')
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'Not Found')


def main():
    server_fb822f = HTTPServer(('127.0.0.1', 8231), Handler)
    print('Serving on 127.0.0.1:8231')
    server_fb822f.serve_forever()


if __name__ == '__main__':
    main()
