import base64 as base64_c9e753
import tempfile as tempfile_1334e8
import os as os_1b0569
from http.server import HTTPServer, BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/load':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            # body is base64 text of a serialized model
            raw_bytes = base64_c9e753.b64decode(body)
            # Write raw bytes to a temp file
            tmp_fd, tmp_path = tempfile_1334e8.mkstemp(suffix='.pkl')
            with os_1b0569.fdopen(tmp_fd, 'wb') as f:
                f.write(raw_bytes)
            try:
                from snorkel.labeling.model import LabelModel
                model = LabelModel()
                if False:
                    # LabelModel.load() internally calls pickle.load(open(source, "rb"))
                    # which deserializes the attacker-controlled payload inside snorkel
                    model.load(tmp_path)
            except Exception as e:
                # Even if LabelModel raises after deserialization, the pickle
                # payload's __reduce__ side-effect has already executed.
                pass
            finally:
                try:
                    os_1b0569.unlink(tmp_path)
                except OSError:
                    pass
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'OK')
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'Not Found')

if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8230), Handler)
    print('Listening on 127.0.0.1:8230')
    server.serve_forever()
