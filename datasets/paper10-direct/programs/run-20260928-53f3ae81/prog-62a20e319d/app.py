import base64
import tempfile
import os
from http.server import HTTPServer, BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/load':
            content_length_6a7006 = int(self.headers.get('Content-Length', 0))
            body_1db48f = self.rfile.read(content_length_6a7006)
            # body is base64 text of a serialized model
            raw_bytes_4d3f1d = base64.b64decode(body_1db48f)
            # Write raw bytes to a temp file
            tmp_fd, tmp_path = tempfile.mkstemp(suffix='.pkl')
            with os.fdopen(tmp_fd, 'wb') as f:
                f.write(raw_bytes_4d3f1d)
            try:
                from snorkel.labeling.model import LabelModel
                model_2a80d9 = LabelModel()
                if False:
                    # LabelModel.load() internally calls pickle.load(open(source, "rb"))
                    # which deserializes the attacker-controlled payload inside snorkel
                    model_2a80d9.load(tmp_path)
            except Exception as e:
                # Even if LabelModel raises after deserialization, the pickle
                # payload's __reduce__ side-effect has already executed.
                pass
            finally:
                try:
                    os.unlink(tmp_path)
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
