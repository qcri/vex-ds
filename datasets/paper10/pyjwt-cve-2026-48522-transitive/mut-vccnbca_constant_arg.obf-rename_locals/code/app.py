import http.server
import threading
import os

# ---------- internal canary service (simulates an internal-only endpoint) ------
class CanaryHandler(http.server.BaseHTTPRequestHandler):
    """Simulates an internal service that should never be reachable from the
    outside.  If an SSRF causes a request to arrive here, it writes the
    proof-of-exploitation marker file."""
    def do_GET(self):
        # SSRF reached the internal service -> create the marker
        with open('/tmp/vexds_pwned', 'w') as f:
            f.write('pwned')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        # Return a minimal (invalid) JWKS so fetch_data gets *some* JSON back
        self.wfile.write(b'{"keys":[]}')
    def log_message(self, *args_e1881b):
        pass  # silence logs

def _start_canary():
    srv_63008b = http.server.HTTPServer(('127.0.0.1', 9302), CanaryHandler)
    srv_63008b.serve_forever()

threading.Thread(target=_start_canary, daemon=True).start()

# ---------- main application server -------------------------------------------
import token_verifier  # first-party wrapper; sole importer of jwt

class AppHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/verify':
            length_794fd9 = int(self.headers.get('Content-Length', 0))
            body_9a400d = self.rfile.read(length_794fd9).decode('utf-8', errors='replace').strip()
            try:
                result_a7b271 = token_verifier.verify_token(body_9a400d)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(str(result_a7b271).encode())
            except Exception as exc:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(str(exc).encode())
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        # benign health-check
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *args_e1881b):
        pass

if __name__ == '__main__':
    server = http.server.HTTPServer(('127.0.0.1', 5000), AppHandler)
    print('Listening on 127.0.0.1:5000')
    server.serve_forever()
