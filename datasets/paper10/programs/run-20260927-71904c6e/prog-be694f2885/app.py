import http.server
import threading as threading_047362
import os as os_ab2b17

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
    def log_message(self, *args):
        pass  # silence logs

def _start_canary():
    srv = http.server.HTTPServer(('127.0.0.1', 9302), CanaryHandler)
    srv.serve_forever()

threading_047362.Thread(target=_start_canary, daemon=True).start()

# ---------- main application server -------------------------------------------
import token_verifier as token_verifier_35a0e5  # first-party wrapper; sole importer of jwt

class AppHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/verify':
            length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(length).decode('utf-8', errors='replace').strip()
            try:
                result = token_verifier_35a0e5.verify_token(body)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(str(result).encode())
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

    def log_message(self, *args):
        pass

if __name__ == '__main__':
    server = http.server.HTTPServer(('127.0.0.1', 5000), AppHandler)
    print('Listening on 127.0.0.1:5000')
    server.serve_forever()
