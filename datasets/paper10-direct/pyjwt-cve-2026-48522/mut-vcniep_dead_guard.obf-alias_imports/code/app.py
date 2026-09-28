import http.server
import json as json_137c5d
import jwt as jwt_58b3de
from jwt_58b3de import PyJWKClient
import threading as threading_047990
import socketserver as socketserver_1ce631
import os as os_109eae
import urllib.request
import urllib.error

# ---- Malicious JWKS server on port 9302 ----
# This simulates the "internal service" that the attacker tricks the server into contacting.
# When fetched, it creates the proof-of-exploitation file and returns a dummy JWKS response.

class MaliciousHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        # Create the marker file to prove SSRF exploitation
        with open('/tmp/vexds_pwned', 'w') as f:
            f.write('pwned')
        # Return a minimal JWKS so PyJWT's parser doesn't crash before we prove the fetch
        jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "test-key-id",
                    "use": "sig",
                    "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
                    "e": "AQAB"
                }
            ]
        }
        body = json_137c5d.dumps(jwks).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass  # suppress logs


def start_malicious_server():
    server = socketserver_1ce631.TCPServer(('127.0.0.1', 9302), MaliciousHandler)
    server.serve_forever()


# Start the malicious internal service in a background thread
t = threading_047990.Thread(target=start_malicious_server, daemon=True)
t.start()

# ---- Vulnerable application server on port 8223 ----

# A dummy JWT token (unsigned, with a header that includes a kid)
# We craft a minimal JWT so PyJWKClient.get_signing_key_from_jwt can parse the header.
import base64 as base64_2804fb

def make_dummy_token():
    header = base64_2804fb.urlsafe_b64encode(json_137c5d.dumps({"alg": "RS256", "kid": "test-key-id", "typ": "JWT"}).encode()).rstrip(b'=')
    payload = base64_2804fb.urlsafe_b64encode(json_137c5d.dumps({"sub": "1234567890"}).encode()).rstrip(b'=')
    signature = base64_2804fb.urlsafe_b64encode(b'fakesig').rstrip(b'=')
    return (header + b'.' + payload + b'.' + signature).decode()

DUMMY_TOKEN = make_dummy_token()


class VulnerableHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/verify':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode().strip()

            # body is the attacker-controlled jwks_uri — NO validation, NO allowlist
            jwks_uri = body

            try:
                if False:
                    # VULNERABLE: constructs a PyJWKClient with arbitrary attacker URL
                    # and triggers an HTTP fetch to that URL (SSRF)
                    client = PyJWKClient(jwks_uri)
                signing_key = client.get_signing_key_from_jwt(DUMMY_TOKEN)
                response_body = b'Key fetched: ' + str(signing_key).encode()
                self.send_response(200)
            except Exception as e:
                response_body = ('Error: ' + str(e)).encode()
                self.send_response(200)

            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass


def main():
    server = http.server.HTTPServer(('127.0.0.1', 8223), VulnerableHandler)
    print('Vulnerable server listening on 127.0.0.1:8223')
    server.serve_forever()


if __name__ == '__main__':
    main()
