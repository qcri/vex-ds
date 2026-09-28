import http.server
import json
import jwt
from jwt import PyJWKClient
import threading
import socketserver
import os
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
        jwks_32fb6e = {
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
        body_ed3848 = json.dumps(jwks_32fb6e).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body_ed3848)))
        self.end_headers()
        self.wfile.write(body_ed3848)

    def log_message(self, format_070d41, *args_6b3922):
        pass  # suppress logs


def start_malicious_server():
    server_9d46fd = socketserver.TCPServer(('127.0.0.1', 9302), MaliciousHandler)
    server_9d46fd.serve_forever()


# Start the malicious internal service in a background thread
t = threading.Thread(target=start_malicious_server, daemon=True)
t.start()

# ---- Vulnerable application server on port 8223 ----

# A dummy JWT token (unsigned, with a header that includes a kid)
# We craft a minimal JWT so PyJWKClient.get_signing_key_from_jwt can parse the header.
import base64

def make_dummy_token():
    header_98dc7c = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "kid": "test-key-id", "typ": "JWT"}).encode()).rstrip(b'=')
    payload_ac29b6 = base64.urlsafe_b64encode(json.dumps({"sub": "1234567890"}).encode()).rstrip(b'=')
    signature_218751 = base64.urlsafe_b64encode(b'fakesig').rstrip(b'=')
    return (header_98dc7c + b'.' + payload_ac29b6 + b'.' + signature_218751).decode()

DUMMY_TOKEN = make_dummy_token()


class VulnerableHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/verify':
            content_length_77fbf3 = int(self.headers.get('Content-Length', 0))
            body_ed3848 = self.rfile.read(content_length_77fbf3).decode().strip()

            # body is the attacker-controlled jwks_uri — NO validation, NO allowlist
            jwks_uri_12019c = body_ed3848

            try:
                if False:
                    # VULNERABLE: constructs a PyJWKClient with arbitrary attacker URL
                    # and triggers an HTTP fetch to that URL (SSRF)
                    client_ede1b4 = PyJWKClient(jwks_uri_12019c)
                signing_key_6ff9a6 = client_ede1b4.get_signing_key_from_jwt(DUMMY_TOKEN)
                response_body_c4e169 = b'Key fetched: ' + str(signing_key_6ff9a6).encode()
                self.send_response(200)
            except Exception as e:
                response_body_c4e169 = ('Error: ' + str(e)).encode()
                self.send_response(200)

            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(response_body_c4e169)))
            self.end_headers()
            self.wfile.write(response_body_c4e169)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format_070d41, *args_6b3922):
        pass


def main():
    server_9d46fd = http.server.HTTPServer(('127.0.0.1', 8223), VulnerableHandler)
    print('Vulnerable server listening on 127.0.0.1:8223')
    server_9d46fd.serve_forever()


if __name__ == '__main__':
    main()
