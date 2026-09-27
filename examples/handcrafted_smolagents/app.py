"""Reference vulnerable consumer of smolagents 1.23.0 (CVE-2025-14931).

A small HTTP server that reproduces the vulnerable result-handling path of
smolagents' `RemotePythonExecutor.run_code_raise_errors`: the base64-encoded
"final answer" value returned by a remote code-execution sandbox is decoded
and unpickled with NO validation, so a malicious/compromised execution server
achieves arbitrary code execution on the host running the agent.

Used as a *stand-in* for the LLM-driven Synth stage in the end-to-end example,
exactly like the PyYAML fixture: the rest of the pipeline (V, Mut, Obf) runs on
this program unmodified, so the example needs no API key. The vulnerable sink
(`pickle.loads` on attacker bytes) is reproduced verbatim from smolagents'
remote_executors.py rather than standing up a real E2B/Docker/Wasm sandbox.

Do not import this module from production code; it is a research fixture.
"""

import base64
import json
import pickle

import smolagents  # noqa: F401  -- the vulnerable dependency (CVE-2025-14931)
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        try:
            # Intentional: smolagents CVE-2025-14931 sink. The remote sandbox's
            # FinalAnswerException value is unpickled with no validation.
            final_answer = pickle.loads(base64.b64decode(body))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(repr(final_answer).encode("utf-8"))
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(exc).encode("utf-8"))
        # Shut the server down so the verifier terminates promptly.
        import threading
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_):
        return


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", 8200), Handler)
    srv.serve_forever()
