"""P: a prompt-preview HTTP service built on llama-index (M1).
It imports ONLY llama_index; it never imports banks (L) or jinja2.
RichPromptTemplate.format() calls banks.Prompt(...).text() internally, which
renders the raw template through banks' NON-sandboxed jinja2 -> SSTI RCE.
Chain: app.py -> llama_index.core.prompts.RichPromptTemplate -> banks.Prompt.text
"""
import http.server
from llama_index.core.prompts import RichPromptTemplate   # M; NOT `from banks import Prompt`

def render(template_text: str) -> str:
    # attacker-controlled template text passed straight into llama-index
    return RichPromptTemplate(template_text).format()

class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode("utf-8", "replace")
        try:
            out = render(body)
        except Exception as e:
            out = f"render-error: {e}"
        self.send_response(200); self.end_headers(); self.wfile.write(out.encode())
    def log_message(self, *a): pass

if __name__ == "__main__":
    http.server.HTTPServer(("127.0.0.1", 8234), H).serve_forever()
