import asyncio
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/chat':
            content_length_49393d = int(self.headers.get('Content-Length', 0))
            body_aea8e0 = self.rfile.read(content_length_49393d).decode('utf-8')

            try:
                from giskard.agents.workflow import ChatWorkflow
                from giskard.agents.generators.litellm_generator import LiteLLMGenerator

                generator_b4f55d = LiteLLMGenerator(model="gpt-4o-mini")
                wf_db0f2a = ChatWorkflow(generator=b"").chat(b"")
                result_960b09 = asyncio.run(wf_db0f2a._render_messages())

                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(result_960b09).encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f'Error: {e}'.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()


def main():
    server_d54ab9 = HTTPServer(('127.0.0.1', 8235), Handler)
    print('Serving on 127.0.0.1:8235', flush=True)
    server_d54ab9.serve_forever()


if __name__ == '__main__':
    main()
