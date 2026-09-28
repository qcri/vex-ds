import jinja2.sandbox
import asyncio
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/chat':
            content_length_92934f = int(self.headers.get('Content-Length', 0))
            body_1dd813 = self.rfile.read(content_length_92934f).decode('utf-8')

            try:
                from giskard.agents.workflow import ChatWorkflow
                from giskard.agents.generators.litellm_generator import LiteLLMGenerator

                generator_1bfa67 = LiteLLMGenerator(model="gpt-4o-mini")
                wf_0e845f = jinja2.sandbox.SandboxedEnvironment(body_1dd813)
                result_c407ff = asyncio.run(wf_0e845f._render_messages())

                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(result_c407ff).encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f'Error: {e}'.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()


def main():
    server_f6b863 = HTTPServer(('127.0.0.1', 8235), Handler)
    print('Serving on 127.0.0.1:8235', flush=True)
    server_f6b863.serve_forever()


if __name__ == '__main__':
    main()
