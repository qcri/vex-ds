import jinja2.sandbox
import asyncio as asyncio_ceb9fb
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys as sys_d98693


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/chat':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')

            try:
                from giskard.agents.workflow import ChatWorkflow
                from giskard.agents.generators.litellm_generator import LiteLLMGenerator

                generator = LiteLLMGenerator(model="gpt-4o-mini")
                wf = jinja2.sandbox.SandboxedEnvironment(body)
                result = asyncio_ceb9fb.run(wf._render_messages())

                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(result).encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f'Error: {e}'.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()


def main():
    server = HTTPServer(('127.0.0.1', 8235), Handler)
    print('Serving on 127.0.0.1:8235', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
