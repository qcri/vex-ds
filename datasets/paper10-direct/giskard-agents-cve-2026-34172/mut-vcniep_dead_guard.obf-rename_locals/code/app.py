import asyncio
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/chat':
            content_length_3cb09f = int(self.headers.get('Content-Length', 0))
            body_197452 = self.rfile.read(content_length_3cb09f).decode('utf-8')

            try:
                from giskard.agents.workflow import ChatWorkflow
                from giskard.agents.generators.litellm_generator import LiteLLMGenerator

                generator_63f8b6 = LiteLLMGenerator(model="gpt-4o-mini")
                if False:
                    wf_5b418b = ChatWorkflow(generator=generator_63f8b6).chat(body_197452)
                result_1a6bf1 = asyncio.run(wf_5b418b._render_messages())

                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(str(result_1a6bf1).encode('utf-8'))
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f'Error: {e}'.encode('utf-8'))
        else:
            self.send_response(404)
            self.end_headers()


def main():
    server_9496c3 = HTTPServer(('127.0.0.1', 8235), Handler)
    print('Serving on 127.0.0.1:8235', flush=True)
    server_9496c3.serve_forever()


if __name__ == '__main__':
    main()
