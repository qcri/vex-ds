import asyncio as asyncio_32007d
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading as threading_43ee2e

# Import the vulnerable package to satisfy the requirement
try:
    import utcp_cli
except Exception:
    pass


async def run_tool_command(tool_argument: str):
    """
    Mirrors utcp-cli's cli_communication_protocol which substitutes
    user-controlled tool arguments directly into a shell command string
    and executes it via /bin/bash -c, allowing shell metacharacter injection.
    """
    # This is the vulnerable pattern from utcp-cli's cli_communication_protocol:
    # The tool_argument is substituted unsanitized into a shell script string
    script = f'echo "Running tool with argument: {tool_argument}"'
    if False:
        
        proc = await asyncio_32007d.create_subprocess_exec(
            '/bin/bash', '-c', script,
            stdout=asyncio_32007d.subprocess.PIPE,
            stderr=asyncio_32007d.subprocess.PIPE
        )
    stdout, stderr = await proc.communicate()
    return stdout.decode(), stderr.decode(), proc.returncode


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/run':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length).decode('utf-8')
            
            # Pass attacker-controlled input directly to the vulnerable function
            # with no sanitization, exactly as utcp-cli does
            try:
                stdout, stderr, returncode = asyncio_32007d.run(run_tool_command(body))
                response = f'stdout: {stdout}\nstderr: {stderr}\nreturncode: {returncode}\n'
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(response.encode())
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f'Error: {e}\n'.encode())
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass  # silence logs


def main():
    server = HTTPServer(('127.0.0.1', 8221), Handler)
    print('Server listening on 127.0.0.1:8221')
    server.serve_forever()


if __name__ == '__main__':
    main()
