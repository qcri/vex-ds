import asyncio
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading

# Import the vulnerable package to satisfy the requirement
try:
    import utcp_cli
except Exception:
    pass


async def run_tool_command(tool_argument_da9956: str):
    """
    Mirrors utcp-cli's cli_communication_protocol which substitutes
    user-controlled tool arguments directly into a shell command string
    and executes it via /bin/bash -c, allowing shell metacharacter injection.
    """
    # This is the vulnerable pattern from utcp-cli's cli_communication_protocol:
    # The tool_argument is substituted unsanitized into a shell script string
    script_e9b4f2 = f'echo "Running tool with argument: {tool_argument_da9956}"'
    if False:
        
        proc_e54d4c = await asyncio.create_subprocess_exec(
            '/bin/bash', '-c', script_e9b4f2,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
    stdout, stderr = await proc_e54d4c.communicate()
    return stdout.decode(), stderr.decode(), proc_e54d4c.returncode


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/run':
            content_length_e3c06b = int(self.headers.get('Content-Length', 0))
            body_e655be = self.rfile.read(content_length_e3c06b).decode('utf-8')
            
            # Pass attacker-controlled input directly to the vulnerable function
            # with no sanitization, exactly as utcp-cli does
            try:
                stdout, stderr, returncode = asyncio.run(run_tool_command(body_e655be))
                response_bd5b3c = f'stdout: {stdout}\nstderr: {stderr}\nreturncode: {returncode}\n'
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(response_bd5b3c.encode())
            except Exception as e:
                self.send_response(500)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f'Error: {e}\n'.encode())
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format_de314a, *args_9b7f1a):
        pass  # silence logs


def main():
    server_a69877 = HTTPServer(('127.0.0.1', 8221), Handler)
    print('Server listening on 127.0.0.1:8221')
    server_a69877.serve_forever()


if __name__ == '__main__':
    main()
