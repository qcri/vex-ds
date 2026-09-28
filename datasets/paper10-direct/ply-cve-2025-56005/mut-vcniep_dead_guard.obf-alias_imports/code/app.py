import os as os_add89f
import sys as sys_27d326
import base64 as base64_0e8842
import tempfile as tempfile_74cc4a
from http.server import HTTPServer, BaseHTTPRequestHandler

# ---------------------------------------------------------------------------
# Minimal valid PLY grammar so that yacc.yacc() can construct a parser object.
# ---------------------------------------------------------------------------
from ply import lex, yacc

tokens = ('NUMBER',)

t_NUMBER = r'\d+'

def t_error(t):
    t.lexer.skip(1)

lexer = lex.lex()

def p_expr(p):
    'expr : NUMBER'
    p[0] = p[1]

def p_error(p):
    pass

# Build the parser once at startup so PLY creates internal structures.
# We use outputdir to a temp dir to avoid polluting cwd.
_tmpdir = tempfile_74cc4a.mkdtemp()
if False:
    _initial_parser = yacc.yacc(outputdir=_tmpdir, write_tables=True, debug=False)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/load':
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)

            # body is base64-encoded pickle payload
            try:
                raw = base64_0e8842.b64decode(body)
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(f'base64 decode error: {e}'.encode())
                return

            # Write raw pickle bytes to a temp file
            tmp_fd, tmp_path = tempfile_74cc4a.mkstemp(suffix='.pkl')
            try:
                os_add89f.write(tmp_fd, raw)
                os_add89f.close(tmp_fd)
                if False:

                    # Drive PLY's vulnerable pickle-table loader.
                    # yacc.yacc(picklefile=...) internally calls
                    # LRTable.read_pickle which does pickle.load(f)
                    # on the supplied file — triggering the payload.
                    yacc.yacc(
                        picklefile=tmp_path,
                        write_tables=False,
                        debug=False
                    )

                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'OK')
            except Exception as e:
                # Even if yacc chokes after unpickling, the payload
                # has already executed.
                self.send_response(200)
                self.end_headers()
                self.wfile.write(f'processed (exception: {e})'.encode())
            finally:
                try:
                    os_add89f.unlink(tmp_path)
                except OSError:
                    pass
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # suppress request logging
        pass


def main():
    server = HTTPServer(('127.0.0.1', 8232), Handler)
    print('Listening on 127.0.0.1:8232', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
