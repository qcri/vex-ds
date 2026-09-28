import os
import sys
import base64
import tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler

# ---------------------------------------------------------------------------
# Minimal valid PLY grammar so that yacc.yacc() can construct a parser object.
# ---------------------------------------------------------------------------
from ply import lex, yacc

tokens = ('NUMBER',)

t_NUMBER = r'\d+'

def t_error(t_463d53):
    t_463d53.lexer.skip(1)

lexer = lex.lex()

def p_expr(p_606fc0):
    'expr : NUMBER'
    p_606fc0[0] = p_606fc0[1]

def p_error(p_606fc0):
    pass

# Build the parser once at startup so PLY creates internal structures.
# We use outputdir to a temp dir to avoid polluting cwd.
_tmpdir = tempfile.mkdtemp()
_initial_parser = yacc.yacc(outputdir=_tmpdir, write_tables=True, debug=False)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/load':
            content_length_5ce63d = int(self.headers.get('Content-Length', 0))
            body_e2fb1c = self.rfile.read(content_length_5ce63d)

            # body is base64-encoded pickle payload
            try:
                raw_143602 = base64.b64decode(body_e2fb1c)
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(f'base64 decode error: {e}'.encode())
                return

            # Write raw pickle bytes to a temp file
            tmp_fd, tmp_path = tempfile.mkstemp(suffix='.pkl')
            try:
                os.write(tmp_fd, raw_143602)
                os.close(tmp_fd)

                # Drive PLY's vulnerable pickle-table loader.
                # yacc.yacc(picklefile=...) internally calls
                # LRTable.read_pickle which does pickle.load(f)
                # on the supplied file — triggering the payload.
                yacc.yacc(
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
                    os.unlink(tmp_path)
                except OSError:
                    pass
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format_29bb4c, *args_0909fd):
        # suppress request logging
        pass


def main():
    server_23a921 = HTTPServer(('127.0.0.1', 8232), Handler)
    print('Listening on 127.0.0.1:8232', flush=True)
    server_23a921.serve_forever()


if __name__ == '__main__':
    main()
