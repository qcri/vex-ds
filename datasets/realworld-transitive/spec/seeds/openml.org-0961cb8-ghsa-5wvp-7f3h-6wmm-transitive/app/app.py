import datetime
import itertools
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)

os.environ.setdefault("APP_SECRET_KEY", "vexds-local-secret")
os.environ.setdefault("DATABASE_URI", "sqlite:///" + os.path.join(HERE, "server", "openml.db"))
os.environ.pop("TESTING", None)
os.makedirs(os.path.join(HERE, "public"), exist_ok=True)

import openml

OML_NS = 'xmlns:oml="http://openml.org/openml"'
_ids = itertools.count(1)


class OpenMLStandIn(BaseHTTPRequestHandler):
    def _reply(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.rstrip("/").endswith("/api/v1/xml/data"):
            self._reply(200, '<oml:upload_data_set %s><oml:id>%d</oml:id></oml:upload_data_set>\n'
                        % (OML_NS, next(_ids)))
        else:
            self._error()

    def do_GET(self):
        self._error()

    def _error(self):
        self._reply(412, '<oml:error %s><oml:code>0</oml:code><oml:message>not in the local stand-in'
                    '</oml:message></oml:error>\n' % OML_NS)

    def log_message(self, *args):
        pass


def start_openml_stand_in():
    server = ThreadingHTTPServer(("127.0.0.1", 0), OpenMLStandIn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d/api/v1/xml" % server.server_address[1]


openml.config.server = start_openml_stand_in()

from autoapp import app
from server.extensions import argon2
from server.user.models import User

EMAIL = "member@example.org"
PASSWORD = "member-pass-2022"


def ensure_member():
    with app.app_context():
        session = User.query.session
        if User.query.filter_by(email=EMAIL).first() is not None:
            return
        user = User(
            username=EMAIL,
            email=EMAIL,
            ip_address="127.0.0.1",
            created_on=int(datetime.datetime.now().timestamp()),
            company="",
            country="",
            bio="",
            first_name="Member",
            last_name="Local",
            active=1,
        )
        user.password = argon2.generate_password_hash(PASSWORD)
        user.set_session_hash()
        session.add(user)
        session.flush()


if __name__ == "__main__":
    ensure_member()
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False, threaded=True)
