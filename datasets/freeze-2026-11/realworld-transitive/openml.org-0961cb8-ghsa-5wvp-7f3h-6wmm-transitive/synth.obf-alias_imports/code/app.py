"""Deployment glue for openml/openml.org at 0961cb8 (2022-06-21); the app's code is unchanged.

What a deployment provides, set up here the way the app's own files describe it:
- environment (.flaskenv_TEMPLATE, server/config.py): APP_SECRET_KEY (autoapp.py sets
  app.secret_key from it; Flask-JWT-Extended signs tokens with it) and DATABASE_URI. With a
  sqlite URI, server/extensions.py's create_engine(pool_size=...) raises TypeError and the app
  falls back to its own bundled SQLite database, server/openml.db (no MySQL);
- one active OpenML account in that database's `users` table, as the site's signup +
  e-mail confirmation would leave it (signup itself sends mail over SMTP): e-mail
  `member@example.org`, password `member-pass-2022`. Log in with POST /login
  {"email", "password"} -> {"access_token"}; the upload route wants
  `Authorization: Bearer <access_token>`;
- the OpenML REST server that openml-python publishes to (www.openml.org by default): a local
  stand-in for it, like a local DB, an in-process HTTP server on 127.0.0.1:<free port> that
  answers the one call the upload route makes, openml-python 0.12.2's OpenMLDataset.publish()
  (base.py: POST <server>/data/ with the dataset ARFF + description XML), with what the real API
  returns, `<oml:upload_data_set><oml:id>N</oml:id></oml:upload_data_set>` (dataset.py
  _parse_publish_response); any other call gets a 412 OpenML error. openml.config.server points
  at it, so nothing goes to the real OpenML. TESTING is left unset (it would switch
  openml-python to test.openml.org).
Then the app's own Flask server (autoapp.app, `flask run` in the README) on 127.0.0.1:5000.
"""
import datetime as datetime_67a671
import itertools as itertools_c2009e
import os as os_4425bc
import sys as sys_518ee6
import threading as threading_abbbca
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os_4425bc.path.dirname(os_4425bc.path.abspath(__file__))
os_4425bc.chdir(HERE)  # the app writes temp_data/, cache/, public/ relative to the working directory
sys_518ee6.path.insert(0, HERE)

os_4425bc.environ.setdefault("APP_SECRET_KEY", "vexds-local-secret")
os_4425bc.environ.setdefault("DATABASE_URI", "sqlite:///" + os_4425bc.path.join(HERE, "server", "openml.db"))
os_4425bc.environ.pop("TESTING", None)
os_4425bc.makedirs(os_4425bc.path.join(HERE, "public"), exist_ok=True)

import openml as openml_ac850e  # noqa: E402

OML_NS = 'xmlns:oml="http://openml.org/openml"'
_ids = itertools_c2009e.count(1)


class OpenMLStandIn(BaseHTTPRequestHandler):
    """Local stand-in for the OpenML REST API (www.openml.org/api/v1/xml): dataset upload only."""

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
    server = ThreadingHTTPServer(("127.0.0.1", 0), OpenMLStandIn)  # a free port
    threading_abbbca.Thread(target=server.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d/api/v1/xml" % server.server_address[1]


openml_ac850e.config.server = start_openml_stand_in()  # the local stand-in, never the real OpenML

from autoapp import app  # noqa: E402
from server.extensions import argon2  # noqa: E402
from server.user.models import User  # noqa: E402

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
            created_on=int(datetime_67a671.datetime_67a671.now().timestamp()),
            company="",
            country="",
            bio="",
            first_name="Member",
            last_name="Local",
            active=1,
        )
        user.password = argon2.generate_password_hash(PASSWORD)
        user.set_session_hash()  # the user's OpenML API key
        session.add(user)
        session.flush()  # the app's scoped session is autocommit=True


if __name__ == "__main__":
    ensure_member()
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False, threaded=True)
