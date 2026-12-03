"""Deployment glue for sutd-rms/fillet-flask at 042bf08 (2020-08-14); the app's code is unchanged,
in fillet_flask/ (its app.py, core_functions.py, helper_functions.py).

What a deployment provides, as fillet_flask/app.py reads it at import: HOME_SITE (the folder the app
keeps its projects in; here fillet_flask/) and FUNCTIONS_KEY (the key of the fillet-functions service
it calls after training starts; any value, the service is not reached). Then the app's own Flask
server (`flask run` in the README, run from the app's folder) on 127.0.0.1:5000, without the debug
reloader.
"""
import os
import sys

APP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fillet_flask")
os.environ.setdefault("HOME_SITE", APP_DIR)
os.environ.setdefault("FUNCTIONS_KEY", "local")
os.chdir(APP_DIR)
sys.path.insert(0, APP_DIR)
sys.modules.pop("app", None)  # this file may be loaded as `app`; the app's own module is fillet_flask/app.py

import app as fillet  # noqa: E402

if __name__ == "__main__":
    fillet.app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
