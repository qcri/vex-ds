import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "ats")
HOST, PORT = "127.0.0.1", 8000

os.chdir(APP_DIR)
os.environ.update({
    "NLTK_DATA": os.path.join(HERE, "nltk_data"),
    "GROQ_API_KEY": "dummy-local-key",
    "GOOGLE_API_KEY": "dummy-local-key",
    "SECRET_KEY": "local-sandbox-secret",
})
for k in ("SERP_API_KEY", "PORT"):
    os.environ.pop(k, None)

import google.generativeai as genai


def _offline(*_args, **_kwargs):
    raise ConnectionError("local sandbox: no network route to the Gemini API")


genai.GenerativeModel.generate_content = _offline

sys.path[:] = [APP_DIR] + [p for p in sys.path if os.path.abspath(p or ".") != HERE]
_spec = importlib.util.spec_from_file_location("app", os.path.join(APP_DIR, "app.py"))
ats = importlib.util.module_from_spec(_spec)
sys.modules["app"] = ats
_spec.loader.exec_module(ats)

if __name__ == "__main__":
    with ats.app.app_context():
        ats.db.create_all()

    import utils
    utils.preprocess_text("warm up")
    ats.app.run(host=HOST, port=PORT, debug=False, use_reloader=False, threaded=True)
