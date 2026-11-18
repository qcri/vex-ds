"""Deployment glue for Nikhilp29/ATS-Resume-Analyzer at d9700a1 (repo root in ats/), local sandbox only.

Does what the app's Dockerfile and its own `__main__` do, on 127.0.0.1:8000 instead of 0.0.0.0:7860:
  - the three Git LFS model files (ats_model.pkl, job_role_model.pkl, tfidf_vectorizer.pkl) are the
    repo's own objects at d9700a1 (fetched from GitHub LFS, sha256 = the pointer oids), in ats/;
  - NLTK data as the Dockerfile pre-downloads it (punkt punkt_tab stopwords wordnet), in nltk_data/,
    with NLTK_DATA pointing there (Dockerfile: ENV NLTK_DATA); the app's nltk.download() calls at import
    then fail offline and are non-fatal. Trimmed on 2026-11-10 to what the app reads (#107 review):
    English punkt_tab and stopwords, wordnet, and punkt's README only, so nltk.data.find('tokenizers/punkt')
    still passes (NLTK 3.9 no longer loads the punkt pickles). Offline, the trimmed and the full set give the
    same tokens, English stopwords and lemmas (nltk 3.9.1, Python 3.10);
  - db.create_all() in an app context (the app's __main__ does it before app.run), on a fresh SQLite
    file (Flask-SQLAlchemy: ats/instance/users.db; the committed users.db is left out of the staging:
    it holds the developer's accounts);
  - dummy GROQ_API_KEY / GOOGLE_API_KEY (Groq() raises at import without one; both clients are only
    called after the PDF parse and fail offline, which the app catches). Gemini's client does not fail
    by itself: google.api_core retries the unreachable API for about 10 minutes, so a harmless PDF's
    /predict outlasted the PoC's timeout and the benign run never answered (2026-11-12 freeze rerun:
    both mutants under_investigation). GenerativeModel.generate_content raises at once instead, as a
    deployment with no network route would; the app catches it (ats/app.py:223-227).
The app's code is unchanged, except ats/simple.py (never imported): its hardcoded upstream Google API key
is replaced with DUMMY_GOOGLE_API_KEY (#107 review). This file imports the repo's app.py as module `app` from ats/.
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "ats")
HOST, PORT = "127.0.0.1", 8000

os.chdir(APP_DIR)  # the app uses the relative dirs uploads/ and the *.pkl files in its cwd
os.environ.update({
    "NLTK_DATA": os.path.join(HERE, "nltk_data"),
    "GROQ_API_KEY": "dummy-local-key",
    "GOOGLE_API_KEY": "dummy-local-key",
    "SECRET_KEY": "local-sandbox-secret",
})
for k in ("SERP_API_KEY", "PORT"):
    os.environ.pop(k, None)

# Offline, Gemini fails at once instead of retrying for ~10 minutes (see the docstring).
import google.generativeai as genai  # noqa: E402


def _offline(*_args, **_kwargs):
    raise ConnectionError("local sandbox: no network route to the Gemini API")


genai.GenerativeModel.generate_content = _offline

# Load the repo's app.py under its own module name, from ats/ (this glue is also named app.py).
sys.path[:] = [APP_DIR] + [p for p in sys.path if os.path.abspath(p or ".") != HERE]
_spec = importlib.util.spec_from_file_location("app", os.path.join(APP_DIR, "app.py"))
ats = importlib.util.module_from_spec(_spec)
sys.modules["app"] = ats
_spec.loader.exec_module(ats)

if __name__ == "__main__":
    with ats.app.app_context():
        ats.db.create_all()
    # Load the NLTK corpora once at start, as a warmed-up deployment would: WordNet is otherwise
    # loaded lazily by the first request, which under the verifier's coverage tracing outlasts the
    # client's timeout (2026-11-06 check: benign_handled had no trace). The app's code is unchanged.
    import utils
    utils.preprocess_text("warm up")
    ats.app.run(host=HOST, port=PORT, debug=False, use_reloader=False, threaded=True)
