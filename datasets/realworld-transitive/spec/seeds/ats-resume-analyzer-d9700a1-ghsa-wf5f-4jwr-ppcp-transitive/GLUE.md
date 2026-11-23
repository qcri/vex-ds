# Deployment glue notes: ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Docstring of the module (line 1)

```text
Deployment glue for Nikhilp29/ATS-Resume-Analyzer at d9700a1 (repo root in ats/), local sandbox only.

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
```

## Comments

- line 32: `# the app uses the relative dirs uploads/ and the *.pkl files in its cwd`
- line 42: `# Offline, Gemini fails at once instead of retrying for ~10 minutes (see the docstring).`
- line 52: `# Load the repo's app.py under its own module name, from ats/ (this glue is also named app.py).`
- line 62: `# Load the NLTK corpora once at start, as a warmed-up deployment would: WordNet is otherwise`
- line 63: `# loaded lazily by the first request, which under the verifier's coverage tracing outlasts the`
- line 64: `# client's timeout (2026-11-06 check: benign_handled had no trace). The app's code is unchanged.`
