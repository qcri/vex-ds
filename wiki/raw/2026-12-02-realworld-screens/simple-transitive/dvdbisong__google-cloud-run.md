NO: pair A. 2019 Cloud Run tutorial; fsspec not installed and pandas resolves < 1.1 at the commit.
- commit ef1ca224 (2019-07-07), 2 stars. pandas-profile/app.py:13-16 GET /profile -> pd.read_csv(request.args.get('data')) (shape is right, 2 hops).
- Dockerfile: python:3.7, pip install flask gunicorn numpy pandas pandas-profiling matplotlib (unpinned). In 2019-07 pandas is 0.24/0.25: no fsspec code path (PANDAS-FSSPEC.md: <= 1.0 never calls fsspec). No fsspec in the deps either.
- Also a tutorial repo, not an app.
