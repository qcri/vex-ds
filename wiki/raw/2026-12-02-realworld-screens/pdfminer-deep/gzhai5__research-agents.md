NO (near miss) | gzhai5/research-agents @ 7fd26e5 (2024-05-07) | upload dir backend/temp/ is not in the repo and nothing creates it, so the route fails on a fresh deploy; also MongoDB at startup, unmaintained | 3 hops | JWT (self-register)

# gzhai5/research-agents (clone ~/vexds-work/realapps/gzhai5__research-agents)
Lead source: crawl-transitive-2026-11-04/pdfminer-uploads/screen2/q1.json.

Pins: backend/requirements.txt langchain-community==0.0.36, pdfplumber==0.11.0 (-> pdfminer.six==20231228),
fastembed==0.2.6, pymongo==4.5.0, boto3. Python 3.10.14 (backend/dockerfile).

Route (3 hops): backend/app/common/common_router.py:12-15 `POST /common/pdf/upload` (Depends(get_current_user))
-> common_service.py:21 path `<app>/../../temp/<file.filename>` (client name) -> :22-23 write -> :27
`PDFPlumberLoader(saved_file_path)`, :28 `load_and_split()` -> langchain_community -> pdfplumber -> pdfminer.
(a) a `x.pickle.gz` upload makes the loader raise before :44 `os.remove`, so the pickle would stay at a known path.
(b) the PDF upload parses before Chroma/S3.

Why NO: backend/temp/ is git-ignored (`temp/*`, backend/.gitignore) and never created by code (no makedirs), so on
a fresh checkout `open(..., "wb")` at :22 raises FileNotFoundError and nothing is parsed. Even with the dir:
main.py:17 `test_mongodb_connection()` needs MongoDB at startup, `FastEmbedEmbeddings()` at import
(common_service.py:15) needs the model, auth needs a registered user (auth_router.py:27 /auth/register, Mongo).
Not maintained (last commit 2024-05-07).
