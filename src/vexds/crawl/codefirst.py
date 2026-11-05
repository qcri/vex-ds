"""`vexds crawl codefirst`: the code-first route of the transitive crawl
(wiki/suggestions/transitive-crawl.md), with the maintained-projects filter.

Lockfile-first found apps that have the vulnerable library but never feed it
attacker data (0 of 220 for pyarrow, 2026-10-21); code-first starts from code
where an outside input meets the call that reaches the bug, then checks the
version. Only maintained repos are kept (Mohannad, #23, 2026-10-21: discard what
is not maintained), where maintained means activity, not popularity (Cathrine,
2026-10-22): a commit on the default branch within 6 months, 5+ commits in 12
months, not archived, not a fork. Stars, last push and commit counts are
recorded for every repo; a stricter rule is a `--refilter`, not a new crawl.

A candidate here is a lead from search hits, not a label: whether the input
really reaches the call is the harmless run's question
(wiki/suggestions/real-world-labelling.md).
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import tomllib
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from ..harvest import sources
from . import lockfiles, locks

# Per library: the advisory, its affected range, and code searches for an
# outside input in the same file as the call that reaches the bug. Read from the
# advisory and its fix (2026-10-21, Claude). Each range is checked against stage 1's
# advisories_ranked.json by tests/unit/test_crawl_codefirst.py; a target with two
# advisories keeps one range each (`ranges`), so a pin is tagged only with the
# advisories that cover it (#65 review).
TARGETS: dict[str, dict] = {
    "pyarrow": {
        "advisory": "GHSA-5wvp-7f3h-6wmm", "cve": "CVE-2023-47248", "affected": ">=0.14.0,<14.0.1",
        "queries": [
            "file_uploader read_parquet language:python",
            "file_uploader read_feather language:python",
            "UploadFile read_parquet language:python",
            "UploadFile read_feather language:python",
            '"request.files" read_parquet language:python',
            '"request.files" read_feather language:python',
            "gr.File read_parquet language:python",
        ],
    },
    # Transitive (P -> M -> L), the shape of the admitted dtale and featurebyte: the app hands an
    # upload or a client-given URL to a reader whose own code calls pyarrow (pandas.read_parquet /
    # read_feather, dask.dataframe.read_parquet, geopandas.read_parquet). Input shapes the first
    # pyarrow pass did not search: Dash uploads (base64 contents), Django request.FILES, Panel and
    # Gradio widgets, a URL from the request (the attacker hosts the file).
    "pyarrow-readers": {
        "library": "pyarrow",
        "advisory": "GHSA-5wvp-7f3h-6wmm", "cve": "CVE-2023-47248", "affected": ">=0.14.0,<14.0.1",
        "queries": [
            "dcc.Upload read_parquet language:python",
            "dcc.Upload read_feather language:python",
            "read_parquet b64decode language:python",
            "read_feather b64decode language:python",
            "request.FILES read_parquet language:python",
            "request.FILES read_feather language:python",
            "FileStorage read_parquet language:python",
            "pn.widgets.FileInput read_parquet language:python",
            "gr.UploadButton read_parquet language:python",
            "read_parquet request.args language:python",
            "read_parquet request.json language:python",
            "read_parquet Query url language:python",
            "read_feather request.args language:python",
            "dd.read_parquet request language:python",
            "gpd.read_parquet UploadFile language:python",
            "geopandas read_parquet request.files language:python",
        ],
    },
    # pyarrow-readers' three searches that hit the 1000-result cap (2026-11-05: "read_parquet
    # Query url" 35,968 files, "read_parquet b64decode" 2,736, "dd.read_parquet request" 1,058),
    # split by the files routes and Dash callbacks live in, and by size, so each stays under it.
    "pyarrow-readers-split": {
        "library": "pyarrow",
        "advisory": "GHSA-5wvp-7f3h-6wmm", "cve": "CVE-2023-47248", "affected": ">=0.14.0,<14.0.1",
        "queries": [
            *[f"read_parquet Query url filename:{f} language:python"
              for f in ("main.py", "app.py", "api.py", "routes.py", "router.py", "views.py",
                        "server.py", "endpoints.py")],
            "read_parquet Query url path:routers language:python",
            "read_parquet Query url path:api language:python",
            *[f"read_parquet b64decode filename:{f} language:python"
              for f in ("app.py", "callbacks.py", "index.py", "dashboard.py", "main.py", "utils.py")],
            *[f"read_parquet b64decode size:{s} language:python"
              for s in ("<3000", "3000..8000", "8000..20000", ">20000")],
            *[f"dd.read_parquet request filename:{f} language:python"
              for f in ("app.py", "main.py", "api.py", "views.py", "server.py")],
        ],
    },
    # Transitive (P -> M -> L) through other readers whose own code opens the file with pyarrow:
    # Hugging Face datasets (load_dataset("parquet"), Dataset.from_parquet), polars with
    # use_pyarrow=True, Ray Data's read_parquet.
    "pyarrow-datasets": {
        "library": "pyarrow",
        "advisory": "GHSA-5wvp-7f3h-6wmm", "cve": "CVE-2023-47248", "affected": ">=0.14.0,<14.0.1",
        "queries": [
            'load_dataset "parquet" data_files UploadFile language:python',
            'load_dataset "parquet" data_files file_uploader language:python',
            'load_dataset "parquet" data_files request language:python',
            "Dataset.from_parquet UploadFile language:python",
            "Dataset.from_parquet file_uploader language:python",
            "Dataset.from_parquet request language:python",
            "read_parquet use_pyarrow file_uploader language:python",
            "read_parquet use_pyarrow UploadFile language:python",
            "ray.data.read_parquet request language:python",
        ],
    },
    # Transitive (P -> M -> L): a user-chosen model loaded through a wrapper whose own code calls
    # transformers' from_pretrained; the model's config.json sets _attn_implementation_internal to
    # an attacker's Hub kernel (CVE-2026-4372, fix a7f8e7f). Needs transformers' hub_kernels
    # integration and the `kernels` package installed: check both when screening. Apps calling
    # from_pretrained themselves are direct, so not searched here.
    "transformers-wrappers": {
        "library": "transformers",
        "advisory": "GHSA-29pf-2h5f-8g72", "cve": "CVE-2026-4372", "affected": "<5.3.0",
        "queries": [
            "SentenceTransformer(model_name request language:python",
            "SentenceTransformer st.text_input language:python",
            "SentenceTransformer gr.Textbox language:python",
            "SentenceTransformer model_name Query language:python",
            "CrossEncoder model_name request language:python",
            "DiffusionPipeline.from_pretrained request language:python",
            "DiffusionPipeline.from_pretrained gr.Textbox language:python",
            "PeftModel.from_pretrained request language:python",
            "AutoPeftModelForCausalLM request language:python",
        ],
    },
    # The JWKS URL must come from the attacker: built from the token's own header or claims before
    # it is verified (jku, iss). A URL from configuration is a VCCA shape.
    "pyjwt": {
        "advisory": "GHSA-993g-76c3-p5m4, GHSA-9v7f-9g4p-ffgj", "cve": "CVE-2026-48522, CVE-2026-102267",
        "ranges": {"GHSA-993g-76c3-p5m4": ">=2.0.0,<=2.12.1", "GHSA-9v7f-9g4p-ffgj": "<=2.13.0"},
        "queries": [
            "PyJWKClient jku language:python",
            "PyJWKClient get_unverified_header language:python",
            "PyJWKClient get_unverified_claims language:python",
            'PyJWKClient "verify_signature": False language:python',
            "PyJWKClient request.headers language:python",
        ],
    },
    # A references document or a reference:// URL must come from the attacker: a user-given URL or
    # file passed to fsspec or xarray.
    # The same CVE, searched for services: a web route that opens a dataset URL a client sends,
    # as a Kerchunk reference (TiTiler-style tile servers take `reference=true`) or via xarray.
    "fsspec-services": {
        "library": "fsspec",
        "advisory": "GHSA-27vj-qcqg-25rc", "cve": "CVE-2026-104851", "affected": ">=0.9.0,<2026.6.0",
        "queries": [
            '"reference://" FastAPI language:python',
            '"reference://" flask language:python',
            'kerchunk Query language:python',
            '"engine=\"kerchunk\"" Query language:python',
            'reference: bool Query open_dataset language:python',
            'titiler xarray reference language:python',
            'open_dataset storage_options "fo" request language:python',
            'xpublish reference language:python',
            'open_virtual_dataset request language:python',
        ],
    },
    # Transitive (P -> M -> L): the app hands a user's prompt template to a package that renders
    # it with Jinja2's sandbox; the breakout is in Jinja2. M: langchain-core (template_format
    # "jinja2"), Haystack's PromptBuilder. The template must come from the user, not the code.
    "jinja2-templates": {
        "library": "jinja2",
        "advisory": "GHSA-cpwx-vrp4-4pq7", "cve": "CVE-2025-27516", "affected": "<=3.1.5",
        "queries": [
            'template_format="jinja2" request language:python',
            'template_format="jinja2" st.text_area language:python',
            'template_format="jinja2" gr.Textbox language:python',
            'PromptTemplate jinja2 request.json language:python',
            'ChatPromptTemplate template_format jinja2 language:python',
            'PromptBuilder template request language:python',
            'PromptBuilder template st.text_area language:python',
            'from_template template_format="jinja2" language:python',
        ],
    },
    # Transitive (P -> M -> L): the app lets a user pick the model transformers loads; transformers
    # calls torch.load on its weights (the torch pilot, 2026-10-15). The model id must come from
    # the user, not a constant.
    "torch-transformers": {
        "library": "torch",
        "advisory": "GHSA-53q9-r3pm-6pq6", "cve": "CVE-2025-32434", "affected": "<2.6.0",
        "queries": [
            "from_pretrained st.text_input language:python",
            "from_pretrained gr.Textbox model language:python",
            "from_pretrained request.form model language:python",
            "from_pretrained request.json model_name language:python",
            "from_pretrained UploadFile language:python",
            "AutoModel.from_pretrained model_path request language:python",
            "pipeline model= st.selectbox language:python",
            "from_pretrained gr.Dropdown language:python",
        ],
    },
    # Transitive (P -> M -> L), the shape of the one admitted real app (titiler-multidim): a service
    # opens a dataset from a URL a client sends, and the reference file there is rendered by fsspec's
    # ReferenceFileSystem. M: the titiler-xarray package, xarray, kerchunk.
    "fsspec-via-titiler": {
        "library": "fsspec",
        "advisory": "GHSA-27vj-qcqg-25rc", "cve": "CVE-2026-104851", "affected": ">=0.9.0,<2026.6.0",
        "queries": [
            "from titiler.xarray language:python",
            "titiler.xarray.factory language:python",
            "titiler.xarray.io language:python",
            'xarray.open_dataset "reference" request language:python',
            'open_dataset engine="kerchunk" language:python',
            "kerchunk open_dataset Query language:python",
            "xr.open_dataset url Query language:python",
            "xr.open_zarr request.args language:python",
        ],
    },
    # A wider net for user-supplied Jinja2 templates through langchain-core / Haystack: the template
    # built from a request, form or a stored, user-edited pipeline.
    "jinja2-user-templates": {
        "library": "jinja2",
        "advisory": "GHSA-cpwx-vrp4-4pq7", "cve": "CVE-2025-27516", "affected": "<=3.1.5",
        "queries": [
            "from_template(request language:python",
            "PromptTemplate(template=request language:python",
            "ChatPromptTemplate.from_template(body language:python",
            'template_format="jinja2" Body language:python',
            'template_format="jinja2" user_template language:python',
            "PromptBuilder(template=request language:python",
            "Pipeline.loads request haystack language:python",
            "SandboxedEnvironment from_string request language:python",
        ],
    },
    # More user-chosen models through other wrappers of torch.load (transformers' pipeline,
    # sentence-transformers, diffusers).
    "torch-more-models": {
        "library": "torch",
        "advisory": "GHSA-53q9-r3pm-6pq6", "cve": "CVE-2025-32434", "affected": "<2.6.0",
        "queries": [
            "SentenceTransformer(model_name request language:python",
            "SentenceTransformer st.text_input language:python",
            "DiffusionPipeline.from_pretrained request language:python",
            "pipeline(model=request language:python",
            "pipeline(task model= gr.Textbox language:python",
            "from_pretrained Query model_id language:python",
            "from_pretrained hf_hub_download request language:python",
            "AutoModelForCausalLM.from_pretrained model_name Form language:python",
        ],
    },
    # Transitive (P -> M -> L): the app hands a user's repository URL to a loader that clones it with
    # GitPython (langchain's GitLoader, gitingest); the repository's own content is the attack.
    "gitpython-loaders": {
        "library": "gitpython",
        "advisory": "GHSA-239g-whfq-7xj9", "cve": "CVE-2026-87817", "affected": "<=3.1.59",
        "queries": [
            "GitLoader(clone_url language:python",
            "GitLoader clone_url request language:python",
            "GitLoader clone_url st.text_input language:python",
            "from gitingest import ingest language:python",
            "ingest_async gitingest request language:python",
            "gitingest ingest st.text_input language:python",
            "GitLoader repo_path clone_url Form language:python",
            "clone_url=repo_url GitLoader language:python",
        ],
    },
    # Direct or transitive: user text or HTML reaches reportlab's markup parser, whose color
    # attribute is evaluated by rl_safe_eval (CVE-2023-33733, a public payload in <font color=...>).
    # Direct: the app builds a Paragraph from the user's text. Transitive (P -> xhtml2pdf -> L):
    # the app hands user HTML to pisa.CreatePDF. Text the app escapes first is a VCCA shape.
    "reportlab-markup": {
        "library": "reportlab",
        "advisory": "GHSA-9q9m-c65c-37pq", "cve": "CVE-2023-33733", "affected": "<=3.6.12",
        "queries": [
            "Paragraph request.form reportlab language:python",
            "Paragraph request.json reportlab language:python",
            "Paragraph st.text_area reportlab language:python",
            "Paragraph gr.Textbox reportlab language:python",
            "pisa.CreatePDF request language:python",
            "pisa.CreatePDF request.form language:python",
            "pisa.CreatePDF st.text_area language:python",
            "pisa.CreatePDF UploadFile language:python",
        ],
    },
    # Transitive (P -> pdfplumber / langchain's PDF loaders -> L): an uploaded PDF names its own
    # CMap file, and pdfminer.six unpickles any *.pickle.gz path it gives (CVE-2025-64512). The
    # pickle must already be on the server (another upload kept at a known path).
    "pdfminer-uploads": {
        "library": "pdfminer.six",
        "advisory": "GHSA-wf5f-4jwr-ppcp", "cve": "CVE-2025-64512", "affected": "<20251107",
        "queries": [
            "pdfplumber.open UploadFile language:python",
            "pdfplumber.open request.files language:python",
            "pdfplumber.open st.file_uploader language:python",
            "pdfminer extract_text UploadFile language:python",
            "pdfminer extract_text request.files language:python",
            "PDFMinerLoader UploadFile language:python",
            "PDFPlumberLoader UploadFile language:python",
            "PDFPlumberLoader st.file_uploader language:python",
        ],
    },
    "fsspec": {
        "advisory": "GHSA-27vj-qcqg-25rc", "cve": "CVE-2026-104851", "affected": ">=0.9.0,<2026.6.0",
        "queries": [
            '"reference://" request language:python',
            'fsspec.filesystem "reference" fo language:python',
            "ReferenceFileSystem request language:python",
            "ReferenceFileSystem UploadFile language:python",
            'open_dataset "reference://" language:python',
            "fsspec.open request.args language:python",
            "fsspec.open UploadFile language:python",
        ],
    },
}

LOCKS = ("poetry.lock", "uv.lock", "pdm.lock")
DEP_FILES = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock",
             "requirements.txt", "requirements.lock", "pyproject.toml")
# "Maintained" is activity, not popularity (Cathrine, 2026-10-22): a commit on the default branch
# within 6 months, at least 5 commits in 12 months, not archived, not a fork. Stars are recorded only.
# Bot commits do not count (Mohannad, #65): a repo whose only commits are dependency bumps or
# scheduled updates is not maintained by anyone.
RULE = {"commit_within_days": 183, "min_commits_year": 5}


def maintained(info: dict, *, commit_within_days: int, min_commits_year: int, today: date) -> bool:
    """Someone is working on it: recent and repeated commits on the default branch, not archived,
    not a fork (a fork is usually someone's copy of the project)."""
    if not info or info.get("archived") or info.get("fork"):
        return False
    last = info.get("last_commit")
    if last is None or date.fromisoformat(last[:10]) < today - timedelta(days=commit_within_days):
        return False
    return (info.get("commits_year") or 0) >= min_commits_year


BOTS = ("dependabot", "renovate", "github-actions")


def ranges(t: dict) -> dict[str, str]:
    """{advisory: affected range} of a target: its `ranges`, else its one advisory's `affected`."""
    return t.get("ranges") or {t["advisory"]: t["affected"]}


def human_commits(commits: list[dict]) -> list[dict]:
    """The commits not made by a bot: GitHub marks app accounts `Bot` and names them `x[bot]`;
    the named bots are also caught by their commit author name when no account is linked."""
    def bot(c):
        acct = c.get("author") or {}
        login = (acct.get("login") or "").lower()
        name = ((c.get("commit") or {}).get("author") or {}).get("name", "").lower()
        return acct.get("type") == "Bot" or login.endswith("[bot]") or name.endswith("[bot]") or \
            any(b in login or b in name for b in BOTS)
    return [c for c in commits if not bot(c)]


def _get_json_cached(url: str):
    def get(u):
        status, body = lockfiles.get(u, {"Accept": "application/vnd.github+json"})
        return body if status == 200 else None
    body = lockfiles._cached(url, get)
    return json.loads(body) if body is not None else None


GRAPHQL = "https://api.github.com/graphql"
GRAPHQL_FIRST = os.environ.get("VEXDS_CRAWL_GRAPHQL", "1") != "0"   # 0: the REST path only
GQL_BATCH = 25          # repos per query: ~1 point of the 5,000-point hour, against 1-2 REST calls each
GQL_PARALLEL = 4        # queries at a time


def _graphql(query: str) -> dict | None:
    """One GraphQL query, cached like the REST answers. A spent budget is waited out (until the
    reset GitHub reports), not turned into failed lookups; another error is None."""
    body = json.dumps({"query": query})

    def fetch(_key):
        for _ in range(3):
            req = urllib.request.Request(GRAPHQL, data=body.encode(), method="POST",
                                         headers=sources._headers(GRAPHQL, {"Content-Type": "application/json"}))
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    raw = r.read()
            except urllib.error.HTTPError as e:
                if e.code in (403, 429):
                    _wait_for_reset(e.headers)
                    continue
                return None
            except (OSError, ValueError):
                time.sleep(5)
                continue
            doc = json.loads(raw)
            if any(err.get("type") == "RATE_LIMITED" for err in doc.get("errors") or []):
                _wait_for_reset({})
                continue
            return raw if "data" in doc else None
        return None
    raw = lockfiles._cached("graphql:" + body, fetch)
    return json.loads(raw)["data"] if raw else None


def _wait_for_reset(headers) -> None:
    """Sleep until GitHub's rate-limit reset (from the response, else asked for), at most an hour."""
    reset = headers.get("x-ratelimit-reset") if headers else None
    if reset is None:
        d = _get_json_cached_live("https://api.github.com/rate_limit")
        reset = ((d or {}).get("resources", {}).get("graphql") or {}).get("reset")
    wait = min(3600, max(30, int(reset or 0) - int(time.time()) + 5)) if reset else 60
    time.sleep(wait)


def _get_json_cached_live(url: str):
    status, body = lockfiles.get(url, {"Accept": "application/vnd.github+json"})
    return json.loads(body) if status == 200 and body else None


def _gql_repos(repos: list[str], since: str) -> str:
    parts = []
    for i, repo in enumerate(repos):
        owner, _, name = repo.partition("/")
        parts.append(
            f"r{i}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) {{ stargazerCount pushedAt "
            f"isArchived isFork defaultBranchRef {{ name target {{ ... on Commit {{ history(since: \"{since}\", "
            f"first: 100) {{ nodes {{ committedDate author {{ name user {{ login }} }} }} }} }} }} }} }}")
    return "query {\n" + "\n".join(parts) + "\n}"


def prefetch_repo_info(repos: list[str], today: date, *, commit_within_days: int, log=print) -> dict[str, dict]:
    """repo_info for many repos through GraphQL, GQL_BATCH at a time: the same fields and the same
    rule as the REST path (commits only for a repo pushed within the window, the last 100 of the
    year on the default branch, bots left out). A repo GitHub does not return is lookup_failed."""
    since = f"{(today - timedelta(days=365)).isoformat()}T00:00:00Z"
    out: dict[str, dict] = {}
    batches = [repos[k:k + GQL_BATCH] for k in range(0, len(repos), GQL_BATCH)]
    with ThreadPoolExecutor(GQL_PARALLEL) as pool:       # a big repo's history is slow to answer
        answers = pool.map(lambda b: _graphql(_gql_repos(b, since)) or {}, batches)
        for n, (batch, data) in enumerate(zip(batches, answers), 1):
            _facts(batch, data, out, today, commit_within_days)
            if n % 20 == 0:
                log(f"repo facts: {n * GQL_BATCH}/{len(repos)}", flush=True)
    return out


def _facts(batch: list[str], data: dict, out: dict, today: date, commit_within_days: int) -> None:
    for i, repo in enumerate(batch):
        d = data.get(f"r{i}")
        if not d:
            out[repo] = {"lookup_failed": "repo"}
            continue
        ref = d.get("defaultBranchRef") or {}
        info = {"stars": d.get("stargazerCount"), "pushed_at": d.get("pushedAt"), "archived": d.get("isArchived"),
                "fork": d.get("isFork"), "default_branch": ref.get("name")}
        pushed = info["pushed_at"]
        if info["archived"] or info["fork"] or not pushed or \
                date.fromisoformat(pushed[:10]) < today - timedelta(days=commit_within_days):
            out[repo] = info
            continue
        nodes = (((ref.get("target") or {}).get("history") or {}).get("nodes")) or []
        commits = [{"author": ({"login": (n.get("author") or {}).get("user", {}).get("login"), "type": "User"}
                               if (n.get("author") or {}).get("user") else None),
                    "commit": {"author": {"name": (n.get("author") or {}).get("name") or ""},
                               "committer": {"date": n.get("committedDate")}}} for n in nodes]
        humans = human_commits(commits)
        out[repo] = {**info, "bot_commits_year": len(commits) - len(humans), "commits_year": len(humans),
                     "last_commit": humans[0]["commit"]["committer"]["date"] if humans else None}


def repo_info(repo: str, today: date, *, commit_within_days: int) -> dict:
    """Stars, last push, archived and fork flags (one call), then, for a repo pushed within the
    window, the default branch's commits of the last 12 months (one more call, up to 100 counted)."""
    d = _get_json_cached(f"https://api.github.com/repos/{repo}")
    if not d:
        return {"lookup_failed": "repo"}      # its own funnel class, not "not maintained" (#65 review)
    info = {"stars": d.get("stargazers_count"), "pushed_at": d.get("pushed_at"),
            "archived": d.get("archived"), "fork": d.get("fork"), "default_branch": d.get("default_branch")}
    pushed = info["pushed_at"]
    if info["archived"] or info["fork"] or not pushed or \
            date.fromisoformat(pushed[:10]) < today - timedelta(days=commit_within_days):
        return info                       # cannot pass; spare the commits call
    since = (today - timedelta(days=365)).isoformat()
    commits = _get_json_cached(f"https://api.github.com/repos/{repo}/commits?"
                               f"sha={urllib.parse.quote(info['default_branch'] or '', safe='')}&since={since}T00:00:00Z&per_page=100")
    if commits is None:
        return {**info, "lookup_failed": "commits"}
    info["bot_commits_year"] = len(commits)
    commits = human_commits(commits)
    info["bot_commits_year"] -= len(commits)
    info["commits_year"] = len(commits)
    info["last_commit"] = (commits[0].get("commit", {}).get("committer", {}).get("date")
                           if commits else None)
    return info


def _requirements(kind: str, text: str) -> list[str]:
    """The requirement strings of a requirements file or a pyproject.toml."""
    if kind == "pyproject.toml":
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        proj = doc.get("project") or {}
        reqs = list(proj.get("dependencies") or [])
        for extra in (proj.get("optional-dependencies") or {}).values():
            reqs += extra
        for group in (doc.get("dependency-groups") or {}).values():
            reqs += [r for r in group if isinstance(r, str)]
        poetry = (doc.get("tool") or {}).get("poetry") or {}
        tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
        tables += [g.get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
        for table in tables:
            for n, v in table.items():
                v = v.get("version") if isinstance(v, dict) else v
                if isinstance(v, str) and re.fullmatch(r"[0-9][0-9A-Za-z.+!-]*", v.strip()):
                    reqs.append(f"{n}=={v.strip()}")        # poetry's bare version is an exact pin
                elif isinstance(v, str):
                    reqs.append(n)
        return [r for r in reqs if isinstance(r, str)]      # a malformed file can list a table there
    # pip-compile --generate-hashes writes `name==1.0 \` and then `--hash=...` lines: join the
    # continuation lines, then drop the per-requirement options (Mohannad, #65).
    text = re.sub(r"\\[ \t]*\r?\n", " ", text)
    return [re.split(r"\s--?[A-Za-z]", line.split("#", 1)[0])[0].strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith(("#", "-"))]


def locked_pins(name: str, kind: str, text: str) -> list[tuple[str, str]] | None:
    """Every (version, how) a lockfile holds for `name`: a universal lock can list one per
    Python or platform. None when the lock does not parse."""
    try:
        g = locks.parse_lock(kind, text)
    except Exception:
        return None
    how = f"{kind}, required by {', '.join(g.parents(name)[:4]) or 'the app'}"
    return [(v, how) for v in g.versions.get(locks.norm(name), [])]


def pinned(name: str, kind: str, text: str) -> tuple[str | None, str]:
    """(the exactly pinned version of `name`, how) from one dependency file; a bound
    such as `>=12` is not a pin (installing today gets the newest release)."""
    if kind in ("poetry.lock", "uv.lock", "pdm.lock"):
        pins = locked_pins(name, kind, text)
        if pins is None:       # a lock that does not parse (the deep crawl's history pass crashed here)
            return None, "lock not parsed"
        if len(pins) > 1:      # one per Python or platform: no single answer (#65 review)
            return None, f"{kind}: {len(pins)} versions locked ({', '.join(v for v, _ in pins)})"
        return pins[0] if pins else (None, "")
    if kind == "Pipfile.lock":
        try:
            d = json.loads(text).get("default", {})
        except ValueError:
            return None, "lock not parsed"
        v = next((p.get("version", "") for n, p in d.items() if locks.norm(n) == locks.norm(name)), "")
        return (v[2:], "Pipfile.lock") if v.startswith("==") else (None, "")
    for line in _requirements(kind, text):
        try:
            r = Requirement(line)
        except (InvalidRequirement, TypeError):
            continue
        if locks.norm(r.name) != locks.norm(name):
            continue
        specs = list(r.specifier)
        if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
            return specs[0].version, f"{kind}: {r}"
        return None, f"{kind}: {r} (not a pin)"
    return None, ""


VENDORED = ("site-packages", "dist-packages")


def vendored(path: str) -> bool:
    """A hit inside an installed environment committed to the repo (`venv/Lib/site-packages/...`)
    is the library's own code, not the app's (Mohannad, #65)."""
    return any(part in VENDORED for part in path.split("/"))


def deps_of(items: list[dict], name: str) -> list[dict]:
    """Every exact pin of `name` in the dependency files at the repo root and in the
    folders of the matching files, at the commit the search saw."""
    out, it = [], items[0]
    for d in sorted({""} | {posixpath.dirname(i["path"]) for i in items}):
        for kind in DEP_FILES:
            path = posixpath.join(d, kind) if d else kind
            try:
                text = lockfiles.fetch_text(lockfiles.raw_url(it, path))
            except Exception:
                text = None
            if not text:
                continue
            pins = locked_pins(name, kind, text) if kind in LOCKS else None
            if pins and len(pins) > 1:     # each locked version is a pin: one of them may be vulnerable
                out += [{"file": path, "version": v, "how": h} for v, h in pins]
                continue
            v, how = pinned(name, kind, text)
            if v or how:
                out.append({"file": path, "version": v, "how": how})
    return out


def in_range(v: str, spec: SpecifierSet) -> bool:
    try:
        return Version(v) in spec
    except InvalidVersion:
        return False


# ---- --history: a vulnerable pin at a past commit -------------------------------------------
# A maintained app usually upgrades after an advisory, so its pin today is fixed while a past
# commit of the same app (the call already there) is the case to stage (Cathrine, 2026-11-04).

API = "https://api.github.com"


def file_commits(repo: str, path: str, limit: int) -> list[tuple[str, str]] | None:
    """The newest `limit` commits that touched `path` (sha, committer date), newest first;
    None when the lookup failed (rate limit, network), [] when no commit touched it."""
    data = _get_json_cached(f"{API}/repos/{repo}/commits?path={urllib.parse.quote(path)}"
                            f"&per_page={min(limit, 100)}")
    if not isinstance(data, list):
        return None
    return [(c["sha"], c["commit"]["committer"]["date"]) for c in data][:limit]


def raw_at(repo: str, sha: str, path: str) -> str | None:
    return lockfiles.fetch_text(f"https://raw.githubusercontent.com/{repo}/{sha}/{urllib.parse.quote(path)}")


def _versions(name: str, kind: str, text: str) -> list[tuple[str, str]]:
    pins = locked_pins(name, kind, text) if kind in LOCKS else None
    if pins and len(pins) > 1:
        return pins
    v, how = pinned(name, kind, text)
    return [(v, how)] if v else []


def past_pin(row: dict, name: str, specs: dict[str, SpecifierSet], limit: int) -> dict | None:
    """The newest past commit at which a dependency file of the repo (at its root or beside a
    matching file, as `deps_of` reads them) pins `name` inside an advisory's range, walking
    each file's last `limit` commits newest first. With it: which of the matching files
    (the call) already existed at that commit. None when no such commit is found;
    {"lookup_failed": True} when the history could not be read."""
    repo, best, failed = row["repo"], None, False
    for d in sorted({""} | {posixpath.dirname(f) for f in row.get("files") or []}):
        for kind in DEP_FILES:
            path = posixpath.join(d, kind) if d else kind
            commits = file_commits(repo, path, limit)
            if commits is None:
                failed = True
                continue
            for sha, when in commits:
                text = raw_at(repo, sha, path)
                hit = [(v, h) for v, h in (_versions(name, kind, text) if text else [])
                       if any(in_range(v, sp) for sp in specs.values())]
                if not hit:
                    continue
                if best is None or when > best["date"]:
                    v, how = hit[0]
                    best = {"file": path, "version": v, "how": how, "commit": sha, "date": when,
                            "advisories": sorted(a for a, sp in specs.items() if in_range(v, sp)),
                            "call_files_at_commit": [f for f in row.get("files") or []
                                                     if raw_at(repo, sha, f) is not None]}
                break                       # the newest vulnerable commit of this file
    if best is None and failed:
        return {"lookup_failed": True}
    return best


def crawl(lib: str, *, per_query: int, rule: dict, today: date, log=print) -> tuple[list[dict], dict]:
    t = TARGETS[lib]
    lib = t.get("library", lib)             # the package whose pins are checked
    specs = {a: SpecifierSet(r) for a, r in ranges(t).items()}
    hits: dict[str, list[dict]] = {}
    funnel: dict = {"library": lib, "advisory": t["advisory"], "queries": []}
    for q in t["queries"]:
        total, items = lockfiles.search(q, per_query)
        funnel["queries"].append({"q": q, "github_total": total, "read": len(items)})
        for i in items:
            hits.setdefault(i["repository"]["full_name"], []).append(i)
        log(f"{q}: {total} files, read {len(items)}", flush=True)
    # Hits in a committed site-packages/ are dropped; a repo left with none is counted, not crawled.
    vendored_only = sorted(r for r, items in hits.items() if all(vendored(i["path"]) for i in items))
    funnel["vendored_hits"] = sum(1 for items in hits.values() for i in items if vendored(i["path"]))
    funnel["vendored_only_repos"] = len(vendored_only)
    hits = {r: [i for i in items if not vendored(i["path"])] for r, items in hits.items()
            if r not in vendored_only}

    facts = prefetch_repo_info(sorted(hits), today, commit_within_days=rule["commit_within_days"], log=log) \
        if GRAPHQL_FIRST else {}

    def one(repo):
        info = facts.get(repo) or repo_info(repo, today, commit_within_days=rule["commit_within_days"])
        if not maintained(info, today=today, **rule):      # Mohannad: discard what is not maintained
            return {"repo": repo, **info, "files": sorted({i["path"] for i in hits[repo]}),
                    "pins": [], "vulnerable_pin": False, "deps_checked": False}
        pins = deps_of(hits[repo], lib)
        matched = sorted(a for a, sp in specs.items()
                         if any(p["version"] and in_range(p["version"], sp) for p in pins))
        return {"repo": repo, **info, "files": sorted({i["path"] for i in hits[repo]}),
                "pins": pins, "vulnerable_pin": bool(matched), "advisories_matched": matched,
                "deps_checked": True}
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(one, sorted(hits)))
    funnel["repos"] = len(rows)
    funnel["lookup_failed"] = sum(1 for r in rows if r.get("lookup_failed"))
    funnel["deps_checked"] = {"rule": rule, "repos": sum(1 for r in rows if r["deps_checked"])}
    funnel["with_a_pin"] = sum(1 for r in rows if any(p["version"] for p in r["pins"]))
    funnel["vulnerable_pin"] = sum(1 for r in rows if r["vulnerable_pin"])
    if len(specs) > 1:
        funnel["vulnerable_pin_by_advisory"] = {a: sum(1 for r in rows if a in r.get("advisories_matched", []))
                                                for a in specs}
    funnel["stars_of_vulnerable"] = sorted((r.get("stars") or 0 for r in rows if r["vulnerable_pin"]), reverse=True)
    return rows, funnel


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds crawl codefirst", description=__doc__.split("\n\n")[0])
    ap.add_argument("--library", default="pyarrow", choices=sorted(TARGETS))
    ap.add_argument("--per-query", type=int, default=1000, help="results read per search (max 1000)")
    ap.add_argument("--commit-within-days", type=int, default=RULE["commit_within_days"],
                    help="maintained: a commit on the default branch within this many days (default 183)")
    ap.add_argument("--min-commits-year", type=int, default=RULE["min_commits_year"],
                    help="maintained: at least this many commits in the last 12 months (default 5)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--refilter", action="store_true", help="re-apply the bar to an earlier --out, no searches")
    ap.add_argument("--on", type=date.fromisoformat, default=None,
                    help="judge the rule as on this date (YYYY-MM-DD); with the same cache, an earlier crawl "
                         "is redone without new GitHub calls (default: today)")
    ap.add_argument("--history", type=int, default=0, metavar="N",
                    help="also look for a vulnerable pin at a past commit: walk the last N commits of each "
                         "dependency file of a maintained repo whose pin today is not vulnerable; writes "
                         "past_candidates.json (default 0: off). Works with --refilter")
    ap.add_argument("--history-min-stars", type=int, default=5,
                    help="--history only for repos with at least this many stars (GitHub API budget; default 5)")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows_file, funnel_file = args.out / "codefirst.jsonl", args.out / "funnel.json"
    rule = {"commit_within_days": args.commit_within_days, "min_commits_year": args.min_commits_year}
    today = args.on or datetime.now(timezone.utc).date()
    if args.refilter:
        rows = [json.loads(x) for x in rows_file.read_text().splitlines() if x.strip()]
        funnel = json.loads(funnel_file.read_text())
        crawled = funnel.get("deps_checked", {}).get("rule", {})
        if (rule["commit_within_days"] > crawled.get("commit_within_days", 0)
                or rule["min_commits_year"] < crawled.get("min_commits_year", 10**6)):
            ap.error(f"the rule is looser than the crawl's ({crawled}); crawl again")
    else:
        if not os.environ.get("GITHUB_TOKEN"):
            ap.error("GitHub code search needs GITHUB_TOKEN")
        rows, funnel = crawl(args.library, per_query=args.per_query, rule=rule, today=today)
        rows_file.write_text("".join(json.dumps(r) + "\n" for r in rows))
        # Written now too, so a failure in the history pass below can be resumed with
        # --refilter instead of searching again.
        funnel_file.write_text(json.dumps(funnel, indent=2))
    for r in rows:
        r["maintained"] = maintained(r, today=today, **rule)
    kept = [r for r in rows if r["vulnerable_pin"] and r["maintained"]]
    funnel["rule"] = {**rule, "on": str(today)}
    funnel["maintained"] = sum(1 for r in rows if r["maintained"])
    funnel["vulnerable_and_maintained"] = len(kept)
    if args.history:
        t = TARGETS[args.library]
        if funnel.get("advisory") not in (None, t["advisory"]):
            ap.error(f"--library {args.library} is not the crawl's ({funnel.get('advisory')})")
        name = t.get("library", args.library)
        specs = {a: SpecifierSet(r) for a, r in ranges(t).items()}
        todo = [r for r in rows if r["maintained"] and r.get("deps_checked") and not r["vulnerable_pin"]
                and (r.get("stars") or 0) >= args.history_min_stars]
        with ThreadPoolExecutor(8) as pool:
            for r, p in zip(todo, pool.map(lambda r: past_pin(r, name, specs, args.history), todo)):
                r["past_pin"] = p
        past = [r for r in todo if r.get("past_pin") and r["past_pin"].get("commit")]
        funnel["history"] = {"commits_per_file": args.history, "min_stars": args.history_min_stars,
                             "repos": len(todo), "past_vulnerable_pin": len(past),
                             "with_the_call_then": sum(1 for r in past if r["past_pin"]["call_files_at_commit"]),
                             "lookup_failed": sum(1 for r in todo if (r.get("past_pin") or {}).get("lookup_failed"))}
        past.sort(key=lambda r: -(r.get("stars") or 0))
        (args.out / "past_candidates.json").write_text(json.dumps(past, indent=1))
        rows_file.write_text("".join(json.dumps(r) + "\n" for r in rows))
    funnel_file.write_text(json.dumps(funnel, indent=1))
    (args.out / "candidates.json").write_text(json.dumps(kept, indent=1))
    print(json.dumps({k: funnel.get(k) for k in ("repos", "lookup_failed", "deps_checked", "with_a_pin",
                                                 "vulnerable_pin", "maintained", "vulnerable_and_maintained",
                                                 "rule", "history")}, indent=1))
    for r in kept:
        print(f"  {r['repo']} ★{r['stars']}, {r.get('commits_year')} commits/yr, last {(r.get('last_commit') or '')[:10]}: "
              + "; ".join(f"{p['version']} ({p['how']})" for p in r["pins"] if p["version"]))
    if args.history:
        print("past commits (a vulnerable pin then, not today):")
        for r in past:
            p = r["past_pin"]
            print(f"  {r['repo']} ★{r['stars']}: {p['version']} at {p['commit'][:10]} ({p['date'][:10]}, {p['how']}); "
                  f"call then: {', '.join(p['call_files_at_commit']) or 'no'}")
    return 0
