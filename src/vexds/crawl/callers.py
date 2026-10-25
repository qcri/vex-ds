"""`vexds crawl callers`: stage 2b of the transitive crawl. Does the package M
that pulls L into an app call L's vulnerable function itself?

A dependency edge says little (nearly everything requires setuptools without
touching its bug), so for each transitive lock from `vexds crawl locks`, each
parent M is downloaded from PyPI at the version the lock pins and its code is
searched for the advisory's vulnerable call. Test files are counted apart: a call
in M's tests never runs in the app.

`SINKS` is read from each advisory and its fix (2026-10-21, Claude, for a person
to check). A pattern is a regex over M's source; `import` must also match, so a
name like `load(` is only counted where the module is L's.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import tarfile
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..harvest import sources
from . import lockfiles

SINKS: dict[str, dict] = {
    "pyarrow": {"advisories": ["GHSA-5wvp-7f3h-6wmm"],
                "why": "IPC, Feather and Parquet readers unpickle extension-type metadata (CVE-2023-47248)",
                "import": r"\bpyarrow\b",
                "call": r"\b(read_table|read_pandas|ParquetFile|ParquetDataset|read_feather|open_file|"
                        r"open_stream|RecordBatchFileReader|RecordBatchStreamReader|dataset)\s*\("},
    "pyyaml": {"advisories": ["GHSA-3pqx-4fqf-j49f"],
               "why": "load/load_all with the default FullLoader build arbitrary classes (CVE-2019-20477)",
               "import": r"\byaml\b",
               "call": r"\byaml\.(load|load_all|full_load|full_load_all|unsafe_load|unsafe_load_all)\s*\(|"
                       r"\bFullLoader\b|\bUnsafeLoader\b"},
    "jinja2": {"advisories": ["GHSA-cpwx-vrp4-4pq7"],
               "why": "the sandbox lets |attr reach str.format (CVE-2025-27516): only sandboxed rendering",
               "import": r"\bjinja2\b",
               "call": r"\b(Immutable)?SandboxedEnvironment\b"},
    "pyjwt": {"advisories": ["GHSA-993g-76c3-p5m4", "GHSA-9v7f-9g4p-ffgj"],
              "why": "PyJWKClient fetches any scheme and follows redirects (CVE-2026-48522, CVE-2026-102267)",
              "import": r"\bjwt\b",
              "call": r"\bPyJWKClient\s*\("},
    "fsspec": {"advisories": ["GHSA-27vj-qcqg-25rc"],
               "why": "ReferenceFileSystem renders the references JSON with unsandboxed Jinja2 (CVE-2026-104851)",
               "import": r"\bfsspec\b",
               "call": r"\bReferenceFileSystem\b|[\"']reference[\"']|reference://"},
    "python-multipart": {"advisories": ["GHSA-wp53-j4wj-2cfg"],
                         "why": "UPLOAD_DIR with UPLOAD_KEEP_FILENAME=True writes outside the directory "
                                "(CVE-2026-24486); the default is not vulnerable",
                         "import": r"\b(multipart|python_multipart)\b",
                         "call": r"\bUPLOAD_KEEP_FILENAME\b"},
    "aiohttp": {"advisories": ["GHSA-jg22-mg44-37j8"],
                "why": "CookieJar.load unpickles the file (CVE-2026-34993)",
                "import": r"\baiohttp\b",
                "call": r"\b(cookie_jar|CookieJar\(\s*\))\.load\s*\("},
    # Hunted for `not_affected` (1b of the design): a normal app's input to these is its own.
    "setuptools": {"advisories": ["GHSA-5rjg-fvgr-3xxf"], "hunt": "not_affected",
                   "why": "PackageIndex.download writes outside tmpdir for a crafted URL (CVE-2025-47273)",
                   "import": r"\bsetuptools\b",
                   "call": r"\bPackageIndex\b"},
    "pydantic-settings": {"advisories": ["GHSA-4xgf-cpjx-pc3j"], "hunt": "not_affected",
                          "why": "NestedSecretsSettingsSource follows symlinks out of secrets_dir; local only",
                          "import": r"\bpydantic_settings\b",
                          "call": r"\bNestedSecretsSettingsSource\b|\bsecrets_nested_subdir\b"},
    "numpy": {"advisories": ["GHSA-9fq2-x9r6-wfmf"], "hunt": "not_affected", "disputed": True,
              "why": "np.load unpickles by default before 1.16.3 (CVE-2019-6446, disputed: not built)",
              "import": r"\bnumpy\b",
              "call": r"\b(np|numpy)\.load\s*\("},
    "scikit-learn": {"advisories": ["GHSA-jjw5-xxj6-pcv5"], "hunt": "not_affected", "disputed": True,
                     "why": "joblib.load unpickles (CVE-2020-13092, disputed: not built)",
                     "import": r"\b(sklearn|joblib)\b",
                     "call": r"\bjoblib\.load\s*\("},
}

MAX_MB = 60     # larger distributions (ML frameworks, compiled wheels) are counted, not read
RESULTS = lockfiles.CACHE_DIR / "callers"     # one small result per (sink, M, version); no downloads kept

TEST_PATH = re.compile(r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|conftest\.py$")


def _distribution(name: str, version: str) -> tuple[str, bytes] | str:
    """(file name, bytes) of M's wheel at `version` (a pure one preferred), else
    its sdist; or why there is none to read."""
    doc = sources._get_json(f"https://pypi.org/pypi/{name}/{version}/json") or {}
    files = doc.get("urls") or []
    wheels = [f for f in files if f["filename"].endswith(".whl")]
    pick = (sorted(wheels, key=lambda f: "none-any" not in f["filename"])
            or [f for f in files if f["packagetype"] == "sdist"])
    if not pick:
        return "no distribution on PyPI"
    if pick[0].get("size", 0) > MAX_MB * 2**20:
        return f"too large ({pick[0]['size'] >> 20} MB)"
    status, body = lockfiles.get(pick[0]["url"])
    return (pick[0]["filename"], body) if status == 200 and body else "download failed"


def _sources(fname: str, blob: bytes):
    """(path, text) of every .py file in a wheel or sdist, read in memory."""
    if fname.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for n in z.namelist():
                if n.endswith(".py"):
                    yield n, z.read(n).decode("utf-8", "replace")
    else:
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            for m in t.getmembers():
                if m.isfile() and m.name.endswith(".py"):
                    f = t.extractfile(m)
                    if f is not None:
                        yield m.name.split("/", 1)[-1], f.read().decode("utf-8", "replace")


def calls(sink: dict, name: str, version: str) -> dict:
    """Where package `name`=`version` calls the sink: {"code": [...], "tests": [...]}."""
    key = hashlib.sha256(json.dumps([sink, name, version], sort_keys=True).encode()).hexdigest()
    cached = RESULTS / f"{key}.json"
    if cached.exists():
        return json.loads(cached.read_text())
    out = _calls(sink, name, version)
    if out.get("error") != "download failed":
        RESULTS.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(out))
    return out


def _calls(sink: dict, name: str, version: str) -> dict:
    got = _distribution(name, version)
    if isinstance(got, str):
        return {"error": got}
    imp, call = re.compile(sink["import"]), re.compile(sink["call"])
    out: dict = {"code": [], "tests": [], "file": got[0]}
    try:
        for path, text in _sources(*got):
            if not imp.search(text):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if call.search(line) and not line.lstrip().startswith("#"):
                    out["tests" if TEST_PATH.search(path) else "code"].append(f"{path}:{i}: {line.strip()[:160]}")
    except (zipfile.BadZipFile, tarfile.TarError) as e:
        return {"error": f"unreadable distribution: {type(e).__name__}"}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds crawl callers", description=__doc__.split("\n\n")[0])
    ap.add_argument("--locks", type=Path, required=True, help="locks.jsonl from `vexds crawl locks`")
    ap.add_argument("--out", type=Path, required=True, help="directory for callers.jsonl and funnel.json")
    args = ap.parse_args(argv)
    rows = [json.loads(x) for x in args.locks.read_text().splitlines() if x.strip()]
    rows = [r for r in rows if r["class"] == "transitive" and r["lib"] in SINKS]
    pinned: dict[str, dict] = {}        # lock url -> name -> version
    for r in rows:
        text = lockfiles.fetch_text(r["url"])
        pinned[r["url"]] = lockfiles.locks.parse_lock(r["kind"], text).packages if text else {}
    todo = sorted({(r["lib"], m, pinned[r["url"]].get(m, "")) for r in rows for m in r["parents"]})
    print(f"{len(rows)} transitive locks; {len(todo)} (library, M, version) to read", flush=True)
    with ThreadPoolExecutor(6) as pool:
        seen_m = dict(zip(todo, pool.map(
            lambda k: calls(SINKS[k[0]], k[1], k[2]) if k[2] else {"error": "no version in lock"}, todo)))
    out, funnel = [], defaultdict(Counter)
    for r in rows:
        lib = r["lib"]
        funnel[lib]["transitive locks"] += 1
        found = []
        for m in r["parents"]:
            key = (lib, m, pinned[r["url"]].get(m, ""))
            found.append({"m": m, "version": key[2], **seen_m[key]})
        callers = [f for f in found if f.get("code")]
        funnel[lib]["M calls the sink" if callers else "no M calls the sink"] += 1
        out.append({**r, "callers": found, "m_calls_sink": bool(callers)})
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "callers.jsonl").write_text("".join(json.dumps(r) + "\n" for r in out))
    (args.out / "callers_funnel.json").write_text(json.dumps(funnel, indent=1))
    for lib, c in funnel.items():
        print(f"{lib}: {dict(c)}")
    ms = Counter((r["lib"], f["m"]) for r in out for f in r["callers"] if f.get("code"))
    print("M that call the sink (lib, M: apps):", dict(ms.most_common(25)))
    return 0
