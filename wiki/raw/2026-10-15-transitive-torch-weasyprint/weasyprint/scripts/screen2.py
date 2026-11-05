"""Repos that feed request data to WeasyPrint -> weasyprint / fonttools / lxml versions in any requirement file or lock."""
import glob, json, os, re, subprocess
S = os.path.dirname(os.path.abspath(__file__)); GH = os.path.expanduser("~/.local/bin/gh")
def gh(args):
    r = subprocess.run([GH, "api"] + args, capture_output=True, text=True); return r.stdout if r.returncode == 0 else ""
hits = {}
for f in glob.glob(f"{S}/search2/*.json"):
    for it in json.load(open(f)).get("items", []):
        hits.setdefault(it["repository"]["full_name"], set()).add(it["path"])
def versions(lib, txt):
    out = set(m.group(1) for m in re.finditer(rf'(?im)^\s*{lib}\s*[=~]=\s*([0-9][0-9.]*)', txt))
    out |= set(m.group(1) for m in re.finditer(rf'(?is)name\s*=\s*"{lib}"\s*\n\s*version\s*=\s*"([0-9.]+)"', txt))
    return sorted(out)
rows = []
for repo, paths in sorted(hits.items()):
    tree = gh([f"repos/{repo}/git/trees/HEAD?recursive=1", "--jq", ".tree[].path"]).split()
    reqf = [p for p in tree if re.search(r"(^|/)(requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|pyproject\.toml|setup\.py|uv\.lock)$", p)][:6]
    txt = "\n".join(gh([f"repos/{repo}/contents/{p}", "-H", "Accept: application/vnd.github.raw"]) for p in reqf)
    rec = {"repo": repo, "paths": sorted(paths)[:3], "req": reqf, "weasyprint": versions("weasyprint", txt),
           "fonttools": versions("fonttools", txt), "lxml": versions("lxml", txt)}
    rows.append(rec); print(json.dumps(rec), flush=True)
json.dump(rows, open(f"{S}/screen2.json", "w"), indent=1)
