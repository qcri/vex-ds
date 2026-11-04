"""weasyprint==54.x pins -> fonttools pin, lxml presence, how HTML reaches WeasyPrint."""
import glob, json, os, re, subprocess
S = os.path.dirname(os.path.abspath(__file__)); GH = os.path.expanduser("~/.local/bin/gh")
def gh(args):
    r = subprocess.run([GH, "api"] + args, capture_output=True, text=True); return r.stdout if r.returncode == 0 else ""
hits = {}
for f in glob.glob(f"{S}/search/*.json"):
    for it in json.load(open(f)).get("items", []):
        hits.setdefault(it["repository"]["full_name"], set()).add(it["path"])
def ver(lib, txt):
    m = re.search(rf'(?im)^\s*{lib}\s*==\s*([0-9][0-9.]*)', txt); return m.group(1) if m else None
rows = []
for repo, paths in sorted(hits.items()):
    txt = "\n".join(gh([f"repos/{repo}/contents/{p}", "-H", "Accept: application/vnd.github.raw"]) for p in sorted(paths)[:3])
    ft = ver("fonttools", txt); wp = ver("weasyprint", txt); lx = ver("lxml", txt)
    def ft_vuln(v):
        if not v: return None
        t = tuple(int(x) for x in v.split(".")[:3]); return (4, 28, 2) <= t < (4, 43, 0)
    rec = {"repo": repo, "files": sorted(paths), "weasyprint": wp, "fonttools": ft, "fonttools_vuln": ft_vuln(ft), "lxml": lx}
    rows.append(rec); print(json.dumps(rec), flush=True)
json.dump(rows, open(f"{S}/screen.json", "w"), indent=1)
