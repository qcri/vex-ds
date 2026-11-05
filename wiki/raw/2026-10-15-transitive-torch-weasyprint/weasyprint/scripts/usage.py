import json, os, re, subprocess, sys
GH = os.path.expanduser("~/.local/bin/gh"); S = os.path.dirname(os.path.abspath(__file__))
def gh(args):
    r = subprocess.run([GH, "api"] + args, capture_output=True, text=True); return r.stdout if r.returncode == 0 else ""
rows = [r for r in json.load(open(f"{S}/screen.json")) if r["fonttools_vuln"] and r["lxml"]]
out = []
for r in rows:
    repo = r["repo"]; meta = gh([f"repos/{repo}", "--jq", "[.stargazers_count,.pushed_at[:10],.fork]|@tsv"]).strip()
    tree = gh([f"repos/{repo}/git/trees/HEAD?recursive=1", "--jq", ".tree[].path"]).split()
    pys = [p for p in tree if p.endswith(".py") and not re.search(r"(^|/)(tests?|migrations|site-packages|venv|env)/", p)]
    uses = []
    for p in pys:
        if len(uses) >= 4: break
        src = gh([f"repos/{repo}/contents/{p}", "-H", "Accept: application/vnd.github.raw"]) if len(pys) < 400 else ""
        if "weasyprint" in src.lower():
            uses += [f"{p}:{i+1}: {l.strip()[:110]}" for i, l in enumerate(src.splitlines()) if re.search(r"HTML\(|write_pdf|CSS\(|weasyprint", l)][:3]
    rec = {**r, "meta": meta, "n_py": len(pys), "uses": uses}; out.append(rec)
    print(f"\n## {repo} [{meta}] py={len(pys)}"); [print("   ", u) for u in uses]
json.dump(out, open(f"{S}/usage.json", "w"), indent=1)
