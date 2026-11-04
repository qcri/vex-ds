"""For each hit: the from_pretrained line, and torch/transformers pins in the repo's requirement files."""
import glob, json, os, re, subprocess, sys
S = os.path.dirname(os.path.abspath(__file__)); GH = os.path.expanduser("~/.local/bin/gh")
def gh(args):
    r = subprocess.run([GH, "api"] + args, capture_output=True, text=True); return r.stdout if r.returncode == 0 else ""
hits = {}
for f in sys.argv[1:]:
    for it in json.load(open(f)).get("items", []):
        hits.setdefault(it["repository"]["full_name"], []).append(it["path"])
rows = []
for repo, paths in sorted(hits.items()):
    tree = gh([f"repos/{repo}/git/trees/HEAD?recursive=1", "--jq", ".tree[].path"]).split()
    reqf = [p for p in tree if re.search(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|setup\.py|environment\.ya?ml|Pipfile)$", p)][:6]
    pins = {}
    for rf in reqf:
        txt = gh([f"repos/{repo}/contents/{rf}", "-H", "Accept: application/vnd.github.raw"])
        for lib in ("torch", "transformers", "peft"):
            for m in re.finditer(rf'(?im)^\s*["\']?{lib}\s*([=<>~!]=?\s*[0-9][^"\'\s,;#]*(?:\s*,\s*[<>=!~]=?\s*[0-9][^"\'\s,;#]*)?)?', txt):
                pins.setdefault(lib, set()).add((m.group(1) or "(unpinned)").replace(" ", ""))
    lines = []
    for p in paths[:2]:
        src = gh([f"repos/{repo}/contents/{p}", "-H", "Accept: application/vnd.github.raw"])
        lines += [f"{p}:{i+1}: {l.strip()[:120]}" for i, l in enumerate(src.splitlines()) if "from_pretrained(" in l and re.search(r"request|body|payload|item\.", l)][:2]
    meta = gh([f"repos/{repo}", "--jq", "[.stargazers_count,.pushed_at[:10],.fork]|@tsv"]).strip()
    rec = {"repo": repo, "meta": meta, "pins": {k: sorted(v) for k, v in pins.items()}, "lines": lines}
    rows.append(rec); print(json.dumps(rec), flush=True)
json.dump(rows, open(f"{S}/p_screen.json", "w"), indent=1)
