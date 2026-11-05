"""Repos from the sink searches, ranked by stars (GraphQL, 50 per call), test/example paths dropped."""
import glob, json, os, re, subprocess, sys
S = os.path.dirname(os.path.abspath(__file__))
hits = {}
for f in glob.glob(f"{S}/search2/*.json"):
    for it in json.load(open(f)).get("items", []):
        p = it["path"]
        if re.search(r"(^|/)(tests?|examples?|docs?|scripts?|notebooks?)/|test_|_test\.py|conftest", p): continue
        hits.setdefault(it["repository"]["full_name"], set()).add(p)
repos = sorted(hits)
info = {}
for i in range(0, len(repos), 50):
    chunk = repos[i:i+50]
    q = "query{" + " ".join(
        f'r{j}: repository(owner:"{r.split("/")[0]}", name:"{r.split("/")[1]}"){{nameWithOwner stargazerCount isFork pushedAt}}'
        for j, r in enumerate(chunk)) + "}"
    out = subprocess.run([os.path.expanduser("~/.local/bin/gh"), "api", "graphql", "-f", f"query={q}"],
                         capture_output=True, text=True).stdout
    for v in (json.loads(out or "{}").get("data") or {}).values():
        if v: info[v["nameWithOwner"]] = v
rows = sorted(((info.get(r, {}).get("stargazerCount", 0), r, info.get(r, {}).get("isFork"), sorted(hits[r])) for r in repos), reverse=True)
json.dump([dict(stars=s, repo=r, fork=f, paths=p) for s, r, f, p in rows], open(f"{S}/sink_repos2.json", "w"), indent=1)
print(len(rows), "repos;", sum(1 for x in rows if x[0] >= 50), "with >= 50 stars")
for s, r, f, p in rows[:45]:
    if not f: print(f"{s:6} {r:45} {', '.join(p)[:110]}")
