#!/usr/bin/env python3
"""Find real GitHub apps that BUMPED PAST a vulnerable library version.

For each candidate (lib, cve, cwe, vulnerable_specifier, fixed_version) we search
GitHub commits for "bump <lib> from", parse the "from X to Y" out of the message,
and keep the hit only when X satisfies the vulnerable range and Y does not.
The bump commit is the evidence the vulnerability was addressed; its first parent
is the exact ref at which the app still carries the vulnerable version.
"""
import json, re, subprocess, sys, time
from packaging.version import Version, InvalidVersion
from packaging.specifiers import SpecifierSet

BUMP = re.compile(r"bump\s+([A-Za-z0-9_.\-\[\]]+)\s+from\s+v?([0-9][^\s]*?)\s+to\s+v?([0-9][^\s,]*)", re.I)

def gh(args):
    p = subprocess.run(["gh", "api"] + args, capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else ""

def search(lib, pages, fix):
    items = []
    for page in range(1, pages + 1):
        out = gh(["-H", "Accept: application/vnd.github.cloak-preview+json", "-X", "GET",
                  "search/commits", "-f", f"q=\"bump {lib} from\" \"to {fix}\"", "-f", "per_page=100",
                  "-f", f"page={page}", "--jq",
                  '[.items[]? | {repo:.repository.full_name, sha:.sha, '
                  'date:.commit.committer.date[0:10], msg:(.commit.message|split("\\n")[0])}]'])
        try: batch = json.loads(out or "[]")
        except json.JSONDecodeError: batch = []
        items += batch
        if len(batch) < 100: break
        time.sleep(2)
    return items

def clean(v):
    v = v.rstrip(".,;)").split("+")[0]
    try: return Version(v)
    except InvalidVersion: return None

def main(cand_file, pages=3, min_stars=200):
    repo_cache = {}
    for line in open(cand_file):
        line = line.rstrip("\n")
        if not line or line.startswith("#"): continue
        lib, cve, cwe, vrange, fix = line.split("\t")
        try: spec = SpecifierSet(vrange)
        except Exception: spec = None
        seen, rows = set(), []
        for it in search(lib, pages, fix):
            m = BUMP.search(it["msg"])
            if not m or m.group(1).lower().split("[")[0] != lib.lower(): continue
            a, b = clean(m.group(2)), clean(m.group(3))
            if not a or not b: continue
            # vulnerable BEFORE, not vulnerable AFTER
            if spec is not None:
                if a not in spec or b in spec: continue
            else:
                if not (a < Version(fix) <= b): continue
            if it["repo"] in seen: continue
            seen.add(it["repo"])
            if it["repo"] not in repo_cache:
                meta = gh([f"repos/{it['repo']}", "--jq",
                           '[.stargazers_count,.fork,.archived,(.description//"-")]|@tsv'])
                repo_cache[it["repo"]] = meta.strip().split("\t") if meta.strip() else None
            meta = repo_cache[it["repo"]]
            if not meta: continue
            stars, fork, arch, desc = int(meta[0]), meta[1], meta[2], meta[3]
            if fork == "true" or stars < min_stars: continue
            parent = gh([f"repos/{it['repo']}/commits/{it['sha']}", "--jq", ".parents[0].sha"]).strip().strip('"')
            rows.append((stars, it["repo"], it["sha"][:12], parent[:12], m.group(2), m.group(3),
                         it["date"], arch, desc[:60], it["msg"][:70]))
        rows.sort(reverse=True)
        for r in rows:
            print("\t".join([cve, cwe, lib] + [str(x) for x in r]), flush=True)
        print(f"# {lib} {cve}: {len(rows)} app(s)", file=sys.stderr, flush=True)

if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 3,
         int(sys.argv[3]) if len(sys.argv) > 3 else 200)
