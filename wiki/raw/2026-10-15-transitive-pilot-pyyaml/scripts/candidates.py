"""Repos whose package metadata pins PyYAML in <5.4 -> (repo, file, pypi name, deps.dev dependents)."""
import glob, json, os, re, subprocess, sys, time, urllib.request, urllib.parse
S = os.path.dirname(os.path.abspath(__file__))
items = {}
for f in glob.glob(f"{S}/search/pin_*.json"):
    if "caret" in f: continue
    for it in json.load(open(f)).get("items", []):
        items.setdefault(it["repository"]["full_name"], it)
def gh_raw(repo, path):
    r = subprocess.run([os.path.expanduser("~/.local/bin/gh"), "api", f"repos/{repo}/contents/{path}",
                        "-H", "Accept: application/vnd.github.raw"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""
def name_of(text, path):
    pats = [r'''name\s*=\s*["']([A-Za-z0-9._-]+)["']''', r'^name\s*=\s*([A-Za-z0-9._-]+)\s*$']
    for p in pats:
        m = re.search(p, text, re.M)
        if m: return m.group(1)
def depsdev(name):
    base = "https://api.deps.dev/v3alpha/systems/pypi/packages/" + urllib.parse.quote(name.lower().replace("_", "-"), safe="")
    try:
        d = json.load(urllib.request.urlopen(base, timeout=20))
    except Exception:
        return None
    vs = [v["versionKey"]["version"] for v in d.get("versions", [])]
    best = None
    for v in vs[-4:]:   # newest few versions
        try:
            c = json.load(urllib.request.urlopen(base + "/versions/" + urllib.parse.quote(v, safe="") + ":dependents", timeout=20))
            best = max(best or 0, c.get("dependentCount", 0))
        except Exception:
            pass
    return {"versions": len(vs), "latest": vs[-1] if vs else None, "dependents": best}
out = []
for repo, it in sorted(items.items()):
    text = gh_raw(repo, it["path"])
    pin = re.findall(r'(?i)pyyaml\s*[=<>~!^]=?\s*[0-9.]+[^"\'\n,]*', text)
    name = name_of(text, it["path"])
    dd = depsdev(name) if name else None
    rec = {"repo": repo, "file": it["path"], "pin": pin[:2], "name": name, "depsdev": dd}
    out.append(rec); print(json.dumps(rec), flush=True)
json.dump(out, open(f"{S}/candidates_M_pins.json", "w"), indent=1)
