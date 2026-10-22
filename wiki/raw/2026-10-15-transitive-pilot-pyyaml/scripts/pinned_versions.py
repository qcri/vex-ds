"""For a PyPI package: its released versions whose requirements cap PyYAML below 5.4, with dependents."""
import json, re, sys, urllib.request, urllib.parse
def get(u):
    try: return json.load(urllib.request.urlopen(u, timeout=30))
    except Exception: return None
def caps_below_54(spec):
    s = spec.replace(" ", "").lower()
    if re.search(r"==5\.(3\.1|3|2|1)(\D|$)|==5\.[0-3](\.\d+)?$|==[34]\.", s): return True
    m = re.search(r"<=?(\d+)\.(\d+)", s)
    if m:
        maj, mn = int(m.group(1)), int(m.group(2))
        return (maj, mn) < (5, 4) or (s.startswith("<=") or "<=" in s) and (maj, mn) <= (5, 3)
    return False
for name in sys.argv[1:]:
    pk = urllib.parse.quote(name.lower(), safe="")
    base = f"https://api.deps.dev/v3alpha/systems/pypi/packages/{pk}"
    d = get(base)
    if not d: print(name, "not on deps.dev"); continue
    hits = []
    for v in d.get("versions", []):
        ver = v["versionKey"]["version"]; vq = urllib.parse.quote(ver, safe="")
        r = get(f"{base}/versions/{vq}:requirements")
        if not r: continue
        pyy = [x for x in (r.get("pypi", {}) or {}).get("dependencies", []) if (x.get("projectName") or "").lower() == "pyyaml"]
        spec = ",".join(x.get("versionSpecifier") or x.get("versionRange","") for x in pyy)
        extra = ",".join(x.get("environmentMarker","") for x in pyy if x.get("environmentMarker"))
        if pyy and caps_below_54(spec):
            c = get(f"{base}/versions/{vq}:dependents") or {}
            hits.append((ver, spec, extra, c.get("dependentCount"), c.get("directDependentCount")))
    print(f"## {name}: {len(d.get('versions',[]))} versions, {len(hits)} cap PyYAML < 5.4")
    for h in hits: print("   ", h)
