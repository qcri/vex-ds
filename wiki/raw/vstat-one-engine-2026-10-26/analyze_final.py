import glob, json, statistics as st
from collections import defaultdict
S = "/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/out/"
rows = [json.loads(l) for f in glob.glob(S + "final-*.jsonl") for l in open(f)]
def kind(v):
    b = v.split(".obf-")[0]
    k = {"synth": "affected"}.get(b) or ("dead_guard" if "vcniep" in b or "dead_guard" in b else "const_arg" if "vccnbca" in b else "vcnp_swap(retired)" if "vcnp" in b else "imae(regen)" if "imae" in b else b)
    return k + (" +obf" if ".obf-" in v else "")
for tr in (False, True):
    print("TRANSITIVE" if tr else "DIRECT")
    g = defaultdict(list)
    for r in rows:
        if r["transitive"] == tr and isinstance(r["unified"], int):
            g[kind(r["variant"])].append((r["unified"] > 0) == (r["label"] == "affected"))
    for k in sorted(g): print(f"  {k:28} {sum(g[k])}/{len(g[k])}")
print("misses:")
for r in sorted(rows, key=lambda r: (r["seed"], r["variant"])):
    if not isinstance(r["unified"], int) or (r["unified"] > 0) != (r["label"] == "affected"):
        print("  ", r["seed"], r["variant"], r["label"], r["unified"])
print("time/sample (db+query) median", st.median(r["s"] for r in rows), "max", max(r["s"] for r in rows), "n", len(rows))
