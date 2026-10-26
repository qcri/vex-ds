import glob, json, sys, statistics as st
from collections import defaultdict

S = "/tmp/claude-1000/-home-user-Documents-Vex-DS-vex-ds-v4/035b9621-083d-4577-baa5-8d69557d431d/scratchpad/vstat-exp/out/"
rows = [json.loads(l) for f in sorted(glob.glob(S + "direct-*.jsonl") + glob.glob(S + "trans-*.jsonl")) for l in open(f)]


def kind(v):
    b = v.split(".obf-")[0]
    if b == "synth": k = "affected"
    elif b.startswith("mut-vcniep"): k = "dead_guard(09-28)"
    elif b.startswith("mut-vccnbca"): k = "const_arg(09-28)"
    elif b.startswith("mut-vcnp"): k = "vcnp_swap(09-28,retired)"
    elif b.startswith("regen-"): k = "regen:" + b[6:]
    else: k = b
    return k + (" +obf" if ".obf-" in v else "")


def agree(r, eng):
    """Does the engine's verdict follow the label? affected -> >0, not_affected -> 0."""
    n = r.get(eng)
    if eng == "semgrep" and r["transitive"]:
        n = r.get("semgrep_with_pkgs", n)
    if not isinstance(n, int):
        return None
    return (n > 0) == (r["label"] == "affected")


for tr in (False, True):
    print("\n=== TRANSITIVE" if tr else "=== DIRECT", "(cells: label-following agreements / runs)")
    g = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["transitive"] != tr or "skip" in r.get("origin", ""):
            continue
        for e in ("semgrep", "taintql", "boundary"):
            a = agree(r, e)
            if a is not None:
                g[kind(r["variant"])][e].append(a)
    print(f'{"variant":34} {"semgrep(presence)":>18} {"VstatTaint.ql":>14} {"boundary.ql":>12}')
    for k in sorted(g):
        c = g[k]
        f = lambda e: f'{sum(c[e])}/{len(c[e])}' if c[e] else "-"
        print(f'{k:34} {f("semgrep"):>18} {f("taintql"):>14} {f("boundary"):>12}')

print("\n=== misses (boundary.ql disagrees with label)")
for r in rows:
    if "skip" in r.get("origin", ""):
        continue
    if agree(r, "boundary") is False:
        print(" ", r["seed"], r["variant"], r["label"], "boundary=", r.get("boundary"), "taint=", r.get("taintql"), "semgrep=", r.get("semgrep"))
print("\n=== errors")
for r in rows:
    for e in ("taintql", "boundary"):
        if isinstance(r.get(e), str): print(" ", r["seed"], r["variant"], e, r[e][:150])
    if r.get("error"): print(" ", r["seed"], r["variant"], r["error"][:150])
print("\n=== skipped regenerated forms")
for r in rows:
    if "skip" in r.get("origin", ""): print(" ", r["seed"], r["variant"][6:], "|", r["origin"][6:130])
t = [r for r in rows if "db_s" in r]
print("\n=== timing (s), median / max: db", st.median(r["db_s"] for r in t), max(r["db_s"] for r in t),
      "| boundary", st.median(r["boundary_s"] for r in t if "boundary_s" in r), max(r.get("boundary_s", 0) for r in t),
      "| semgrep", st.median(r["semgrep_s"] for r in t), "| n =", len(t))
