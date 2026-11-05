"""The seed table (2026-11-03, real apps added 2026-11-05): every admitted seed from the build records under ~/vexds-work, its
profile, samples and where it came from. Usage: python3 seed_table.py > seed-table.md"""
import glob, json, os, re, time, collections, sys
import yaml

W = os.path.expanduser("~/vexds-work")
PROFILES = yaml.safe_load(open(sys.argv[1]))["cwe"]          # resources/mutation_profiles.yaml
GENERIC = {"CWE-20"}
# Which code each build family ran (by its folder), for "needs a rebuild to count"
CODE = [("realapps/titiler-eopf-208a4ce/", "wt-eopf-ctx: poc-context + #93-#95 + transitive-spec (local), 2026-11-03", False),
        ("realapps/titiler-multidim/pipeline-ctx/", "poc-context on reach-lazy-module (#102 on #100), 2026-11-04", False),
        ("realapps/dtale-650a746/", "run-native-dtale: #104 + #101 + #105 first commit (local), 2026-11-05", False),
        ("realapps/plagiarism-detection-c6aa6fa/", "run-native-dtale 9bc662e: #104 + route-tail commits + #101 + #105 + poc-feedback-files (local), 2026-11-05", False),
        ("realapps/featurebyte-43650b9/", "run-py38-apps f24deb1: run-native-dtale + harness-older-python + the 3.8 uname fix (local), 2026-11-05", False),
        ("realapps/", "VEXDS-run, 2026-10-27 (before #82-#87)", True),
        ("e2e-2026-10-28", "main of 2026-10-28 (before #82-#87)", True),
        ("e2e-2026-10-29", "main of 2026-10-29 + async rule", True),
        ("harvest-older-2026-10-28", "main of 2026-10-28", True),
        ("feedback-exp-2026-10-29", "e2e-for-jawed + #83 (experiment branch)", True),
        ("harvest-b2-2026-10-29", "#83 + source-in-prompt experiment", True),
        ("semgrep-rerun-2026-10-29", "#83 + source-in-prompt experiment, Semgrep for direct seeds", True),
        ("batch3-build-2026-11-01", "#85/#86 + source-in-prompt experiment", True),
        ("pool1-2026-11-01", "#85/#86 + source-in-prompt experiment", True),
        ("batch4-build-2026-11-01", "run-b4: taint-param + #93 (first commit) + experiment", True),
        ("batch5-path-build-2026-11-03", "run-b4: taint-param + #93 + #94 + #95 + experiment", False)]

def code_of(path):
    for key, desc, old in CODE:
        if key in path:
            return desc, old
    return "unknown", True

def profile(seed_json, cwes):
    p = seed_json.get("mutation_profile") or (seed_json.get("cve") or {}).get("mutation_profile")
    if p:
        return p, "set in the seed"
    got = {PROFILES.get(c) for c in cwes if c not in GENERIC} - {None, "per_seed"}
    return (got.pop() if len(got) == 1 else "/".join(sorted(got)) or "?"), "from the CWE"

# A per-seed CWE (918) not set in a transitive seed: its direct twin's paper seed sets it
DIRECT_PROFILE = {"pyjwt-cve-2026-48522": "sanitizable_input"}

best = {}
for f in glob.glob(f"{W}/**/metrics.json", recursive=True):
    if any(x in f.lower() for x in ("stale", "/main-check/", "/rejected/")):
        continue
    # Real-app builds that do not count: titiler-multidim's pipeline/ builds used the round-4 PoC that was set
    # aside (pipeline-ctx/ is the counted run); dtale's replay-via-lib re-verifies build-2's program (same sample).
    if "realapps/titiler-multidim/pipeline/" in f or "/replay-via-lib/" in f:
        continue
    # A worktree's checkout of the committed datasets (datasets/paper10*) is not a build (2026-11-05: wt-lnldb-run).
    if re.search(r"/(wt-[^/]+|VEXDS[^/]*)/datasets/", f):
        continue
    try:
        m = json.load(open(f))
    except Exception:
        continue
    if not isinstance(m, dict) or "seed_id" not in m:
        continue
    s, c = m.get("synth") or {}, m.get("counts") or {}
    if not s.get("admitted") or not c.get("n_samples"):
        continue
    if m["seed_id"] not in best or c["n_samples"] > best[m["seed_id"]][0]["counts"]["n_samples"]:
        best[m["seed_id"]] = (m, f)

rows = []
for sid, (m, f) in sorted(best.items()):
    sj = json.load(open(os.path.join(os.path.dirname(f), "seed.json")))
    cwes = m.get("cwe") if isinstance(m.get("cwe"), list) else [m.get("cwe")]
    prof, how = profile(sj, cwes)
    if prof == "?" and sid.endswith("-transitive") and sid[:-len("-transitive")] in DIRECT_PROFILE:
        prof, how = DIRECT_PROFILE[sid[:-len("-transitive")]], "from its direct paper seed"
    real_transitive = bool(((sj.get("cve") or {}).get("location") or {}).get("transitive"))
    kind = (("real app, transitive" if real_transitive else "real app, direct") if "realapps/" in f
            else "transitive (synthetic app)" if sid.endswith("-transitive") else "direct (synthetic app)")
    muts = [x for x in m.get("mutants", []) if isinstance(x, dict)]
    code, old = code_of(f)
    rows.append({"seed": sid, "cve": m.get("cve"), "cwe": ", ".join(cwes), "profile": prof, "profile_how": how,
                 "type": kind, "samples": m["counts"]["n_samples"],
                 "mutants": f"{sum(1 for x in muts if x.get('admitted'))}/{len(muts)}" if muts else "-",
                 "attempts": len(m["synth"].get("attempts", [])), "usd": m["synth"].get("cost_usd") or 0,
                 "fixed": str(m.get("fixed_run") or "-"), "run": os.path.relpath(os.path.dirname(os.path.dirname(f)), W),
                 "date": time.strftime("%Y-%m-%d", time.localtime(os.path.getmtime(f))), "code": code,
                 "rebuild": "yes" if old else "no"})

print("| Seed | CVE | CWE | Profile | Type | Samples | Mutants | Attempts | USD | Fixed run | Build (folder under ~/vexds-work) | Built | Code | Rebuild to count |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in sorted(rows, key=lambda r: (r["profile"], r["type"], r["seed"])):
    print(f"| {r['seed']} | {r['cve']} | {r['cwe']} | {r['profile']} ({r['profile_how']}) | {r['type']} | {r['samples']} | "
          f"{r['mutants']} | {r['attempts']} | {r['usd']:.2f} | {r['fixed']} | `{r['run']}` | {r['date']} | {r['code']} | {r['rebuild']} |")
print()
by = collections.defaultdict(lambda: [0, 0, set()])
for r in rows:
    k = (r["profile"], r["type"])
    by[k][0] += 1; by[k][1] += r["samples"]; by[k][2].add(r["cve"])
print("| Profile | Type | Seeds | Distinct CVEs | Samples |")
print("|---|---|---|---|---|")
for (p, t), (n, s, cv) in sorted(by.items()):
    print(f"| {p} | {t} | {n} | {len(cv)} | {s} |")
cves = {r["cve"] for r in rows}
print(f"| **all** | | **{len(rows)}** | **{len(cves)}** | **{sum(r['samples'] for r in rows)}** |")
