"""Every seed build of 2026-10-28/29 -> one row per seed and one row per SYNTH attempt.

usage: python3 extract.py <out dir>
Reads the build folders under ~/vexds-work (metrics.json per seed, rejected/attempt-N/verdict.json
per rejected attempt) and writes seeds.json, attempts.json, seeds.md, attempts.md.
"""
import json
import re
import sys
from pathlib import Path

W = Path.home() / "vexds-work"
OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)

# run folder -> (label, group, code/branch it ran from, what was different)
RUNS = {
    "e2e-2026-10-28/direct": ("10-28 paper direct", "old", "VEXDS-step5 (main + #79)", "first full run"),
    "e2e-2026-10-28/direct-rerun": ("10-28 paper direct rerun", "old", "synth-async", "async + recipe rules"),
    "e2e-2026-10-28/transitive": ("10-28 paper transitive", "old", "VEXDS-step5", "--synthesize"),
    "e2e-2026-10-28/transitive-async": ("10-28 transitive, async rule", "old", "synth-async", "coroutine rule"),
    "e2e-2026-10-28/transitive-rerun": ("10-28 transitive rerun", "old", "transitive-recipes", "twin's verified recipe"),
    "e2e-2026-10-28/banks-litellm": ("10-28 banks transitive, litellm 1.53.1", "old", "synth-async", "lock fix"),
    "e2e-2026-10-28/giskard-recipe": ("10-28 giskard with recipe", "old", "synth-async", "llm recipe"),
    "e2e-2026-10-28/stale-direct-1": ("10-28 STALE IMAGE (discarded)", "discarded", "harness image from old taint branch", "verdicts invalid"),
    "e2e-2026-10-28/stale-transitive-async": ("10-28 STALE IMAGE (discarded)", "discarded", "stale image", "verdicts invalid"),
    "e2e-2026-10-28/stale-transitive-noflag": ("10-28 transitive without --synthesize (discarded)", "discarded", "missing flag", "no app"),
    "e2e-2026-10-29/monai-transitive": ("10-29 monai transitive, right sink (srv038)", "old", "transitive-recipes", "pickle_operations"),
    "e2e-2026-10-29/snorkel-transitive": ("10-29 snorkel transitive, content rule (srv038)", "old", "synth-async", "file-content rule"),
    "e2e-2026-10-29/nltk": ("10-29 nltk (new 2026)", "new", "synth-async", "content rule"),
    "harvest-2026-10-28/build": ("10-28 new 2026 CVEs from harvester", "new", "synth-async", "harvester sinks"),
    "harvest-older-2026-10-28/build": ("10-28 older CVE (PyYAML 3.13)", "old", "synth-async", "extra seed"),
    "harvest-older-2026-10-28/build-5.1b1": ("10-28 older CVE on pre-release 5.1b1", "discarded", "synth-async", "pre-release already fixed (#84)"),
    "harvest-more-2026-10-29/build": ("10-29 batch 1 (curated)", "new", "e2e-for-jawed", "sinks by hand"),
    "harvest-more-2026-10-29/build-gitpython-uenv": ("10-29 GitPython, USER/LOGNAME fix", "new", "sandbox-user-env", "#85 fix"),
    "harvest-b2-2026-10-29/build": ("10-29 batch 2 (curated)", "new", "e2e-for-jawed", "sinks by hand"),
    "poc-advisory-exp/build": ("10-29 exp: advisory text in PoC prompt", "new", "poc-advisory-exp", "advisory text"),
    "feedback-exp-2026-10-29": ("10-29 exp: #83 retry feedback", "new", "e2e-feedback-exp (+#83, +#85)", "retry feedback"),
    "poc-source-exp": ("10-29 exp: library source in PoC prompt", "new", "poc-source-exp (+#83, +#85)", "sink source"),
}


def run_of(p: Path):
    rel = str(p.relative_to(W))
    for k in sorted(RUNS, key=len, reverse=True):
        if rel.startswith(k + "/"):
            return k
    return None


def why(v: dict) -> tuple[str, str]:
    ev = v["verdict"]["evidence"]
    failed = [k for k in ("v_spec", "v_stat", "v_dyn") if not v["verdict"].get(f"{k}_ok")]
    det = str(ev.get("v_dyn", {}).get("detail") or "")
    notp = re.search(r"not triggered: ([^.;]*)", det)
    err = re.search(r"stderr: '?(.{0,160})", det)
    parts = []
    if "v_dyn" in failed:
        parts.append("V_dyn: not triggered " + (notp.group(1).strip() if notp else det[:100]))
    if "v_stat" in failed:
        parts.append("V_stat: " + str(ev.get("v_stat", {}).get("detail"))[:120])
    if "v_spec" in failed:
        parts.append("V_spec: " + str(ev.get("v_spec", {}).get("detail"))[:120])
    return ", ".join(failed) or "none", " | ".join(parts) + (f" | stderr: {err.group(1)}" if err else "")


seeds, attempts = [], []
for mj in sorted(W.glob("**/metrics.json")):
    d = mj.parent
    if d.name.startswith(("mut-", "synth")) or d.parent.name == "rejected":
        continue
    run = run_of(d)
    if run is None:
        continue
    label, group, code, change = RUNS[run]
    m = json.loads(mj.read_text())
    sid = m.get("seed_id") or d.name
    s = m.get("synth") or {}
    muts = m.get("mutants") or []
    rej = sorted(d.glob("rejected/attempt-*"), key=lambda p: int(p.name.split("-")[1]))
    row = {
        "run": label, "group": group, "folder": str(d.relative_to(W)), "code": code, "change": change,
        "seed": sid, "cve": m.get("cve"), "cwe": ",".join(m.get("cwe") or []), "sink": m.get("sink"),
        "topology": "transitive" if "transitive" in sid else ("real app" if "titiler" in sid else "direct"),
        "admitted": bool(s.get("admitted")), "n_attempts": s.get("n_attempts", len(rej)),
        "fixed_run": m.get("fixed_run"),
        "mutants": f"{sum(1 for x in muts if x.get('admitted'))}/{len(muts)}" if muts else "-",
        "mutants_detail": "; ".join(f"{x['id']}={'ok' if x.get('admitted') else (x.get('skipped') or 'rejected')[:70]}"
                                    for x in muts),
        "samples": (m.get("counts") or {}).get("n_samples", 0) if s.get("admitted") else 0,
        "wall_s": m.get("wall_s"), "cost_usd": round(s.get("cost_usd") or 0, 3),
        "tokens": (s.get("prompt_tokens") or 0) + (s.get("completion_tokens") or 0),
    }
    seeds.append(row)
    ri = 0
    for a in s.get("attempts") or []:
        at = {"run": label, "group": group, "seed": sid, "attempt": a.get("attempt"), "app_try": a.get("app_try"),
              "poc_try": a.get("poc_try"), "blamed": a.get("target"), "admitted": a.get("admitted"),
              "synth_s": a.get("synth_s"), "verify_s": a.get("verify_s"),
              "failed": "", "why": ""}
        if not a.get("admitted") and ri < len(rej):
            r = rej[ri]
            ri += 1
            try:
                at["failed"], at["why"] = why(json.loads((r / "verdict.json").read_text()))
            except Exception as e:  # noqa: BLE001
                at["why"] = f"(no verdict: {type(e).__name__})"
        attempts.append(at)

(OUT / "seeds.json").write_text(json.dumps(seeds, indent=1))
(OUT / "attempts.json").write_text(json.dumps(attempts, indent=1))


def md(rows, cols):
    esc = lambda v: str("" if v is None else v).replace("|", "\\|").replace("\n", " ")
    return "\n".join(["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)] +
                     ["| " + " | ".join(esc(r.get(c)) for c in cols) + " |" for r in rows])


(OUT / "seeds.md").write_text(md(seeds, ["run", "seed", "cve", "topology", "admitted", "n_attempts", "mutants",
                                         "samples", "fixed_run", "wall_s", "cost_usd", "mutants_detail"]))
(OUT / "attempts.md").write_text(md(attempts, ["run", "seed", "attempt", "blamed", "admitted", "synth_s",
                                               "verify_s", "failed", "why"]))
print(len(seeds), "seed runs,", len(attempts), "attempts")
