"""Fire each paper sample's own app + PoC at the affected version and at a fixed
(or later) version of the library. Uses the stored program context, as `vexds
replay` does; only the library pin differs between the two runs."""
import json, re, subprocess, sys, tempfile, time
from pathlib import Path
from vexds.store import progstore

DS = Path(sys.argv[1]); OUT = Path(sys.argv[2]); ONLY = sys.argv[3].split(",") if len(sys.argv) > 3 else None
PLAN = {  # library -> (version to compare with, what that version is)
    "pyyaml": ("6.0.1", "fixed (5.4 and 5.4.1 do not build on py3.11)"),
    "banks": ("2.4.2", "advisory's fixed version"),
    "giskard-agents": ("0.3.4", "advisory's fixed version"),
    "pyjwt": ("2.13.0", "advisory's fixed version"),
    "utcp-cli": ("1.1.2", "advisory's fixed version"),
    "monai": ("1.5.1", "advisory's fixed version"),
    "ai-prompter": ("0.4.0", "next release; no fixed version in any advisory"),
    "terminal-controller": ("0.1.9", "latest release; no fixed version in any advisory"),
    "ply": (None, "no release after the affected one"),
    "snorkel": (None, "no release after the affected one"),
}

def run(pdir, lib, version, tag):
    with tempfile.TemporaryDirectory(prefix="vexds-fixedcheck-") as ctx:
        ctx = Path(ctx)
        progstore.assemble_context(pdir, ctx, expect_affected=True, justification=None)
        if version:
            req = ctx / "requirements.txt"
            txt, n = re.subn(rf"(?im)^({re.escape(lib)})==\S+", rf"\1=={version}", req.read_text())
            if n != 1:
                return {"error": f"pin for {lib} not found in requirements.txt"}
            req.write_text(txt)
        image = f"vexds-fixedcheck:{tag}"
        b = subprocess.run(["docker", "build", "-q", "-t", image, str(ctx)], capture_output=True, text=True, timeout=3000)
        if b.returncode:
            return {"error": "image build failed: " + b.stderr.strip().splitlines()[-1][:160]}
    name = f"vexds-fixedcheck-{tag}"
    try:
        r = subprocess.run(["docker", "run", "--rm", "--name", name, "--network", "none", image],
                           capture_output=True, text=True, timeout=240)
        out, err = r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True); out, err = "", "timed out"
    finally:
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)
    for line in reversed(out.strip().splitlines()):
        if line.strip().startswith("{"):
            try:
                v = json.loads(line)
                return {k: v.get(k) for k in ("side_effect_observed", "location_reached", "runnable", "admitted",
                                               "v_dyn_ok", "v_stat_ok", "v_spec_ok")}
            except ValueError:
                pass
    return {"error": "no verdict: " + (err.strip().splitlines() or ["?"])[-1][:160]}

results = json.loads(OUT.read_text()) if OUT.exists() else {}
for sdir in sorted(p for p in DS.iterdir() if (p / "seed.json").is_file()):
    seed = json.loads((sdir / "seed.json").read_text())
    lib = seed["library"]["purl"].split("/")[-1]
    if ONLY and lib not in ONLY or lib in results:
        continue
    version, what = PLAN[lib]
    t = time.time()
    row = {"cve": seed["cve"]["id"], "affected_version": seed["library"]["version"],
           "compared_version": version, "compared_is": what,
           "on_affected": run(sdir / "synth", lib, None, f"{lib}-a")}
    row["on_compared"] = run(sdir / "synth", lib, version, f"{lib}-f") if version else None
    row["seconds"] = round(time.time() - t)
    results[lib] = row
    OUT.write_text(json.dumps(results, indent=1))
    print(lib, json.dumps(row), flush=True)
