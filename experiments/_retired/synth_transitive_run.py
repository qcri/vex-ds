#!/usr/bin/env python3
"""Generate ONE transitive seed's closure (app P + wrapper M + PoC) with the LLM,
then run it through the REAL V = V_spec ∧ V_stat ∧ V_dyn gate to measure how good
the model's app is -- i.e. can the synthesizer reproduce, from CVE metadata alone,
the faithful transitive fixtures that were previously hand-curated?

It does NOT modify the committed fixtures. Generated files land in
apps/transitive_gen/<seed_id>/ and are verified against the seed's own pinned
lockfile (deps are a build artifact, so we reuse the pin; only the CODE + PoC are
model-authored). The seed's canonical PoC is swapped for the model's own PoC, so
the exploit is judged too.

Usage (runs in the Docker sandbox -- the only backend; needs the docker daemon):
  python experiments/synth_transitive_run.py <seed-id> [--attempts N] [--model M]

Example:
  python experiments/synth_transitive_run.py \
      pyyaml-cve-2020-14343-transitive
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "pipeline"))

from vexds.models import load_seed  # noqa: E402
from vexds.sandbox import open_sandbox  # noqa: E402
from vexds.synth_transitive import run_synth_transitive  # noqa: E402
from vexds.verify import verify  # noqa: E402


def _seed_path(seed_id: str) -> Path:
    p = REPO / "seeds" / (seed_id.replace("-", "_") + ".yaml")
    if not p.exists():
        raise SystemExit(f"seed file not found: {p}")
    return p


def _imports_top_pkg(src: str, top: str) -> bool:
    """True if `src` imports the library top package `top` (import X / from X ...)."""
    return bool(
        re.search(rf"^\s*import\s+{re.escape(top)}(\s|\.|,|$)", src, re.M)
        or re.search(rf"^\s*from\s+{re.escape(top)}(\s|\.)", src, re.M)
    )


def _materialize(seed, gen_dir: Path, files: dict[str, str], poc_body: str) -> None:
    if gen_dir.exists():
        shutil.rmtree(gen_dir)
    gen_dir.mkdir(parents=True)
    for rel, content in files.items():
        dst = gen_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content)
    # Reuse the seed's committed, pinned closure (a build artifact -- not "the app").
    shutil.copy(REPO / seed.app.lockfile, gen_dir / "requirements.lock")
    (gen_dir / "poc.body").write_text(poc_body)  # for inspection / provenance


def _print_files(files: dict[str, str]) -> None:
    for rel in sorted(files, key=lambda k: (k != "app.py", k)):
        print(f"\n----- {rel} -----")
        print(files[rel].rstrip("\n"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("seed_id")
    ap.add_argument("--attempts", type=int, default=1,
                    help="LLM generation attempts to try until the gate admits")
    ap.add_argument("--model", default=None, help="override the synth model id")
    args = ap.parse_args()

    seed = load_seed(_seed_path(args.seed_id))
    if seed.app is None:
        raise SystemExit(f"{args.seed_id} is not a transitive (app:) seed")

    l_top = seed.cve.location.module.split(".")[0]
    gen_rel = f"apps/transitive_gen/{seed.seed_id}"
    gen_dir = REPO / gen_rel

    print(f"=== transitive Synth: {seed.seed_id} ===")
    print(f"  L (top import)     : {l_top}=={seed.library.version}")
    print(f"  sink c.loc         : {seed.cve.location.fq_call}  in {seed.cve.location.module}")
    print(f"  reach_via (wrapper): {seed.cve.location.reach_via}")
    print(f"  endpoint           : {seed.synth.poc.method} {seed.synth.poc.path} :{seed.synth.expected_port}")
    print(f"  side-effect        : {seed.verification.v_dyn.side_effect_path}")

    best = None
    for attempt in range(1, args.attempts + 1):
        print(f"\n--- generation attempt {attempt}/{args.attempts} ---")
        t0 = time.monotonic()
        try:
            out = run_synth_transitive(seed, model=args.model)
        except Exception as exc:  # noqa: BLE001
            print(f"  synth FAILED: {type(exc).__name__}: {exc}")
            continue
        gen_s = time.monotonic() - t0
        print(f"  generated in {gen_s:.1f}s  (model={out.model}, "
              f"tokens={out.prompt_tokens}->{out.completion_tokens}, poc={out.poc_kind})")
        if out.plan:
            print("  <plan> (model's reasoning):")
            for line in out.plan.splitlines():
                print(f"    | {line}")

        files = out.files
        app_py = files["app.py"]
        wrapper_src = "\n".join(v for k, v in files.items() if k != "app.py")

        # --- static transitivity: app must NOT import L; wrapper MUST ---
        app_imports_L = _imports_top_pkg(app_py, l_top)
        wrapper_imports_L = _imports_top_pkg(wrapper_src, l_top)
        transitive_static = (not app_imports_L) and wrapper_imports_L
        print(f"  static transitivity: app_imports_L={app_imports_L} "
              f"wrapper_imports_L={wrapper_imports_L} -> {'OK' if transitive_static else 'FAIL'}")
        print(f"  wrapper files      : {[k for k in files if k != 'app.py']}")

        # --- run the REAL gate over the generated closure ---
        _materialize(seed, gen_dir, files, out.poc_body)
        tseed = seed.model_copy(deep=True)
        tseed.app.source = gen_rel + "/"
        tseed.app.lockfile = gen_rel + "/requirements.lock"
        # judge the MODEL's own PoC, not the hand-authored canonical one
        tseed.cve.exploit.canonical_payload = out.poc_body

        print("  building image + running V (Docker)...")
        tv = time.monotonic()
        with open_sandbox(
            seed.library.purl, seed.library.version,
            python_version=seed.library.python_version, app_spec=tseed.app,
        ) as sb:
            (sb.workdir / "poc.body").write_text(out.poc_body)
            v = verify(sb, tseed, app_py, expect_affected=True)
        verify_s = time.monotonic() - tv

        print(f"  V ran in {verify_s:.1f}s")
        print(f"    V_spec  ok={v.v_spec.ok:<5} (loc calls found={v.v_spec.location_calls_found})  {v.v_spec.detail[:90]}")
        print(f"    V_stat  ok={v.v_stat.ok:<5} (rule={v.v_stat.rule}, issues={v.v_stat.issues_for_rule})  {v.v_stat.detail[:90]}")
        print(f"    V_dyn   ok={v.v_dyn.ok:<5} side_effect={v.v_dyn.side_effect_observed} "
              f"lib_func_reached={v.v_dyn.library_function_reached} runnable={v.v_dyn.runnable} exit={v.v_dyn.server_exit_code}")
        print(f"    V_dyn   detail: {v.v_dyn.detail[:200]}")
        print(f"  >>> ADMITTED = {v.admitted}   (transitive_static={transitive_static}, faithful={v.v_dyn.library_function_reached})")

        rec = {
            "attempt": attempt, "gen_s": round(gen_s, 1), "verify_s": round(verify_s, 1),
            "transitive_static": transitive_static, "admitted": bool(v.admitted),
            "v_spec": v.v_spec.ok, "v_stat": v.v_stat.ok, "v_dyn": v.v_dyn.ok,
            "side_effect": v.v_dyn.side_effect_observed,
            "library_function_reached": v.v_dyn.library_function_reached,
            "wrapper_files": [k for k in files if k != "app.py"],
            "model": out.model, "poc_kind": out.poc_kind,
        }
        if best is None or (v.admitted and not best["admitted"]):
            best = rec
            best_out = out
        if v.admitted and transitive_static:
            print("\n  ADMITTED — stopping.")
            break

    print("\n==================== RESULT ====================")
    print(json.dumps(best, indent=2) if best else "no successful generation")
    if best is not None:
        print(f"\nGenerated closure saved at: {gen_rel}/")
        print("\n########## GENERATED FILES ##########")
        _print_files(best_out.files)
        print(f"\n----- poc.body ({best_out.poc_kind}) -----")
        print(best_out.poc_body)
    return 0 if (best and best["admitted"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
