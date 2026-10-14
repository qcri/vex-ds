"""`vexds seed harvest` and `vexds seed validate`."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

import yaml

from . import emit_legacy, emit_v2
from .facts import harvest


def harvest_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed harvest",
        description="Harvest draft seeds from advisory ids (CVE-… or GHSA-…). Writes "
                    "<out>/legacy/<pkg>_<cve>.yaml (the format `vexds build` reads) and/or "
                    "<out>/v2/<seed_id>/ (schema v2), plus <out>/harvest.json with the facts, "
                    "the selection verdict and validation results.")
    ap.add_argument("ids", nargs="*", help="advisory ids")
    ap.add_argument("--from-file", type=Path, help="read ids from a file, one per line")
    ap.add_argument("--out", type=Path, required=True, help="output directory")
    ap.add_argument("--format", choices=("legacy", "v2", "both"), default="both")
    ap.add_argument("--no-cache", action="store_true",
                    help="refetch advisories (cache: $VEXDS_HARVEST_CACHE or ~/.cache/vexds-harvest)")
    ap.add_argument("--eligible-only", action="store_true",
                    help="write seeds only for ids the selection gate finds eligible")
    ap.add_argument("--resolve", action="store_true",
                    help="ground the c.api candidates in each pinned library's real public API, read in the "
                         "Docker sandbox (the per-CVE image, no network); needs Docker, slow on a library's "
                         "first use; results are cached in $VEXDS_RESOLVE_CACHE")
    ap.add_argument("--judge", action="store_true",
                    help="re-rank c.api candidates with the LLM judge ($VEXDS_RECON_MODEL; implies --resolve)")
    ap.add_argument("--safe-alt", action="store_true",
                    help="ask the same LLM what to call instead of the vulnerable API, from the seed's own fix "
                         "diff (commit, PR, OSV range or PyPI release diff); with --resolve its callables are "
                         "checked against the installed package")
    a = ap.parse_args(argv)

    ids = list(a.ids)
    if a.from_file:
        ids += [ln.split("#")[0].strip() for ln in a.from_file.read_text().splitlines()]
    ids = [i for i in dict.fromkeys(ids) if i]
    if not ids:
        ap.error("give at least one id, or --from-file")

    if a.resolve or a.judge:
        from .resolve import SandboxUnavailable, require_docker
        try:
            require_docker()
        except SandboxUnavailable as e:
            ap.error(str(e))

    rows = []
    for vid in ids:
        try:
            h = harvest(vid, use_cache=not a.no_cache, resolve=a.resolve, judge=a.judge,
                        safe_alt=a.safe_alt)
        except Exception as e:  # noqa: BLE001 -- one bad id must not stop a batch
            rows.append({"id": vid, "error": f"{type(e).__name__}: {e}"})
            print(f"[harvest] {vid}: ERROR {type(e).__name__}: {e}", file=sys.stderr)
            continue
        row = {"id": vid, "seed_id": h.seed_id, "disposition": h.disposition, "gaps": h.gaps,
               "c_api": h.top.name if h.top else None,
               "c_api_confidence": h.top.confidence if h.top else None,
               "disclosed": h.disclosed, "disclosed_by": h.disclosed_by, "facts": asdict(h)}
        write = not a.eligible_only or h.disposition == "eligible"
        if write and a.format in ("legacy", "both"):
            path, ok, detail, flags = emit_legacy.write(h, a.out / "legacy")
            row["legacy"] = {"path": str(path), "valid": ok, "needs_human": flags,
                             **({} if ok else {"error": detail})}
        if write and a.format in ("v2", "both"):
            path, res = emit_v2.write(h, a.out / "v2")
            row["v2"] = {"path": str(path), **res}
        rows.append(row)
        print(f"[harvest] {vid}: {h.disposition:<18} pkg={h.pypi_name} class={h.category} "
              f"c.api={row['c_api']} [{row['c_api_confidence']}] disclosed={h.disclosed} "
              f"({h.disclosed_by})"
              + (f" legacy={'ok' if row['legacy']['valid'] else 'INVALID'}" if "legacy" in row else "")
              + (f" v2={'ok' if row['v2']['valid'] else 'INVALID'}" if "v2" in row else ""),
              file=sys.stderr)

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "harvest.json").write_text(json.dumps(rows, indent=1, default=str))
    return 0


def _v2_dirs(p: Path) -> list[Path]:
    if (p / "seed.yaml").exists():
        return [p]
    return sorted(d for d in p.iterdir() if d.is_dir() and (d / "seed.yaml").exists())


def validate_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed validate",
        description="Validate seeds: a *.yaml file (or a directory of them) against the current "
                    "Seed model, and a v2 seed directory (or a directory of them) against schema v2.")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--buildable", action="store_true",
                    help="v2: count seeds that are valid but not buildable as failures")
    a = ap.parse_args(argv)

    from ..spec.models import Seed
    bad = total = 0
    for p in a.paths:
        if not p.exists():
            bad += 1
            total += 1
            print(f"NOT FOUND          {p}")
            continue
        v2 = _v2_dirs(p) if p.is_dir() else []
        legacy = [] if v2 else ([p] if p.is_file() else sorted(p.glob("*.yaml")))
        for d in v2:
            total += 1
            r = emit_v2.check(d)
            if not r["valid"]:
                bad += 1
                print(f"INVALID    v2      {d}\n" + "\n".join(f"           - {e}" for e in r["errors"]))
            elif r["buildable"]:
                print(f"BUILDABLE  v2      {d}")
            else:
                bad += a.buildable
                why = [f"unverified: {', '.join(r['unverified'])}"] if r["unverified"] else []
                print(f"DRAFT      v2      {d}  " + "; ".join(why + r.get("blockers", [])))
        for f in legacy:
            total += 1
            try:
                Seed.model_validate(yaml.safe_load(f.read_text()))
                flags = f.read_text().count("  # NEEDS_HUMAN:")
                print(f"{'DRAFT' if flags else 'VALID':<10} legacy  {f}"
                      + (f"  {flags} field(s) flagged NEEDS_HUMAN" if flags else ""))
            except Exception as e:  # noqa: BLE001
                bad += 1
                print(f"INVALID    legacy  {f}\n           - {str(e).splitlines()[0]}")
    print(f"\n{total} seed(s), {bad} failing")
    return 1 if bad else 0
