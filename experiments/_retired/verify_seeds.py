#!/usr/bin/env python3
"""Seed-fidelity gate: verify each seed's DECLARED sink actually EXISTS in the
pinned package source.

Motivation (seed_audit/REPORT.md): 7/10 RQ1 seeds declared a sink that does not
match the real CVE; for 5 of them the declared symbol appears 0x in the pinned
package. Nothing in the pipeline checked seed<->source fidelity — the verifier
only ever validated sample<->seed. This gate closes that hole: it downloads each
seed's pinned package and greps for the declared `cve.location.fq_call`.

  PASS = the declared sink occurs >=1x in <library>==<version>.
  FAIL = 0 occurrences  (a textbook sink absent from the real library).

This is NECESSARY, not sufficient: it catches ABSENT sinks (fastmcp/kubectl/llm/
utcp/guardrails) but not present-but-wrong-path sinks (apscheduler pickle.loads in
an opt-in serializer; mlflow subprocess.run that isn't the CVE call). Those need
the advisory cross-reference in seed_audit/. Run this BEFORE Synth.

Usage:
  python experiments/verify_seeds.py                       # all seeds/*.yaml
  python experiments/verify_seeds.py --seed llm            # substring match
  python experiments/verify_seeds.py --cache /tmp/pkgs
Exit code 1 if any seed FAILs (usable as a CI gate).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
SEEDS = REPO / "seeds"
DEFAULT_CACHE = REPO / "seed_audit" / ".pkgcache"


def purl_pkg(purl: str) -> str:
    return purl.rsplit("/", 1)[-1]


def download_unpack(pkg: str, ver: str, cache: Path) -> Path:
    dest = cache / f"{pkg}-{ver}"
    unpacked = dest / "unpacked"
    if unpacked.exists() and any(unpacked.rglob("*.py")):
        return unpacked
    dest.mkdir(parents=True, exist_ok=True)
    # Prefer a wheel; fall back to sdist (--no-binary) if none is published.
    r = subprocess.run(
        [sys.executable, "-m", "pip", "download", f"{pkg}=={ver}", "--no-deps", "-d", str(dest)],
        capture_output=True, text=True,
    )
    if not any(dest.glob("*.whl")) and not any(dest.glob("*.tar.gz")):
        subprocess.run(
            [sys.executable, "-m", "pip", "download", f"{pkg}=={ver}",
             "--no-deps", "--no-binary", ":all:", "-d", str(dest)],
            capture_output=True, text=True, check=True,
        )
    if not list(dest.glob("*.whl")) and not list(dest.glob("*.tar.gz")) and not list(dest.glob("*.zip")):
        raise RuntimeError(f"no artifact downloaded for {pkg}=={ver}: {r.stderr[:200]}")
    unpacked.mkdir(exist_ok=True)
    for f in dest.iterdir():
        if f.suffix == ".whl" or f.suffix == ".zip":
            with zipfile.ZipFile(f) as z:
                z.extractall(unpacked)
        elif f.name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(f) as t:
                t.extractall(unpacked)
    return unpacked


def grep_sink(root: Path, fq_call: str) -> list[str]:
    # dotted (os.system, pickle.loads) -> literal; bare (eval, exec) -> word + "("
    if "." in fq_call:
        pat = re.compile(re.escape(fq_call) + r"\s*\(")
    else:
        pat = re.compile(r"(?<![\w.])" + re.escape(fq_call) + r"\s*\(")
    hits = []
    for py in root.rglob("*.py"):
        try:
            lines = py.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, ln in enumerate(lines, 1):
            if pat.search(ln):
                hits.append(f"{py.relative_to(root)}:{i}")
    return hits


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", help="substring filter on seed filename")
    ap.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = ap.parse_args()

    seed_files = sorted(SEEDS.glob("*.yaml"))
    if args.seed:
        seed_files = [f for f in seed_files if args.seed in f.name]
    args.cache.mkdir(parents=True, exist_ok=True)

    fails = []
    print(f"{'seed':38} {'declared sink':18} result")
    print("-" * 84)
    for sf in seed_files:
        d = yaml.safe_load(sf.read_text())
        try:
            pkg = purl_pkg(d["library"]["purl"])
            ver = str(d["library"]["version"])
            fq = d["cve"]["location"]["fq_call"]
        except (KeyError, TypeError) as e:
            print(f"{sf.stem:38} {'<missing fields>':18} SKIP ({e})")
            continue
        try:
            root = download_unpack(pkg, ver, args.cache)
        except Exception as e:  # noqa: BLE001
            print(f"{sf.stem:38} {fq:18} DOWNLOAD-FAIL ({str(e)[:40]})")
            fails.append(sf.stem)
            continue
        hits = grep_sink(root, fq)
        if hits:
            print(f"{sf.stem:38} {fq:18} PASS  ({len(hits)}x, e.g. {hits[0]})")
        else:
            print(f"{sf.stem:38} {fq:18} FAIL  (0x in {pkg}=={ver})")
            fails.append(sf.stem)
    print("-" * 84)
    n = len(seed_files)
    print(f"{n - len(fails)}/{n} PASS   FAIL: {fails or 'none'}")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
