"""`vexds seed pool`: the CVEs to harvest, from the OSV PyPI dump.

One row per CVE (OSV's GHSA and PYSEC records of one CVE are merged: CWEs, text and
affected packages united). A CVE is in the pool when

  - it affects exactly one PyPI package, and some record gives a fixed release
    (the root cause is read from the fix);
  - it is not malware (MAL-* records, "Malicious code in ...") and not withdrawn;
  - its class is one V can observe. The class is the harvester's own
    (`classify.infer` + `profile_for`, so the pool holds what `seed harvest`
    accepts): a reported CWE that maps wins, the advisory prose decides when every
    reported CWE is generic or none is reported. Observable: path traversal,
    command injection, code injection, deserialization, SSRF (`OBSERVABLE`). XSS,
    SQL injection, LDAP and XML injection have no V_dyn witness and are left out.

The 2026-12-13 harvest-scale list took CVEs from 2025 on whose GHSA record names a CWE
of the class table (XSS and SQLi included); `--since 2025 --cwe-only` approximates it.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import zipfile
from collections import Counter
from pathlib import Path

from .classify import infer, profile_for

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"

#: Harvester kinds with a V_dyn witness (file write or read, the exec marker, the SSRF canary).
OBSERVABLE = frozenset({"path_traversal", "os_command_injection", "code_injection",
                        "deserialization_rce", "server_side_request_forgery"})
#: In the deserialization class but with no witness: dynamic attribute modification.
UNOBSERVABLE_CWES = frozenset({"CWE-915"})


def _download(dest: Path) -> Path:
    import urllib.request
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    with urllib.request.urlopen(OSV_URL, timeout=300) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    tmp.replace(dest)
    return dest


def merge(zip_path: Path) -> dict[str, dict]:
    """CVE id -> merged record from every OSV record that names it."""
    out: dict[str, dict] = {}
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            r = json.loads(z.read(name))
            if r.get("withdrawn") or r["id"].startswith("MAL-") or \
                    (r.get("summary") or "").startswith("Malicious code in"):
                continue
            ids = sorted({a for a in [r["id"], *(r.get("aliases") or [])] if a.startswith("CVE-")})
            if not ids:
                continue
            c = out.setdefault(ids[0], {"id": ids[0], "records": [], "cwes": set(), "packages": set(),
                                        "fixed": set(), "text": [], "published": None})
            c["records"].append(r["id"])
            c["cwes"] |= set((r.get("database_specific") or {}).get("cwe_ids") or [])
            for a in r.get("affected", []):
                pkg = a.get("package", {})
                if pkg.get("ecosystem") != "PyPI":
                    continue
                c["packages"].add(pkg["name"].lower())
                c["fixed"] |= {e["fixed"] for rg in a.get("ranges", []) for e in rg.get("events", [])
                               if "fixed" in e}
            c["text"].append(" ".join(filter(None, [r.get("summary"), r.get("details")])))
            pub = (r.get("published") or "")[:10] or None
            if pub and (c["published"] is None or pub < c["published"]):
                c["published"] = pub
    return out


def classify(c: dict) -> tuple[str | None, str | None, str]:
    """(harvester kind, CWE it came from, how: reported CWE / advisory prose / why not)."""
    cwes = sorted(c["cwes"])
    inf = infer("\n".join(c["text"]), cwes)
    if inf["category"] is None:
        return None, None, ("CWEs span two classes" if inf["ambiguous_categories"]
                            else "specific CWE out of scope" if inf["specific_unsupported_cwes"]
                            else "no class in the CWEs or the prose")
    prof = profile_for(inf["category"], inf["inferred_cwe"], cwes)
    via = next((w for w in [inf["inferred_cwe"], *cwes] if w), None)
    return prof["kind"], via, inf["category_from"] or ""


def build(cves: dict[str, dict], since: int | None = None, cwe_only: bool = False) -> tuple[list[dict], Counter]:
    rows, why = [], Counter()
    for cid, c in cves.items():
        year = int(cid.split("-")[1])
        if since and year < since:
            why["before --since"] += 1
            continue
        if len(c["packages"]) != 1:
            why["not exactly one PyPI package"] += 1
            continue
        if not c["fixed"]:
            why["no fixed release"] += 1
            continue
        kind, via, how = classify(c)
        if kind is None:
            why[how] += 1
            continue
        if kind not in OBSERVABLE or (c["cwes"] and c["cwes"] <= UNOBSERVABLE_CWES):
            why[f"class {kind}: no V witness"] += 1
            continue
        if cwe_only and how != "reported CWE":
            why["class from the prose only (--cwe-only)"] += 1
            continue
        rows.append({"id": cid, "package": next(iter(c["packages"])), "kind": kind, "cwe": via,
                     "class_from": how, "cwes": sorted(c["cwes"]), "year": year,
                     "published": c["published"], "fixed": sorted(c["fixed"]), "records": sorted(c["records"])})
    return rows, why


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds seed pool", description=__doc__.split("\n\n")[0])
    ap.add_argument("--osv-zip", type=Path, help="OSV PyPI all.zip (default: download it to --cache)")
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "vexds-pool",
                    help="where a downloaded dump is kept")
    ap.add_argument("--since", type=int, help="only CVEs of this year or later")
    ap.add_argument("--cwe-only", action="store_true", help="only CVEs whose class comes from a reported CWE")
    ap.add_argument("--exclude", type=Path, action="append", default=[],
                    help="file of CVE ids to leave out (one per line, e.g. those already harvested)")
    ap.add_argument("--per-package", type=int, default=0, help="at most N CVEs per package (0: no limit)")
    ap.add_argument("--shuffle", type=int, metavar="SEED", help="random order with this seed (default: newest first)")
    ap.add_argument("--out", type=Path, help="write the pool as JSON")
    ap.add_argument("--ids-out", type=Path, help="write the CVE ids, one per line (input for seed harvest)")
    a = ap.parse_args(argv)

    zp = a.osv_zip
    if zp is None:
        zp = a.cache / "PyPI-all.zip"
        if not zp.exists():
            print(f"downloading {OSV_URL} -> {zp}", file=sys.stderr)
            _download(zp)
    cves = merge(zp)
    rows, why = build(cves, a.since, a.cwe_only)
    excluded = set()
    for f in a.exclude:
        excluded |= {ln.strip() for ln in f.read_text().splitlines() if ln.strip() and not ln.startswith("#")}
    if excluded:
        n = len(rows)
        rows = [r for r in rows if r["id"] not in excluded]
        why["in an --exclude file"] = n - len(rows)
    if a.shuffle is not None:
        random.Random(a.shuffle).shuffle(rows)
    else:
        rows.sort(key=lambda r: (r["published"] or "", r["id"]), reverse=True)
    if a.per_package:
        seen: Counter = Counter()
        kept = []
        for r in rows:
            if seen[r["package"]] < a.per_package:
                kept.append(r)
                seen[r["package"]] += 1
        why[f"over --per-package {a.per_package}"] = len(rows) - len(kept)
        rows = kept

    print(f"{len(cves)} CVEs in {zp.name}; pool: {len(rows)} CVEs, {len({r['package'] for r in rows})} packages")
    for (kind, how), n in sorted(Counter((r["kind"], r["class_from"]) for r in rows).items()):
        print(f"  {kind:28} {how:14} {n}")
    print("left out:")
    for w, n in why.most_common():
        if n:
            print(f"  {n:6}  {w}")
    if a.out:
        a.out.write_text(json.dumps(rows, indent=1))
    if a.ids_out:
        a.ids_out.write_text("".join(r["id"] + "\n" for r in rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
