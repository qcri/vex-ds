#!/usr/bin/env python3
r"""Build NAT input JSONs for VEX-DS samples from the frozen dataset DB.

Adapts tools/static/nat/build_inputs_poctoy.py (Benchmark-POC) to the VEX-DS
frozen dataset. poc-toy is synthetic Flask apps (none/bad/correct patch variants
of a CVE); our samples are structurally identical affected/not_affected variants
of a CVE, so we mirror the poc-toy input shape exactly:

  * scan.vulns[]      : the seed CVE + package + version
  * image.sbom_info   : _type=manual, packages from the seed (NO syft/grype)
  * image.source_info : type=code, git_repo = file://<program dir with a .git>,
                        ref = commit hash, include = **/*.py + requirements*.txt

Design decisions (already made, see the RQ2 brief):
  (a) LOCAL GIT: git init + commit each program's dir (the folder holding app.py)
      and point source_info.git_repo at file://<that dir>. NAT's document-embedding
      calls `git clone` on this URL — local git is supported and proven by poc-toy.
  (b) OPTION B — feed OUR consumer app as source: source_info points at our app.py,
      NOT the library's upstream repo, because in VEX-DS exploitability is decided
      by the consumer's usage of the sink, so NAT must see app.py.

Reads:
  <dataset>/vexds.db  (samples -> programs -> runs -> seeds)

Writes (deterministic + rerunnable):
  <dataset>/nat_inputs/<sample_id>.json     (one per selected sample)

By default builds CANONICAL samples only (held_out=0) for RQ2. Pass
--include-held-out to additionally build the 80 obfuscated samples for RQ3
(same code path — structured so RQ3 reuses this unchanged).

Usage:
    vexds nat inputs --dataset datasets/rq1_run2
    vexds nat inputs --dataset datasets/rq1_run2 --sample-id vexds-...
    vexds nat inputs --dataset datasets/rq1_run2 --include-held-out
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.store import db as dbmod  # noqa: E402
from vexds.store import progstore  # noqa: E402
from vexds.spec.models import load_stored_seed  # noqa: E402
from vexds.evaluate.generators.nat import layout  # noqa: E402

# Our consumer apps are Python; feed the .py + pinned deps (mirrors poc-toy's
# Python-only include, minus the Flask HTML we don't emit). Because staging
# already drops the benchmark scaffolding (layout.SCAFFOLDING_DENYLIST), this
# `**/*.py` now resolves to exactly app.py + the whole wrapper package — the two
# hops of the transitive chain — and nothing else.
INCLUDE = ["**/*.py", "requirements*.txt"]


def purl_to_pkg(purl: str) -> tuple[str, str]:
    """pkg:pypi/smolagents -> ('smolagents', 'pypi'). Falls back gracefully."""
    system = "pypi"
    name = purl
    if purl.startswith("pkg:"):
        body = purl[len("pkg:"):]
        if "/" in body:
            system, name = body.split("/", 1)
    # strip any version qualifier / subpath
    name = name.split("@", 1)[0].split("#", 1)[0].strip("/")
    return name, system


def build_sbom_info(package: str, version: str, system: str) -> dict:
    """Reusable manual SBOM helper — _type=manual, one package from the seed.

    No syft/grype: the seed already pins (package, version, ecosystem), which is
    exactly what NAT's manual SBOM path expects."""
    return {
        "_type": "manual",
        "packages": [
            {
                "name": package,
                "version": version,
                "system": system,
            }
        ],
    }


def stage_program(sample: dict, dataset: Path) -> tuple[Path, str]:
    """Copy the reasoning surface of the program into the NAT workspace and
    return (stage_dir, commit_hash).

    We never git-init the FROZEN program dir (it must stay byte-stable). Instead
    we copy exactly what NAT needs to reason -- the program's code/ dir (app.py +
    the whole wrapper package) plus its dependency manifest (requirements.txt,
    or the closure's requirements.lock) -- into <dataset>/nat_workspace/<sid>/,
    dropping anything on layout.SCAFFOLDING_DENYLIST and build cruft, then
    git-init the COPY so NAT's document-embedding `git clone file://...` sees the
    complete transitive chain and nothing that leaks the label.
    """
    sid = sample["sample_id"]
    pdir = (dataset / sample["repo_path"]).resolve()
    src = progstore.code_dir(pdir)
    stage = layout.program_stage_dir(dataset, sid)

    # Fresh copy every time (idempotent, no stale files from a prior build).
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True, exist_ok=True)

    staged_any = False
    for item in sorted(src.iterdir()):
        if item.name in layout.SCAFFOLDING_DENYLIST or item.name in layout.STAGE_SKIP_DIRS:
            continue
        if item.is_dir():
            shutil.copytree(
                item, stage / item.name,
                ignore=shutil.ignore_patterns(*layout.STAGE_SKIP_DIRS),
            )
            staged_any = True
        else:
            shutil.copy2(item, stage / item.name)
            staged_any = True
    if not staged_any or not (stage / "app.py").exists():
        raise SystemExit(f"{sid}: staged nothing usable from {src} (no app.py?)")
    seed = load_stored_seed(progstore.seed_file_for(pdir).read_text())
    req_name, req_text = progstore.program_requirements(pdir, seed)
    (stage / req_name).write_text(req_text)

    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "-C", str(stage), *args],
            capture_output=True, text=True, timeout=60, check=True,
        )

    git("init", "-q")
    git("config", "user.email", "vexds@localhost")
    git("config", "user.name", "vexds")
    git("config", "commit.gpgsign", "false")
    git("add", "-A")
    git("-c", "user.email=vexds@localhost", "-c", "user.name=vexds",
        "commit", "-q", "-m", "vexds: staged program source for NAT scoring")
    return stage, git("rev-parse", "HEAD").stdout.strip()


def selected_samples(conn, include_held_out: bool, sample_id: str | None) -> list[dict]:
    """Canonical (held_out=0) samples by default; +held_out when requested.

    Joins samples -> programs -> runs -> seeds so each row carries the program
    source path + the seed's CVE/package/version/sink — everything NAT needs.
    """
    rows = conn.execute(
        "SELECT s.sample_id, s.program_id, s.vex_status, s.justification, s.held_out, "
        "p.repo_path, ru.seed_id, se.cve_id, se.library_purl, se.library_version, "
        "se.location_fq_call, se.cwe "
        "FROM samples s "
        "JOIN programs p ON s.program_id = p.program_id "
        "JOIN runs ru ON p.run_id = ru.run_id "
        "JOIN seeds se ON ru.seed_id = se.seed_id "
        "ORDER BY s.sample_id"
    ).fetchall()
    out = []
    for r in rows:
        if sample_id and r["sample_id"] != sample_id:
            continue
        if not include_held_out and r["held_out"]:
            continue
        out.append(dict(r))
    return out


@dataclass
class PreparedInput:
    """Everything the runner needs to score one sample, plus the truth sidecar."""
    sample_id: str
    host_input_path: Path              # <dataset>/nat_workspace/_inputs/<sid>.json
    container_input_relpath: str       # passed to `nat run --input_file=` (rel to /workspace)
    stage_dir: Path                    # <dataset>/nat_workspace/<sid>/ (staged git repo)
    nat_input: dict                    # scan + image only (no truth)
    meta: dict                         # truth + provenance (written to the host-only sidecar)


def build_messages(sample: dict, commit: str) -> tuple[dict, dict]:
    """Pure construction: (nat_input, meta) for one sample.

    nat_input is EXACTLY the blueprint schema (scan + image) with the git_repo
    pointing at the container mount -- no `_benchmark_meta`, so no truth label
    rides inside the file handed to NAT. meta carries the ground truth + provenance
    and is written to a host-only sidecar (layout.meta_file), never mounted.
    """
    sid = sample["sample_id"]
    package, system = purl_to_pkg(sample["library_purl"])
    version = sample["library_version"] or "unknown"
    cve_id = sample["cve_id"]
    try:
        cwe_list = json.loads(sample["cwe"] or "[]")
    except (json.JSONDecodeError, TypeError):
        cwe_list = []
    cwe = cwe_list[0] if cwe_list else None

    git_repo = layout.container_git_repo(sid)

    vuln = {"vuln_id": cve_id, "package_name": package, "package_version": version}
    if cwe:
        vuln["cwe"] = cwe

    nat_input = {
        "scan": {"id": sid, "vulns": [vuln]},
        "image": {
            "name": package,
            "tag": version,
            "source_info": [
                {
                    "type": "code",
                    "git_repo": git_repo,
                    "ref": commit,
                    "include": INCLUDE,
                    "exclude": [],
                }
            ],
            "sbom_info": build_sbom_info(package, version, system),
        },
    }
    meta = {
        "sample_id": sid,
        "program_id": sample["program_id"],
        "cve_id": cve_id,
        "package": package,
        "package_version": version,
        "system": system,
        "sink": sample["location_fq_call"],
        "cwe": cwe,
        "language": "python",
        "held_out": bool(sample["held_out"]),
        # ground truth — host-only sidecar, for post-hoc auditing. NAT never sees this.
        "truth_status": sample["vex_status"],
        "truth_justification": sample["justification"],
        "git_repo": git_repo,
        "ref": commit,
        "container_input_relpath": layout.container_input_relpath(sid),
    }
    return nat_input, meta


def prepare_sample(sample: dict, dataset: Path) -> PreparedInput:
    """Stage the program, write the NAT input + truth sidecar, return the handle.

    This is the primary entry point (run_rq2 calls it per sample). Idempotent:
    re-running restages and rewrites deterministically.
    """
    sid = sample["sample_id"]
    _stage_dir, commit = stage_program(sample, dataset)
    nat_input, meta = build_messages(sample, commit)

    host_input = layout.input_file(dataset, sid)
    host_input.parent.mkdir(parents=True, exist_ok=True)
    host_input.write_text(json.dumps(nat_input, indent=2))

    meta_path = layout.meta_file(dataset, sid)
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(meta, indent=2))

    return PreparedInput(
        sample_id=sid,
        host_input_path=host_input,
        container_input_relpath=layout.container_input_relpath(sid),
        stage_dir=_stage_dir,
        nat_input=nat_input,
        meta=meta,
    )


def build_all(dataset: Path, *, include_held_out: bool = False,
              sample_id: str | None = None) -> list[PreparedInput]:
    """Prepare NAT inputs for the selected samples. Returns the PreparedInput list.

    Importable by run_rq2.py so the driver can (re)build inputs in-process.
    """
    db_path = dataset / "vexds.db"
    if not db_path.exists():
        raise SystemExit(f"no DB at {db_path}; the dataset must be DB-backed")
    conn = dbmod.connect(db_path)
    samples = selected_samples(conn, include_held_out, sample_id)
    conn.close()
    return [prepare_sample(s, dataset) for s in samples]


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path,
                    required=True)
    ap.add_argument("--include-held-out", action="store_true",
                    help="also build the obfuscated held-out samples (RQ3)")
    ap.add_argument("--sample-id", help="build only this one sample (smoke test)")
    args = ap.parse_args(argv)

    prepared = build_all(args.dataset, include_held_out=args.include_held_out,
                         sample_id=args.sample_id)
    scope = "canonical+held_out" if args.include_held_out else "canonical"
    print(f"[vexds] prepared={len(prepared)} NAT inputs ({scope})")
    print(f"  staged programs : {layout.workspace_dir(args.dataset)}/<sid>/")
    print(f"  input messages  : {layout.input_dir(args.dataset)}/<sid>.json")
    print(f"  truth sidecars  : {layout.meta_dir(args.dataset)}/<sid>.json")
    for p in prepared:
        print("  " + p.sample_id)


if __name__ == "__main__":
    main()
