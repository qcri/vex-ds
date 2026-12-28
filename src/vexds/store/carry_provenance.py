"""Carry the generation record of reused consumers and PoCs into a built dataset:
`vexds dataset carry-provenance` (wiki/decisions/2026-12-03-carry-provenance.md).

    vexds dataset carry-provenance --dataset <built> --out <copy> \\
        --from <build that generated the code> [--from ...] [--known-from <build>]

A `--reuse-app` build made before 2026-12-03 recorded each reused target as a bare
marker, {"prompt_id": "reused", "model": null, "from": <dataset>}, and a provided
real-world app that a transitive build reused as `reused`, with `origin: llm`. This
copies --dataset to --out and rewrites, in the copy only:

  * `provenance.synth` of every sample.json (D, D_obf, D_rej) of a seed with a
    reused target: the record of the --from build that generated it, unchanged and
    in the shape a fresh build writes (`vexds.build.synth.generation_record`). A
    --from build matches a seed when it holds a folder of the same seed id whose
    shared/poc.py has the same sha256; for the app target its consumer files
    (code/, and the .py files of shared/deps/) must be equal too: byte for byte or,
    for a .py file, with equal ASTs once docstrings are dropped (`comments_stripped`:
    the record describes the text before comments were stripped). Two matching
    --from builds are an error. A target no build gives a record for is written with
    every field null (unknown), never as a marker.
  * With --infer-from BUILD, a target matched in BUILD whose record BUILD lost is
    given the prompt_id, version, model and temperature that every other seed's
    record in BUILD has (one build run: one code version and one model), only when
    they all agree; prompt_sha stays null. It is marked `inferred` in the manifest,
    with that evidence (the sibling seeds, their run rows' commit, model and
    backend from BUILD's vexds.db) and --infer-note.
  * The build history goes to <out>/CARRY-PROVENANCE.json only: per target, the
    matched build, its sample, the generated file, its sha256 and how it matched,
    the --from folders refused and why, and for a target with no record what the
    matched build's metrics.json kept or, with no match, what a --known-from build
    with a folder of the same seed id kept (checked on the seed id only).
  * `provenance.synth.app` of a provided app (`app.consumer: provided`) is
    `staged`, and its `provenance.origin` `llm` becomes `fixture`;
  * `runs.synth_model` in vexds.db, where NULL, from the carried records (the app's
    model, else the PoC's, as a build fills it);
  * `copied_from` in D_rej/*/origin.json: an absolute path becomes relative to the
    attempt's own folder.

Everything else is copied byte for byte. CARRY-PROVENANCE.json also lists every
changed file and field and each seed's old and new entry per target. No Docker, no model call; --dataset and the --from folders are only
read. <out> must not exist or be empty; the copy is built next to it and moved in
at the end, so a failed run leaves nothing behind.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from vexds.build.synth import NULL_RECORD, generation_record
from vexds.spec.models import is_provided_app, load_stored_seed
from vexds.store import db as dbmod
from vexds.store import progstore

RECORD_FILE = "CARRY-PROVENANCE.json"
DB_FILE = "vexds.db"
ORIGIN_FILE = "origin.json"


class CarryError(Exception):
    """A patch that cannot be made as asked (ambiguous match, unexpected layout)."""


@dataclass
class Source:
    path: Path
    label: str          # what the records name: the folder's last two parts, no host path


def _label(path: Path) -> str:
    p = path.resolve()
    return f"{p.parent.name}/{p.name}"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ast_key(path: Path) -> str | None:
    """sha256 of the file's AST with docstrings dropped (comments are not in the AST),
    None when it does not parse."""
    try:
        tree = ast.parse(path.read_bytes())
    except (SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if (isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.body and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)):
            node.body = node.body[1:] or [ast.Pass()]
    return hashlib.sha256(ast.dump(tree).encode()).hexdigest()


def consumer_files(seed_dir: Path) -> dict[str, Path]:
    """The files the app target wrote: the synth program's code/ and the .py files of
    the packaged wrapper M (shared/deps/), keyed by a path relative to each."""
    out = {}
    code = progstore.find_program_dir(seed_dir, "synth") / progstore.CODE_DIR
    deps = seed_dir / progstore.SHARED_DIR / progstore.DEPS_DIR
    for key, base, pattern in (("code", code, "*"), ("deps", deps, "*.py")):
        if base.is_dir():
            for p in sorted(base.rglob(pattern)):
                if p.is_file() and "__pycache__" not in p.parts:
                    out[f"{key}/{p.relative_to(base).as_posix()}"] = p
    return out


def compare_consumer(mine: Path, theirs: Path) -> tuple[str | None, str]:
    """("exact" | "comments_stripped", "") when the two seed folders hold the same
    consumer, else (None, why not)."""
    a, b = consumer_files(mine), consumer_files(theirs)
    if not a:
        return None, "no consumer files in --dataset"
    if set(a) != set(b):
        return None, "consumer files differ: " + ", ".join(sorted(set(a) ^ set(b))[:5])
    stripped = False
    for key in sorted(a):
        if _sha(a[key]) == _sha(b[key]):
            continue
        if key.endswith(".py") and (k := _ast_key(a[key])) is not None and k == _ast_key(b[key]):
            stripped = True
            continue
        return None, f"{key} differs"
    return ("comments_stripped" if stripped else "exact"), ""


def _known(seed_dir: Path, target: str) -> dict:
    """What the build's metrics.json kept about `target`'s model calls (no prompt id,
    version, model or digest: it never held them)."""
    mj = seed_dir / "metrics.json"
    if not mj.is_file():
        return {}
    by = (((json.loads(mj.read_text()).get("synth") or {}).get("by_target") or {})
          .get(target) or {})
    return {k: by[k] for k in ("calls", "prompt_tokens", "completion_tokens", "cost_usd") if k in by}


def sample_files(seed_dir: Path) -> list[Path]:
    """Every sample.json of a seed folder: <store>/<lineage>/ (store layout) or
    <lineage>/ (before the stores)."""
    return sorted([*(p for s in progstore.STORES for p in (seed_dir / s).glob("*/sample.json")),
                   *seed_dir.glob("*/sample.json")])


def _read_exact(path: Path) -> dict:
    """A JSON file this module rewrites, refused unless json.dumps(indent=2) gives its
    bytes back: anything else would change more than the fields it sets."""
    text = path.read_text()
    data = json.loads(text)
    if json.dumps(data, indent=2) != text:
        raise CarryError(f"{path}: not in the json.dumps(indent=2) form it would be written in; "
                         "refusing to rewrite it")
    return data


#: The fields --infer-from fills from a build's other records; prompt_sha is per call.
INFERRED_KEYS = ("prompt_id", "model", "version", "temperature")


def sibling_evidence(build: Path, seed_id: str, target: str) -> dict:
    """What every other seed of `build` recorded for `target` and its run rows: the
    evidence --infer-from rests on. `values` is the agreed (prompt_id, model, version,
    temperature), or None when the records disagree or there are none."""
    records = {}
    for d in sorted(build.iterdir()):
        sample = progstore.find_program_dir(d, "synth") / progstore.SAMPLE_FILE
        if d.name == seed_id or not sample.is_file():
            continue
        rec = generation_record(((json.loads(sample.read_text()).get("provenance") or {})
                                 .get("synth") or {}).get(target))
        if rec is not None:
            records[d.name] = {k: rec[k] for k in INFERRED_KEYS}
    agreed = {json.dumps(r, sort_keys=True) for r in records.values()}
    runs = []
    if (build / DB_FILE).is_file() and records:
        conn = sqlite3.connect((build / DB_FILE).absolute().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            q = ("SELECT DISTINCT pipeline_git_rev, synth_model, synth_backend FROM runs "
                 f"WHERE seed_id IN ({', '.join('?' * len(records))})")
            runs = [dict(zip(("pipeline_git_rev", "synth_model", "synth_backend"), r))
                    for r in conn.execute(q, list(records))]
        finally:
            conn.close()
    return {"values": json.loads(agreed.pop()) if len(agreed) == 1 else None,
            "siblings": sorted(records), "sibling_runs": runs}


def plan_seed(seed_dir: Path, sources: list[Source], known: list[Source],
              infer: tuple[Path, ...] = (), infer_note: str | None = None) -> dict | None:
    """The outcome for one seed folder of --dataset: its old and new `synth` map, and per
    target its status (complete / staged / incomplete: matched but no record /
    unmatched) and where its record came from. None for a folder with no sample. A seed
    two --from builds match raises CarryError."""
    files = sample_files(seed_dir)
    if not files:
        return None
    synths = [_read_exact(f)["provenance"].get("synth") or {} for f in files]
    if len({json.dumps(m, sort_keys=True) for m in synths}) != 1:
        raise CarryError(f"{seed_dir.name}: its samples record different synth maps")
    old = synths[0]
    seed = load_stored_seed((seed_dir / progstore.SEED_FILE).read_text())
    provided = is_provided_app(seed)
    new = {t: dict(e) for t, e in old.items()}
    targets: dict[str, dict] = {}
    for t, e in old.items():
        if t == "app" and provided:              # what a fresh build writes for a real project
            new[t] = {"prompt_id": "staged", "model": None}
            targets[t] = {"status": "staged"}
        elif e.get("prompt_id") == "staged" and "from" not in e:
            targets[t] = {"status": "staged"}
        elif generation_record(e) == e:
            targets[t] = {"status": "complete"}
    need = [t for t in old if t not in targets]

    poc = seed_dir / progstore.SHARED_DIR / "poc.py"
    poc_sha = _sha(poc) if poc.is_file() else None
    candidates, matched = [], []
    for src in (sources if need else []):
        theirs = src.path / seed_dir.name
        if not theirs.is_dir():
            continue
        c = {"dataset": src.label}
        their_poc = theirs / progstore.SHARED_DIR / "poc.py"
        if poc_sha is None:
            c["refused"] = "no shared/poc.py in --dataset to check"
        elif not their_poc.is_file():
            c["refused"] = "no shared/poc.py to check"
        elif _sha(their_poc) != poc_sha:
            c["refused"] = "shared/poc.py sha256 differs"
        else:
            match, why = compare_consumer(seed_dir, theirs) if "app" in need else ("exact", "")
            if match is None:
                c["refused"] = why
            else:
                c["app_match"] = match if "app" in need else None
                matched.append((src, theirs, c))
        candidates.append(c)
    if len(matched) > 1:
        raise CarryError(f"{seed_dir.name}: ambiguous, {len(matched)} --from builds match it: "
                         + ", ".join(c["dataset"] for _, _, c in matched))

    for t in need:
        if matched:
            src, theirs, c = matched[0]
            sample = progstore.find_program_dir(theirs, "synth") / progstore.SAMPLE_FILE
            entry = None
            if sample.is_file():
                entry = ((json.loads(sample.read_text()).get("provenance") or {})
                         .get("synth") or {}).get(t)
            gen = (progstore.find_program_dir(theirs, "synth") / progstore.CODE_DIR / "app.py"
                   if t == "app" else theirs / progstore.SHARED_DIR / "poc.py")
            source = {"dataset": src.label,
                      "record": sample.relative_to(src.path).as_posix() if sample.is_file() else None,
                      "file": gen.relative_to(src.path).as_posix(),
                      "sha256": _sha(gen) if gen.is_file() else None,
                      "match": c["app_match"] if t == "app" else "exact"}
            if isinstance(entry, dict) and entry.get("prompt_id") == "staged":
                new[t], targets[t] = {"prompt_id": "staged", "model": None}, {"status": "staged"}
            elif (rec := generation_record(entry)) is not None:
                new[t], targets[t] = rec, {"status": "complete"}
            else:
                new[t] = dict(NULL_RECORD)
                targets[t] = {"status": "incomplete",
                              "why": "the build that generated it kept no record for this target",
                              "known": _known(theirs, t)}
                if src.path in infer:
                    ev = sibling_evidence(src.path, seed_dir.name, t)
                    if ev["values"] is not None:
                        new[t] = {**NULL_RECORD, **ev["values"]}
                        targets[t]["status"] = "inferred"
                    targets[t]["inferred"] = {
                        "fields": list(INFERRED_KEYS) if ev["values"] is not None else [],
                        "not_inferred": ["prompt_sha"] if ev["values"] is not None
                        else ["the other seeds' records disagree or are missing"],
                        "evidence": {**ev, "note": infer_note}}
            targets[t]["source"] = source
            continue
        new[t] = dict(NULL_RECORD)
        hint = next(((s, s.path / seed_dir.name) for s in known
                     if (s.path / seed_dir.name / "metrics.json").is_file()), None)
        targets[t] = {"status": "unmatched", "why": "no --from build matches"}
        if hint is not None:
            s, theirs = hint
            targets[t]["known"] = {"dataset": s.label, "file": f"{seed_dir.name}/metrics.json",
                                   "checked": "seed id only", **_known(theirs, t)}

    order = ("unmatched", "incomplete", "inferred", "complete", "staged")
    overall = next(o for o in order if o in {v["status"] for v in targets.values()} | {"complete"})
    model = next((new[t]["model"] for t in ("app", "poc") if t in new and new[t].get("model")), None)
    for t in old:
        targets[t] = {**targets[t], "old": old[t], "new": new[t]}
    return {"seed_id": seed_dir.name, "provided_app": provided, "status": overall,
            "changed": new != old or (provided and _has_llm_origin(files)),
            "targets": targets, "candidates": candidates, "synth_model": model, "files": files}


def _has_llm_origin(files: list[Path]) -> bool:
    return any(json.loads(f.read_text())["provenance"].get("origin") == "llm" for f in files)


def _relative_origin(path: Path, final_dir: Path) -> str | None:
    """origin.json's copied_from relative to the attempt folder it will live in, or
    None when it is already relative."""
    data = _read_exact(path)
    src = data.get("copied_from")
    if not isinstance(src, str) or not os.path.isabs(src):
        return None
    data["copied_from"] = os.path.relpath(src, final_dir)
    return json.dumps(data, indent=2)


def carry(dataset: Path, out: Path, sources: list[Path], known: list[Path] = (),
          argv: list[str] | None = None, infer: list[Path] = (),
          infer_note: str | None = None) -> dict:
    """Write the patched copy of `dataset` to `out`; returns what CARRY-PROVENANCE.json
    records."""
    dataset, out = Path(dataset).resolve(), Path(out).resolve()
    if not (dataset / DB_FILE).is_file():
        raise CarryError(f"{dataset}: no {DB_FILE}")
    if out == dataset or dataset in out.parents:
        raise CarryError(f"--out {out} is inside --dataset {dataset}")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise CarryError(f"--out {out} exists and is not empty")
    wal = dataset / (DB_FILE + "-wal")
    if wal.is_file() and wal.stat().st_size > 0:
        raise CarryError(f"{wal} is not empty: let its writer finish first")
    srcs = [Source(Path(p).resolve(), _label(Path(p))) for p in sources]
    kn = [Source(Path(p).resolve(), _label(Path(p))) for p in known]
    for s in srcs + kn:
        if not s.path.is_dir():
            raise CarryError(f"{s.path} is not a directory")
    dup = sorted(lab for lab, n in Counter(s.label for s in srcs + kn).items() if n > 1)
    if dup:
        raise CarryError(f"two source folders have the same label: {', '.join(dup)}")

    seed_dirs = sorted(d for d in dataset.iterdir()
                       if d.is_dir() and (d / progstore.SEED_FILE).is_file())
    inf = tuple(Path(p).resolve() for p in infer)
    unknown = [str(p) for p in inf if p not in {s.path for s in srcs}]
    if unknown:
        raise CarryError(f"--infer-from must also be a --from build: {', '.join(unknown)}")
    plans = [p for d in seed_dirs
             if (p := plan_seed(d, srcs, kn, inf, infer_note)) is not None]

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-carry-", dir=out.parent))
    try:
        shutil.copytree(dataset, tmp, symlinks=True, dirs_exist_ok=True)
        changed = []
        for p in plans:
            synth_changed = any(v["old"] != v["new"] for v in p["targets"].values())
            new_synth = {t: v["new"] for t, v in p["targets"].items()}
            for f in p["files"]:
                data = _read_exact(f)
                prov = data["provenance"]
                fields = []
                if synth_changed:
                    prov["synth"] = new_synth
                    fields += [f"provenance.synth.{t}" for t, v in p["targets"].items()
                               if v["old"] != v["new"]]
                if p["provided_app"] and prov.get("origin") == "llm":
                    prov["origin"] = "fixture"
                    fields.append("provenance.origin")
                if fields:
                    rel = f.relative_to(dataset)
                    (tmp / rel).write_text(json.dumps(data, indent=2))
                    changed.append({"path": rel.as_posix(), "fields": fields})
        for f in sorted(dataset.glob(f"*/{progstore.STORE_REJ}/*/{ORIGIN_FILE}")):
            rel = f.relative_to(dataset)
            text = _relative_origin(f, (out / rel).parent)
            if text is not None:
                (tmp / rel).write_text(text)
                changed.append({"path": rel.as_posix(), "fields": ["copied_from"]})

        conn = sqlite3.connect(tmp / DB_FILE)
        runs = []
        for p in plans:
            if not p["synth_model"]:
                continue
            for (run_id,) in conn.execute(
                    "SELECT DISTINCT p.run_id FROM samples s JOIN programs p USING (program_id) "
                    "JOIN runs r ON r.run_id = p.run_id WHERE r.seed_id = ? "
                    "AND r.synth_model IS NULL", (p["seed_id"],)).fetchall():
                conn.execute("UPDATE runs SET synth_model = ? WHERE run_id = ?",
                             (p["synth_model"], run_id))
                runs.append({"run_id": run_id, "seed_id": p["seed_id"], "column": "synth_model",
                             "old": None, "new": p["synth_model"],
                             "inferred": any(v["status"] == "inferred"
                                             for v in p["targets"].values())})
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")   # no-op unless the DB is in WAL mode
        conn.close()
        wal, shm = tmp / (DB_FILE + "-wal"), tmp / (DB_FILE + "-shm")
        if not (wal.exists() and wal.stat().st_size):     # every page is in the DB file
            for side in (wal, shm):
                if side.exists() and not (dataset / side.name).exists():
                    side.unlink()
        if runs:
            changed.append({"path": DB_FILE, "fields": ["runs.synth_model"]})

        counts: dict = {}
        for p in plans:
            for f in p["files"]:
                store = f.relative_to(dataset).parts[1]
                store = store if store in progstore.STORES else "-"
                counts.setdefault(p["status"], Counter())[store] += 1
        record = {
            "carried_at": datetime.now(timezone.utc).isoformat(),
            "command": "vexds dataset carry-provenance " + " ".join(argv) if argv is not None else None,
            "vexds_git_rev": dbmod.current_git_rev(),
            "dataset": _label(dataset),
            "from": [s.label for s in srcs], "known_from": [s.label for s in kn],
            "infer_from": [_label(p) for p in inf], "infer_note": infer_note,
            "samples": {k: dict(v) for k, v in sorted(counts.items())},
            "unmatched": sorted(p["seed_id"] for p in plans if p["status"] == "unmatched"),
            "seeds": {p["seed_id"]: {k: p[k] for k in ("status", "changed", "provided_app", "targets",
                                                         "candidates", "synth_model")}
                      | {"samples": len(p["files"])} for p in plans},
            "changed": changed,
            "db": {"runs": runs},
            "not_changed": ("every other file and field, FROZEN.json included: "
                            "`vexds report rq1 --dataset <out>` rewrites it"),
        }
        (tmp / RECORD_FILE).write_text(json.dumps(record, indent=1) + "\n")
        if out.exists():
            out.rmdir()
        os.replace(tmp, out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True,
                    help="the built dataset to patch (only read)")
    ap.add_argument("--from", dest="sources", type=Path, action="append", default=[],
                    help="a build that generated reused code (seed folders with synth/ and "
                         "shared/poc.py); repeat")
    ap.add_argument("--infer-from", type=Path, action="append", default=[],
                    help="a --from build whose other seeds' records fill prompt_id, version, "
                         "model and temperature of a matched seed it kept no record for, when "
                         "they all agree (prompt_sha stays null; marked inferred); repeat")
    ap.add_argument("--infer-note", default=None,
                    help="evidence for --infer-from that the command cannot read itself (the "
                         "run's commit, its log); copied into the manifest")
    ap.add_argument("--known-from", type=Path, action="append", default=[],
                    help="a build whose metrics.json token counts are kept for a seed no "
                         "--from build matches (seed id only); repeat")
    ap.add_argument("--out", type=Path, required=True,
                    help="the patched copy; must not exist or be empty")
    raw = sys.argv[1:] if argv is None else argv
    args = ap.parse_args(raw)
    try:
        rec = carry(args.dataset, args.out, args.sources, args.known_from, argv=raw,
                    infer=args.infer_from, infer_note=args.infer_note)
    except CarryError as e:
        print(f"vexds dataset carry-provenance: {e}", file=sys.stderr)
        return 2
    for status, by_store in rec["samples"].items():
        print(f"{status}: {sum(by_store.values())} samples "
              f"({', '.join(f'{s} {n}' for s, n in sorted(by_store.items()))})")
    for seed in rec["unmatched"]:
        print(f"UNMATCHED: {seed}")
    print(f"{len(rec['changed'])} files changed, {len(rec['db']['runs'])} run rows; "
          f"wrote {Path(args.out).resolve() / RECORD_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
