#!/usr/bin/env python3
r"""Realism analysis: structural metrics, synthetic vs. real-consumer programs.

Answers the reviewer's "the synthetic programs may be too clean" by measuring
simple structural metrics over BOTH cohorts and reporting them side by side. The
honest story it surfaces: the synthetic programs match real consumers on CODE
SHAPE (files / imports / AST size / call-depth-to-sink), but are deliberately
smaller on DEPENDENCY CLOSURE (we pin one library; a real app pulls its whole
resolved lockfile). The real-consumer (RQ4) cohort is what covers the closure.

Everything is stdlib -- `ast`, `pathlib`, `json`, and `sys.stdlib_module_names`.
No CodeQL / tree-sitter / network / install. It walks files already on disk.

Metrics per program (a dir with app.py + optional wrapper packages + a lockfile):
  files          .py files of first-party code (app + wrappers), scaffolding excluded
  imports        # import / from-import statements, summed over first-party files
  ast_nodes      # AST nodes, summed over first-party files
  wrappers       # first-party packages (sub-dirs with __init__.py)
  transitive     True if the program reaches the CVE'd library through a wrapper
  call_depth     shortest first-party call chain from an app entry to a call into a
                 THIRD-PARTY module (stdlib + first-party excluded) -- measured from
                 the real code, NOT read back from the seed's reach_via
  dep_closure    # pinned packages in requirements.lock (else requirements.txt)

Usage:
    vexds report realism
    vexds report realism --latex --out results/realism
"""

from __future__ import annotations

import argparse
import ast
import json
import statistics
import sys
import tempfile
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402
import os  # noqa: E402

# Seed files live with the dataset spec (--seeds-dir / VEXDS_SEEDS_DIR). No
# default: the framework ships no seeds.
SEEDS_DIR: Path | None = (Path(os.environ["VEXDS_SEEDS_DIR"])
                          if os.environ.get("VEXDS_SEEDS_DIR") else None)

# Files that are pipeline scaffolding / exploit input, never the consumer's code.
_SKIP_FILES = {"run_harness.py", "poc.py", "gen_payload.py", "conftest.py"}
_STDLIB = set(getattr(sys, "stdlib_module_names", set()))


# --------------------------------------------------------------------------
# First-party file discovery
# --------------------------------------------------------------------------


def _first_party_files(prog: Path) -> list[Path]:
    """app.py + every .py inside a first-party package dir; scaffolding excluded."""
    out: list[Path] = []
    for p in sorted(prog.rglob("*.py")):
        if "__pycache__" in p.parts or p.name in _SKIP_FILES:
            continue
        out.append(p)
    return out


def _wrapper_packages(prog: Path) -> list[Path]:
    return [d for d in sorted(prog.iterdir())
            if d.is_dir() and (d / "__init__.py").exists() and d.name != "__pycache__"]


def _first_party_top_modules(prog: Path) -> set[str]:
    """Top-level module names that resolve to first-party code in this program."""
    mods = set()
    if (prog / "app.py").exists():
        mods.add("app")
    for d in _wrapper_packages(prog):
        mods.add(d.name)
    # single-file first-party modules at the top level
    for p in prog.glob("*.py"):
        if p.name not in _SKIP_FILES:
            mods.add(p.stem)
    return mods


# --------------------------------------------------------------------------
# Simple counts (robust, stdlib ast)
# --------------------------------------------------------------------------


def _parse(f: Path) -> ast.Module | None:
    try:
        return ast.parse(f.read_text(errors="replace"))
    except Exception:  # noqa: BLE001
        return None


def _imports_and_ast_size(files: list[Path]) -> tuple[int, int, int]:
    imports = nodes = parsed = 0
    for f in files:
        tree = _parse(f)
        if tree is None:
            continue
        parsed += 1
        for n in ast.walk(tree):
            nodes += 1
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                imports += 1
    return imports, nodes, parsed


# --------------------------------------------------------------------------
# Dependency closure (lockfile package count)
# --------------------------------------------------------------------------


def _dep_closure(prog: Path) -> tuple[int, str]:
    # A pinned lockfile is the real resolved closure; requirements.txt is the
    # declared set; pyproject.toml is the fallback for a library repo that ships
    # neither (its `project.dependencies` are DECLARED, not a resolved closure --
    # dep_source records which, so the comparison stays honest).
    for name in ("requirements.lock", "requirements.txt"):
        f = prog / name
        if f.exists():
            n = 0
            for ln in f.read_text().splitlines():
                ln = ln.strip()
                if not ln or ln.startswith("#") or ln.startswith("-"):
                    continue
                n += 1
            return n, name
    pp = prog / "pyproject.toml"
    if pp.exists():
        try:
            import tomllib
            data = tomllib.loads(pp.read_text())
            proj = data.get("project", {})
            deps = list(proj.get("dependencies", []) or [])
            for extra in (proj.get("optional-dependencies", {}) or {}).values():
                deps += list(extra or [])
            return len(deps), "pyproject(declared)"
        except Exception:  # noqa: BLE001
            pass
    return 0, "(none)"


# --------------------------------------------------------------------------
# Call depth to a third-party call, from the REAL code (cross-file, stdlib ast)
# --------------------------------------------------------------------------


def _target_module(prog: Path) -> str | None:
    """Top import module of the CVE'd sink (e.g. yaml, jwt, banks, monai).

    This is `cve.location.module` -- the *import* name, which differs from the
    pip package (pyyaml->yaml, pyjwt->jwt). Read from seed.json for a synthetic
    program, or from the matching seed file for a real app dir. Returning None
    makes call_depth decline rather than aim at the wrong (framework) call.
    """
    sj = prog / "seed.json"
    if sj.exists():
        try:
            m = json.loads(sj.read_text())["cve"]["location"]["module"]
            return (m or "").split(".")[0] or None
        except Exception:  # noqa: BLE001
            pass
    base = prog.name.replace("-", "_")
    if SEEDS_DIR is None:
        return None
    for cand in (f"{base}_transitive.yaml", f"{base}.yaml"):
        sp = SEEDS_DIR / cand
        if sp.exists():
            try:
                import yaml
                y = yaml.safe_load(sp.read_text())
                m = y["cve"]["location"]["module"]
                return (m or "").split(".")[0] or None
            except Exception:  # noqa: BLE001
                pass
    return None


def _call_depth(prog: Path, files: list[Path], fp_mods: set[str],
                target_top: str | None) -> int | None:
    """Shortest first-party call chain from an app entry to a call into the CVE'd
    library module `target_top` (NOT any third party -- a real app calls its web
    framework in app.py, which would short-circuit depth to 1).

    Build a first-party call graph: each first-party function -> the first-party
    functions it calls, plus a flag for whether it directly calls into
    `target_top`. BFS from the app entries; depth = number of first-party
    functions on the shortest path whose last node calls the library. Returns
    None if target unknown or unreachable (measurement declines, not guesses).
    """
    if not target_top:
        return None
    # name -> top-level module it was imported from (for attribute calls like m.f)
    # and set of names bound by `from mod import name`.
    funcs: dict[str, dict] = {}          # "module.qualname" -> {calls:set, ext:bool}
    entry_funcs: list[str] = []

    for f in files:
        tree = _parse(f)
        if tree is None:
            continue
        module = "app" if f.name == "app.py" else f.stem
        # import bindings in this file that resolve to the TARGET library
        target_aliases: set[str] = set()  # local names bound to the target module
        from_target: set[str] = set()     # names imported `from target... import x`
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name.split(".")[0] == target_top:
                        target_aliases.add(a.asname or a.name.split(".")[0])
            elif isinstance(n, ast.ImportFrom):
                if (n.module or "").split(".")[0] == target_top:
                    for a in n.names:
                        from_target.add(a.asname or a.name)

        # walk each function def, record first-party calls + a call-into-target flag
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            qual = f"{module}.{node.name}"
            rec = funcs.setdefault(qual, {"calls": set(), "ext": False})
            is_entry = (module == "app")
            for c in ast.walk(node):
                if not isinstance(c, ast.Call):
                    continue
                fn = c.func
                if isinstance(fn, ast.Attribute):
                    root = fn.value
                    # target.method(...) or alias.method(...) into the library
                    if isinstance(root, ast.Name) and root.id in target_aliases:
                        rec["ext"] = True
                    # first-party wrapper call like pkg.func(...)
                    if isinstance(root, ast.Name) and root.id in fp_mods:
                        rec["calls"].add(root.id)          # module-level target
                    rec["calls"].add(fn.attr)              # method/func name target
                elif isinstance(fn, ast.Name):
                    if fn.id in from_target:
                        rec["ext"] = True
                    rec["calls"].add(fn.id)                 # first-party func name target
            if is_entry:
                entry_funcs.append(qual)

    if not funcs:
        return None

    # name-target index: a called simple-name -> the qualified funcs it could hit
    by_name: dict[str, list[str]] = {}
    for qual in funcs:
        by_name.setdefault(qual.split(".")[-1], []).append(qual)
        by_name.setdefault(qual.split(".")[0], []).append(qual)  # module-level ref

    # BFS from entries; depth = # first-party funcs on the path ending in an ext call
    from collections import deque
    start = entry_funcs or list(funcs)
    seen = set(start)
    dq = deque((q, 1) for q in start)
    while dq:
        qual, depth = dq.popleft()
        rec = funcs.get(qual)
        if rec is None:
            continue
        if rec["ext"]:
            return depth
        for tgt_name in rec["calls"]:
            for nxt in by_name.get(tgt_name, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    dq.append((nxt, depth + 1))
    return None


# --------------------------------------------------------------------------
# One program -> metrics
# --------------------------------------------------------------------------


def measure(prog: Path) -> dict:
    files = _first_party_files(prog)
    fp_mods = _first_party_top_modules(prog)
    imports, ast_nodes, _ = _imports_and_ast_size(files)
    wrappers = len(_wrapper_packages(prog))
    dep_n, dep_src = _dep_closure(prog)
    target = _target_module(prog)
    depth = _call_depth(prog, files, fp_mods, target)

    # direct/transitive: prefer the seed flag if present, else infer from wrappers
    transitive = wrappers > 0
    seed_json = prog / "seed.json"
    seed_id = prog.name
    if seed_json.exists():
        try:
            seed = json.loads(seed_json.read_text())
            transitive = bool(seed.get("cve", {}).get("location", {}).get("transitive")) or transitive
            seed_id = seed.get("seed_id", seed_id)
        except Exception:  # noqa: BLE001
            pass

    try:
        prog_label = str(prog.resolve().relative_to(REPO_ROOT))
    except ValueError:
        prog_label = str(prog)
    return {
        "program": prog_label,
        "seed_id": seed_id,
        "files": len(files),
        "imports": imports,
        "ast_nodes": ast_nodes,
        "wrappers": wrappers,
        "transitive": transitive,
        "call_depth": depth,
        "dep_closure": dep_n,
        "dep_source": dep_src,
    }


# --------------------------------------------------------------------------
# Cohort collection
# --------------------------------------------------------------------------


def synthetic_programs(dataset: Path, workdir: Path) -> list[tuple[Path, str]]:
    """One representative program per seed -- its synth program -- as
    (assembled program dir, dataset-relative label). Each is assembled into
    `workdir` (progstore.assemble_context) so it carries what a real app dir
    does: the code, the dependency manifest and seed.json."""
    from vexds.store import progstore
    out = []
    for seed_dir in sorted(p for p in dataset.iterdir() if (p / progstore.SEED_FILE).is_file()):
        synth = seed_dir / progstore.lineage_name("synth")
        if not progstore.code_dir(synth).is_dir():
            continue
        try:
            ctx = progstore.assemble_context(synth, workdir / seed_dir.name,
                                             expect_affected=True, justification=None)
        except progstore.PreReworkProgramError as exc:
            raise SystemExit(str(exc))      # built before the rework: a clear refusal, no traceback
        out.append((ctx, f"{dataset.name}/{seed_dir.name}/{synth.name}"))
    return out


# The REAL-world consumer cohort = the RQ4 apps, whose source dirs are named by
# each app:-mode seed's `app.source`. RQ4a is three real third-party repos
# (fastmcp-openapi, kubectl-mcp, docling-eval) under apps/rq4/ -- which is
# GITIGNORED ("RQ4 feasibility research"), so it is only present on a machine
# that has staged those repos. RQ4b is the llama-index->banks case (apps/llamaindex).
# We resolve the dirs from the seeds so the cohort stays honest: a real consumer
# is one an app: seed points at, not a hand-authored apps/transitive fixture.
_RQ4A_SEEDS = [
    "fastmcp_openapi_cve_2026_32871",
    "kubectl_mcp_cve_2025_65719",
    "docling_eval_cve_2026_24009",
]


def _seed_app_source(seed_stem: str) -> Path | None:
    if SEEDS_DIR is None:
        return None
    sp = SEEDS_DIR / f"{seed_stem}.yaml"
    if not sp.exists():
        return None
    try:
        import yaml
        y = yaml.safe_load(sp.read_text())
        src = (y.get("app") or {}).get("source")
        return (REPO_ROOT / src) if src else None
    except Exception:  # noqa: BLE001
        return None


def real_programs() -> tuple[list[Path], list[str]]:
    """(present real-consumer dirs, names of missing ones).

    Returns the RQ4 real apps that are actually on disk, plus a list of the ones
    the seeds reference but that are absent (so the report is honest about the
    gitignored apps/rq4 repos rather than silently using a smaller cohort).
    """
    present, missing = [], []
    for stem in _RQ4A_SEEDS:
        d = _seed_app_source(stem)
        if d and (d / "app.py").exists():
            present.append(d)
        else:
            missing.append(f"{stem} -> {d if d else '(no app.source)'}")
    # RQ4b: llama-index -> banks (dependency-transitive). The v3 checkout kept it
    # in-repo; v4 ships no apps, so it is reported missing unless restored there.
    li = REPO_ROOT / "apps" / "llamaindex"
    if (li / "app.py").exists():
        present.append(li)
    else:
        missing.append(f"llamaindex -> {li}")
    return present, missing


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

_METRICS = ["files", "imports", "ast_nodes", "wrappers", "call_depth", "dep_closure"]


def _median(rows: list[dict], key: str):
    vals = [r[key] for r in rows if r[key] is not None]
    return statistics.median(vals) if vals else None


def _fmt(v) -> str:
    """Whole medians as ints (2, not 2.0); halves kept (2.5); None as '-'."""
    if v is None:
        return "-"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def summarize(synth: list[dict], real: list[dict]) -> str:
    lines = [
        f"Realism analysis — synthetic (n={len(synth)}) vs real consumer (n={len(real)})",
        "",
        f"{'metric':<14}{'synthetic (median)':>20}{'real (median)':>18}",
        "-" * 52,
    ]
    for m in _METRICS:
        s, r = _median(synth, m), _median(real, m)
        lines.append(f"{m:<14}{_fmt(s):>20}{_fmt(r):>18}")
    # coverage note for call_depth (where measurement may decline)
    s_cov = sum(1 for r in synth if r["call_depth"] is not None)
    r_cov = sum(1 for r in real if r["call_depth"] is not None)
    lines += [
        "-" * 52,
        f"call_depth measured on {s_cov}/{len(synth)} synthetic, {r_cov}/{len(real)} real",
        "(dep_closure is the headline: synthetic pins ~1 lib; a real app pulls its "
        "whole resolved lockfile)",
    ]
    return "\n".join(lines) + "\n"


def to_csv(rows: list[dict], cohort: str) -> str:
    cols = ["cohort", "seed_id", "program"] + _METRICS + ["transitive", "dep_source"]
    out = [",".join(cols)] if cohort == "__header__" else []
    for r in rows:
        out.append(",".join(str(r.get(c, cohort if c == "cohort" else "")) for c in cols))
    return "\n".join(out)


def to_latex(synth: list[dict], real: list[dict]) -> str:
    rows = []
    for m in _METRICS:
        s, r = _median(synth, m), _median(real, m)
        rows.append(f"\\texttt{{{m.replace('_', chr(92)+'_')}}} & {_fmt(s)} & {_fmt(r)} \\\\")
    return "\n".join([
        r"% Auto-generated by `vexds report realism`",
        r"\begin{table}[t]\centering\small",
        r"\caption{Realism analysis: median structural metrics, synthetic vs.\ "
        r"real-consumer programs. The cohorts match on code shape; dependency "
        r"closure is where real apps are genuinely larger (we pin one library).}",
        r"\label{tab:realism}",
        r"\begin{tabular}{@{}lrr@{}}\toprule",
        r"metric & synthetic & real consumer \\\midrule",
        *rows,
        r"\bottomrule\end{tabular}\end{table}",
    ]) + "\n"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path,
                    required=True,
                    help="synthetic materialized dataset")
    ap.add_argument("--latex", action="store_true")
    ap.add_argument("--out", type=Path, default=None, help="dir for CSV + tex artifacts")
    ap.add_argument("--real-dir", type=Path, default=None,
                    help="measure each immediate sub-dir as a real program (e.g. "
                         "realism_repos/ of cloned real repos), instead of the "
                         "seed-driven RQ4 apps")
    ap.add_argument("--seeds-dir", type=Path, default=None,
                    help="seed .yaml directory the seed-driven RQ4 apps and "
                         "real-dir target modules are resolved from "
                         "(default: $VEXDS_SEEDS_DIR)")
    args = ap.parse_args(argv)
    global SEEDS_DIR
    if args.seeds_dir is not None:
        SEEDS_DIR = args.seeds_dir

    with tempfile.TemporaryDirectory(prefix="vexds-realism-") as td:
        synth = []
        for ctx, label in synthetic_programs(args.dataset, Path(td)):
            row = measure(ctx)
            row["program"] = label
            synth.append(row)
    if args.real_dir:
        real_dirs = [d for d in sorted(args.real_dir.iterdir())
                     if d.is_dir() and any(d.rglob("*.py"))]
        missing = []
    else:
        real_dirs, missing = real_programs()
    real = [measure(p) for p in real_dirs]

    if missing:
        print("NOTE: real-consumer apps not on disk (the framework ships none; "
              "pass --real-dir, or --seeds-dir for the seed-driven RQ4 apps); "
              "measured only the real apps present:")
        for m in missing:
            print(f"  missing: {m}")
        print()
    print(summarize(synth, real))
    if args.latex:
        print(to_latex(synth, real))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        csv = to_csv([], "__header__")
        csv += "\n" + to_csv(synth, "synthetic")
        csv += "\n" + to_csv(real, "real")
        (args.out / "realism_per_program.csv").write_text(csv + "\n")
        (args.out / "realism_table.tex").write_text(to_latex(synth, real))
        print(f"wrote {args.out}/realism_per_program.csv + realism_table.tex")


if __name__ == "__main__":
    main()
