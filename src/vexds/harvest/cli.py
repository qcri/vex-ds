"""`vexds seed harvest` and `vexds seed validate`."""

from __future__ import annotations

import argparse
import json
import re
import shutil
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
    ap.add_argument("--check-kind", action="store_true",
                    help="drop c.api candidates that cannot be an entry point, by what they are in the "
                         "affected release's wheel: exceptions, stdlib/typing re-exports, Protocol stubs, "
                         "no-op bodies, inert classes, names the release lacks (harvest/kind.py; no Docker; "
                         "implied by --judge)")
    ap.add_argument("--judge", action="store_true",
                    help="re-rank c.api candidates with the LLM judge ($VEXDS_RECON_MODEL; implies --resolve)")
    ap.add_argument("--safe-alt", action="store_true",
                    help="ask the same LLM what to call instead of the vulnerable API, from the seed's own fix "
                         "diff (commit, PR, OSV range or PyPI release diff); with --resolve its callables are "
                         "checked against the installed package")
    ap.add_argument("--recipe", action="store_true",
                    help="have the same LLM write the sink's exact call form from the library's source, and "
                         "keep it (synth sink_recipe) only once running it in the Docker sandbox reached the "
                         "sink (#54); implies --resolve")
    ap.add_argument("--transitive", action="store_true",
                    help="v2: also write each seed's transitive setting, <seed_id>-transitive/ "
                         "(`vexds seed transitive`); its wrapper is named by the build (#37)")
    ap.add_argument("--root-cause", action="store_true",
                    help="v2: run the root-cause judge on the fix diff (harvest/rootcause.py) and write "
                         "sink.vulnerable_functions and library.upstream_fix, unverified (chain redesign "
                         "step 2); before --transitive, so the transitive copy carries them")
    ap.add_argument("--chain", action="store_true",
                    help="v2: after --root-cause, run sink-find and the strict static check "
                         "(harvest/chainstep.py, rule static) and keep a seed in v2/ only when the release's "
                         "code has its chain public entry -> root cause -> harmful call; the others go to "
                         "v2-unverified/ with chain.json saying why")
    ap.add_argument("--chain-rounds", type=int, default=None, help="sink-find rounds for --chain")
    a = ap.parse_args(argv)
    if a.transitive and a.format == "legacy":
        ap.error("--transitive writes v2 seeds: use --format v2 or both")
    if a.chain and not a.root_cause:
        ap.error("--chain checks the chain through sink.vulnerable_functions: "
                 "add --root-cause")

    ids = list(a.ids)
    if a.from_file:
        ids += [ln.split("#")[0].strip() for ln in a.from_file.read_text().splitlines()]
    ids = [i for i in dict.fromkeys(ids) if i]
    if not ids:
        ap.error("give at least one id, or --from-file")

    if a.resolve or a.judge or a.recipe:
        from .resolve import SandboxUnavailable, require_docker
        try:
            require_docker()
        except SandboxUnavailable as e:
            ap.error(str(e))

    rows = []
    for vid in ids:
        try:
            h = harvest(vid, use_cache=not a.no_cache, resolve=a.resolve, judge=a.judge,
                        check_kind=a.check_kind,
                        safe_alt=a.safe_alt, recipe=a.recipe)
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
            if a.root_cause and res.get("valid"):
                from . import rootcause
                try:
                    row["root_cause"] = rootcause.apply_to_seed(path)
                except Exception as e:  # noqa: BLE001 -- the seed stays as emitted
                    row["root_cause"] = {"applied": False, "why": f"{type(e).__name__}: {e}"}
                if row["root_cause"].get("applied"):
                    res = emit_v2.check(path)
            if a.chain:
                path, res, row["chain"] = _chain(path, a.out, a.chain_rounds, res, row.get("root_cause"))
            row["v2"] = {"path": str(path), **res}
            if a.transitive and not row.get("chain", {}).get("verified", True):
                row["v2_transitive"] = {"skipped": "the chain is not verified"}
            elif a.transitive:
                from .transitive import make_transitive
                try:
                    row["v2_transitive"] = {"path": str(make_transitive(path, path.parent))}
                except (ValueError, FileNotFoundError) as e:
                    row["v2_transitive"] = {"error": str(e)}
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


def _chain(path: Path, out: Path, rounds: int | None, res: dict,
           root_cause: dict | None) -> tuple[Path, dict, dict]:
    """--chain on one written seed: (its path, its check, the verdict). A seed whose chain is
    not verified (or that has no valid seed or root cause to check it against) moves to
    <out>/v2-unverified/ with chain.json."""
    from . import chainstep
    if not res.get("valid"):
        c = {"seed": path.name, "verified": False, "why": "the seed does not validate"}
    elif not (root_cause or {}).get("applied"):
        c = {"seed": path.name, "verified": False,
             "why": f"no root cause to check the chain against ({(root_cause or {}).get('why')})"}
    else:
        try:
            c = chainstep.run(path, out / chainstep.CHAIN_DIR, rounds, rule="static").to_dict()
        except Exception as e:  # noqa: BLE001 -- the step failing is a not-verified chain
            c = {"seed": path.name, "verified": False, "why": f"the chain step failed: {type(e).__name__}: {e}"}
    if not c["verified"]:
        dst = out / chainstep.UNVERIFIED_DIR / path.name
        if dst.exists():
            shutil.rmtree(dst)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), dst)
        (dst / "chain.json").write_text(json.dumps(c, indent=1))
        path = dst
    return path, emit_v2.check(path), c


def validate_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed validate",
        description="Validate seeds: a *.yaml file (or a directory of them) against the current "
                    "Seed model, and a v2 seed directory (or a directory of them) against schema v2.")
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--buildable", action="store_true",
                    help="v2: count seeds that are valid but not buildable as failures")
    a = ap.parse_args(argv)

    from ..spec.models import Seed, seed_paths
    bad = total = 0
    for p in a.paths:
        if not p.exists():
            bad += 1
            total += 1
            print(f"NOT FOUND          {p}")
            continue
        # one v2 seed, one legacy file, or a folder of either or both (seed_paths, #81 review)
        found = [p] if p.is_file() or (p / "seed.yaml").exists() else seed_paths(p)
        v2 = [s for s in found if s.is_dir()]
        legacy = [s for s in found if s.is_file()]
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


def _seed_sink(path: Path) -> dict:
    """purl, version, c.api, reach function and advisory id of a seed: a legacy
    seed YAML file or a v2 seed directory, read as plain YAML (a draft that does
    not validate yet can still get a recipe). ValueError names a missing field."""
    try:
        return _read_sink(path)
    except KeyError as e:
        raise ValueError(f"{path}: the seed has no {e.args[0]!r} field where the sink is read from") from None
    except (OSError, AttributeError, TypeError, yaml.YAMLError) as e:
        raise ValueError(f"{path}: not a readable seed ({type(e).__name__}: {e})"[:300]) from None


def _read_sink(path: Path) -> dict:
    if path.is_dir():
        seed = yaml.safe_load((path / "seed.yaml").read_text()) or {}
        ver = yaml.safe_load((path / "verification.yaml").read_text()) or {}
        return {"purl": seed["library"]["purl"], "version": str(seed["library"]["affected_version"]),
                "fq_call": seed["sink"]["fq_call"], "advisory_id": seed["advisory"]["id"],
                "reach_function": (ver.get("v_dyn") or {}).get("library_reach_function"),
                "extra_reqs": list(seed["library"].get("extra_reqs") or [])}
    d = yaml.safe_load(path.read_text()) or {}
    return {"purl": d["library"]["purl"], "version": str(d["library"]["version"]),
            "fq_call": d["cve"]["location"]["fq_call"], "advisory_id": d["cve"]["id"],
            "reach_function": ((d.get("verification") or {}).get("v_dyn") or {}).get("library_reach_function"),
            "extra_reqs": list(d["library"].get("extra_reqs") or [])}


def recipe_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed recipe",
        description="Write a verified sink_recipe for an existing seed (#54): the LLM writes the sink's "
                    "call form from the library's source, and it is kept only once running it in the "
                    "Docker sandbox reached the sink. Prints the recipe and the YAML to paste into the "
                    "seed (synth.yaml for v2, the synth block for the current format); the seed file "
                    "itself is not rewritten.")
    ap.add_argument("seed", type=Path, help="a seed YAML file (current format) or a v2 seed directory")
    ap.add_argument("--out", type=Path, help="also write the full result as JSON")
    ap.add_argument("--no-cache", action="store_true", help="rerun the probes and ask the model again")
    ap.add_argument("--retries", type=int, default=2, help="corrected attempts after a failed run (default 2)")
    ap.add_argument("--reach", help="the function the check must see run, instead of the seed's "
                                    "library_reach_function: a library function by name, or module.function "
                                    "outside it (pickle.loads) when the seed's reach is the sink itself")
    a = ap.parse_args(argv)
    if a.retries < 0:
        ap.error("--retries must be 0 or more")
    from . import judge
    from . import resolve as R
    from .recipe import make_recipe
    from .sources import aggregate
    try:
        R.require_docker()
    except R.SandboxUnavailable as e:
        ap.error(str(e))
    try:
        s = _seed_sink(a.seed)
    except ValueError as e:
        ap.error(str(e))
    if a.reach:
        s["reach_function"] = a.reach
    try:
        advisory = judge.dedup_advisory(aggregate(s["advisory_id"], use_cache=not a.no_cache).descriptions)
    except Exception as e:  # noqa: BLE001 -- the advisory is context, not required
        print(f"[recipe] advisory text not available ({e}); continuing without it", file=sys.stderr)
        advisory = None
    R.BYPASS_CACHE = a.no_cache
    R.EXTRA_REQS = tuple(s["extra_reqs"])
    try:
        rc = make_recipe(purl=s["purl"], version=s["version"], fq_call=s["fq_call"],
                         reach_function=s["reach_function"], advisory=advisory,
                         use_cache=not a.no_cache, retries=a.retries)
    finally:
        R.BYPASS_CACHE = False
        R.EXTRA_REQS = ()
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps({"seed": str(a.seed), **s, **rc}, indent=1))
    if not rc["verified"]:
        print(f"[recipe] {a.seed}: NOT verified: {rc.get('error')}", file=sys.stderr)
        return 1
    prov = {"by": "llm", "model": rc["model"], "prompt_sha": rc["prompt_sha"], "verified": True}
    print(f"# {a.seed}: {rc['checked']}")
    # Lines to paste into the seed's existing blocks, not new top-level keys (#56 review).
    dump = lambda d, indent: "".join(" " * indent + ln + "\n" for ln in
                                     yaml.safe_dump(d, sort_keys=False, width=100).splitlines())
    if a.seed.is_dir():
        print("# synth.yaml, at the top level:")
        print(dump({"sink_recipe": rc["recipe"] + "\n"}, 0), end="")
        print("# synth.yaml, inside the existing provenance: block:")
        print(dump({"sink_recipe": {**prov, "source": f"prompt {rc['prompt_id']} v{rc['prompt_version']}; "
                                                     f"{rc['checked']}"}}, 2), end="")
    else:
        print("# the seed's existing synth: block:")
        print(dump({"sink_recipe": rc["recipe"] + "\n", "sink_recipe_provenance": prov}, 2), end="")
    return 0



def _advisory_ids(path: Path) -> list[str]:
    """The seed's advisory id, then a GHSA id named in its advisory URI (a seed's CVE id
    may be one no source lists yet, while its GHSA is)."""
    if path.is_dir():
        adv = (yaml.safe_load((path / "seed.yaml").read_text()) or {})["advisory"]
        ids, uri = [adv["id"]], adv.get("uri") or ""
    else:
        cve = (yaml.safe_load(path.read_text()) or {})["cve"]
        ids, uri = [cve["id"]], cve.get("advisory_uri") or ""
    m = re.search(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", uri)
    if m and m.group(0) not in ids:
        ids.append(m.group(0))
    return ids


def advisory_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed advisory",
        description="Print the advisory text of an existing seed (the advisories' descriptions from "
                    "OSV, GHSA, NVD and Gemnasium, deduplicated as harvest does) and the YAML to paste "
                    "into the seed; the seed file itself is not rewritten. The PoC prompt shows it "
                    "(wiki/decisions/2026-11-03-poc-context.md).")
    ap.add_argument("seed", type=Path, help="a seed YAML file (current format) or a v2 seed directory")
    ap.add_argument("--id", dest="ids", action="append",
                    help="the advisory id to read instead of the seed's own (repeatable; first found wins)")
    ap.add_argument("--no-cache", action="store_true", help="fetch the advisories again")
    a = ap.parse_args(argv)
    from . import judge
    from .sources import aggregate
    try:
        ids = a.ids or _advisory_ids(a.seed)
    except (OSError, KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        ap.error(f"{a.seed}: not a readable seed ({type(e).__name__}: {e})"[:300])
    text, used, errors = "", None, []
    for vid in ids:
        try:
            m = aggregate(vid, use_cache=not a.no_cache)
        except Exception as e:  # noqa: BLE001 -- try the next id
            errors.append(f"{vid}: {type(e).__name__}: {e}"[:200])
            continue
        text = judge.dedup_advisory(m.descriptions).strip()
        if text:
            used = (vid, ", ".join(m.sources) or "no source")
            break
        errors.append(f"{vid}: no description in {', '.join(m.sources) or 'any source'}")
    if not text:
        print(f"[advisory] {a.seed}: no advisory text ({'; '.join(errors)})", file=sys.stderr)
        return 1
    text = "\n".join(ln.rstrip() for ln in text.splitlines())   # a `|` block keeps no trailing blanks

    class _Block(yaml.SafeDumper):
        pass
    _Block.add_representer(str, lambda d, v: d.represent_scalar(
        "tag:yaml.org,2002:str", v, style="|" if "\n" in v else None))
    dump = lambda d, indent: "".join((" " * indent + ln if ln else "") + "\n" for ln in yaml.dump(
        d, Dumper=_Block, sort_keys=False, width=100, allow_unicode=True).splitlines())
    print(f"# {a.seed}: {len(text)} characters from {used[0]} ({used[1]})")
    if a.seed.is_dir():
        print("# seed.yaml, inside the existing advisory: block:")
        print(dump({"description": text + "\n"}, 2), end="")
        print("# seed.yaml, inside the existing provenance: block:")
        print(dump({"advisory.description": {
            "by": "auto", "source": f"the advisories' descriptions, deduplicated; {used[0]} from {used[1]}"}}, 2),
              end="")
    else:
        print("# the seed's existing cve: block:")
        print(dump({"advisory_text": text + "\n"}, 2), end="")
    return 0
