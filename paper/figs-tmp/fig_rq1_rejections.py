"""fig:rq1-rejections: why candidates were rejected on the synthetic part, per rejection type (replaces Table
synth-failures).

D_rej holds every rejected candidate of every stage with a rejection type (paper decision 2026-11-26):
a SYNTH attempt rejected, a mutant rejected by V, a variant rejected by V (label not kept), and a variant
refused as a faulty rewrite (reversal check fails, or the program does not start).

Inputs:
  --stores   the store layout of the build (<part>/<seed>/{D,D_obf,D_rej}/...), read only. Every count of the
             figure comes from it: SYNTH attempts = D_rej/synth.attempt-* (rejected) + D/synth (admitted); MUT =
             D/mut-* + D_rej/mut-*; OBF = D_obf/* + D_rej/*.obf-* (rejected) + refused rewrites. The type of a
             D_rej entry is its rejection.json `rej_kind` when present (PR #169), else the folder name; a refused
             rewrite of a build made before #169 is under <seed>/refused/ (cause from its reason.json).
             The cause of a rejected SYNTH attempt is the first failed check of its stored verdict.json (the rule
             of `vexds report paper` rejection_cause, plus V_stat); if the stored verdict gives none, the cause of
             the earlier build's attempt it was copied from (origin.json -> copied_from) is kept, and listed.
  --numbers  numbers.json of `vexds report paper` (`seeds` rows): rejecting role of each rejected mutant
             (<row run>/<seed_id>/D_rej/mut-<id>/sample.json, provenance.disagreement), and the check lines.
  --db       (optional) the merged vexds.db: programs.store/step of the synthetic seeds, checked against the stores
             (the counts `vexds report rq1` makes from the DB).
  --check-table tables/synth-failures.tex (optional): the earlier builds' SYNTH counts, compared with the attempts
             of the stores that were copied from those builds.

python3 fig_rq1_rejections.py --stores STORES --numbers NUMBERS.json --out Figures/eval-rq1-rejections.tex \
    [--db all/vexds.db] [--notes notes/rq1-rejections.md] [--check-table tables/synth-failures.tex]

--part realworld (2026-11-26, for RQ2; default --part synthetic is unchanged): fig:rq2-rejections, the same chart
for the real-world seeds (numbers.json kinds realworld-direct/realworld-transitive).
  --stores   the build's store root: parts realworld-direct, realworld-transitive, realworld-p150 under it, plus every
             --add-part DIR (a further part dir holding seed dirs, e.g. the featurebyte direct build's
             stores/realworld-direct); only the dirs of the numbers.json real-world seeds are read. MUT and OBF counts
             come from them (D_rej rej_kind); a rejected mutant's rejecting roles from its sample.json
             provenance.disagreement, without V_stat (advisory on a real-world app, it never rejects).
  --numbers  numbers.json of the RQ2 `vexds report paper` run: every SYNTH count and cause (`seeds` rows:
             pocs, failed_attempts, rejection_causes), since the rejected attempts of a reused seed are not in the
             stores; they come from the build that produced the admitted PoC (report paper --synth-from).
  --check-table tables/synth-failures.tex: its Real direct / Real trans. columns, compared cause by cause.
  --check-percve tables/per-cve-realworld.tex: MUT and OBF counts.
  App A-D: notes name the seeds by their numbers.json `alias` (the figure names no app).
"""
import argparse
import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import figlib as fl  # noqa: E402

KINDS = ["synthetic-direct", "synthetic-transitive"]
# Store parts of the synthetic part of the build (transitive10 is synthetic, transitive).
PARTS = ["synthetic-direct", "synthetic-transitive", "transitive10"]
# The checks of `vexds report paper` (CAUSES in evaluate/metrics/paper.py), plus V_stat (Table blame, row 2),
# grouped by the program blamed as Table blame and build/run.py blame() blame it: the effect appearing without the
# code of L (library_reach, row 7) is the consumer's (on a real-world app, the app's), not the PoC's as report
# paper's CAUSES says (Jawed, 2026-11-26: follow the table).
GROUPS = [("consumer", [("v_spec", r"$V_{\text{spec}}$ refused the consumer"),
                        ("v_stat", r"$V_{\text{stat}}$ finds no path in the consumer"),
                        ("benign_handled", "consumer fails on a harmless input"),
                        ("library_reach", r"effect appears without the code of $L$")]),
          ("PoC", [("poc_client", "PoC causes the effect itself, not through the consumer"),
                   ("fs_region", "no effect observed")]),
          ("seed", [("fixed_no_effect", "effect also on the fixed release")])]
# Row text of a check in report paper's tables/synth-failures.tex where it differs from GROUPS (the --check-table
# checks match either).
REPORT_TEXT = {"library_reach": "PoC does not reach the library"}
# Order in which the first failed check is taken: build/run.py blame() and Table blame (poc_client row 4,
# benign_handled 6, library_reach 7, fs_region 8), after the seed's own check; V_stat after V_spec. Report paper's
# CAUSES takes benign_handled before poc_client; no stored verdict of either part fails both, so the counts agree.
DYN_ORDER = ["fixed_no_effect", "poc_client", "benign_handled", "library_reach", "fs_region"]
_PROBE = re.compile(r"(\w+)=(False|\?)\((decides_\w+)\)")
# Causes of a refused rewrite (rej_cause of PR #169).
REFUSED = [("reversal_failed", "refused: fails the reversal check"),
           ("not_runnable", "refused: does not start")]
FORM_DIR = {"CNP": "component_not_present", "VCNP": "vulnerable_code_not_present",
            "VCNIEP": "vulnerable_code_not_in_execute_path",
            "VCCA": "vulnerable_code_cannot_be_controlled_by_adversary"}
ROLE_TEX = {"V_dyn": r"$V_{\text{dyn}}$", "V_stat": r"$V_{\text{stat}}$", "V_spec": r"$V_{\text{spec}}$"}
# --part realworld: kinds of the numbers.json rows, and store parts under --stores.
RW_KINDS = ["realworld-direct", "realworld-transitive"]
RW_PARTS = ["realworld-direct", "realworld-transitive", "realworld-p150"]
JUST_FORM = {v: k for k, v in FORM_DIR.items()}


def groups(part: str) -> list:
    """GROUPS of a part. Real world: the app is given, so "app" (as report paper and Table per-cve-realworld say)
    instead of "consumer", and no V_stat row: on a real-world app V_stat is advisory and never rejects."""
    if part == "synthetic":
        return GROUPS
    return [(b.replace("consumer", "app"), [(c, t.replace("consumer", "app")) for c, t in cs if c != "v_stat"])
            for b, cs in GROUPS]


def anonymize(text: str, rows: list[dict]) -> str:
    """Seed ids of the anonymized apps replaced by their alias (App A-D), as numbers.json gives it."""
    for r in rows:
        if r.get("alias"):
            text = text.replace(r["seed_id"], r["alias"])
    return text


def rw_store_mutants(part_dirs: list[Path], only: set[str]) -> list[tuple[str, str, str, list[str]]]:
    """(seed_id, form, rejecting roles without V_stat, all roles) of every rejected mutant in the real-world stores."""
    out = []
    for pdir in part_dirs:
        for seed in sorted(p for p in pdir.iterdir() if p.is_dir() and p.name in only):
            Drej = seed / "D_rej"
            for e in sorted(Drej.iterdir()) if Drej.is_dir() else []:
                if rej_kind(e)[0] != "mut_rejected":
                    continue
                prov = json.loads((e / "sample.json").read_text())["provenance"]
                every = prov.get("disagreement") or ["?"]
                gating = [r for r in every if r != "V_stat"] or ["?"]
                out.append((seed.name, JUST_FORM.get(prov["mutation"]["target_justification"], "?"), "+".join(gating), every))
    return out


def verdict_cause(vj: Path) -> str | None:
    """First failed check of a rejected attempt's verdict.json (report paper's rejection_cause, plus V_stat);
    None when the file is missing or names no failed check."""
    try:
        v = json.loads(vj.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    vd = v.get("verdict") or {}
    if vd.get("v_spec_ok") is False:
        return "v_spec"
    if vd.get("v_stat_ok") is False:
        return "v_stat"
    ev = vd.get("evidence") or {}
    if isinstance(ev, str):
        ev = json.loads(ev)
    failed = {m.group(1) for m in _PROBE.finditer((ev.get("v_dyn") or {}).get("detail", "")) if m.group(2) == "False"}
    return next((c for c in DYN_ORDER if c in failed), None)


def rej_kind(entry: Path) -> tuple[str, str | None]:
    """(rej_kind, rej_cause) of a D_rej entry: rejection.json when present (PR #169), else the folder name."""
    rj = entry / "rejection.json"
    if rj.is_file():
        r = json.loads(rj.read_text())
        return r["rej_kind"], r.get("rej_cause")
    if entry.name.startswith("synth.attempt-"):
        return "synth_rejected", None
    if ".obf-" in entry.name:
        return "obf_rejected", None
    if entry.name.startswith("mut-"):
        return "mut_rejected", None
    return "other", None


def legacy_refused_cause(entry: Path) -> str:
    """Cause of a refused rewrite stored under <seed>/refused/ (builds made before PR #169)."""
    try:
        reason = json.loads((entry / "reason.json").read_text())
    except (OSError, json.JSONDecodeError):
        reason = {}
    return "not_runnable" if "not runnable" in json.dumps(reason) else "reversal_failed"


def read_stores(stores: Path, part_dirs: list[Path] | None = None, only: set[str] | None = None) -> dict:
    """Every count of the figure, from the store layout of the synthetic parts (default), or of the part dirs
    given, reading only the seed dirs in `only` (each must occur once)."""
    out = {"synth_admitted": 0, "synth_rejected": [], "mut_admitted": 0, "mut_rejected": [],
           "obf_admitted": 0, "obf_rejected": [], "obf_refused": [], "D": 0, "D_obf": 0, "D_rej": 0,
           "seeds": set(), "fallback": [], "origin_check": []}
    for pdir in part_dirs if part_dirs is not None else [stores / p for p in PARTS]:
        part = pdir.name
        for seed in sorted(p for p in pdir.iterdir() if p.is_dir() and (only is None or p.name in only)):
            if only is not None and seed.name in out["seeds"]:
                raise SystemExit(f"seed {seed.name} found in two store parts (second: {pdir})")
            out["seeds"].add(seed.name)
            D, Dobf, Drej = seed / "D", seed / "D_obf", seed / "D_rej"
            for e in sorted(D.iterdir()) if D.is_dir() else []:
                out["D"] += 1
                out["synth_admitted" if e.name == "synth" else "mut_admitted"] += e.name == "synth" or e.name.startswith("mut-")
            for e in sorted(Dobf.iterdir()) if Dobf.is_dir() else []:
                out["D_obf"] += 1
                out["obf_admitted"] += 1
            for e in sorted(Drej.iterdir()) if Drej.is_dir() else []:
                out["D_rej"] += 1
                kind, cause = rej_kind(e)
                tag = f"{part}/{seed.name}/{e.name}"
                if kind == "synth_rejected":
                    cause = cause or verdict_cause(e / "verdict.json")
                    oj = e / "origin.json"
                    src = Path(json.loads(oj.read_text())["copied_from"]) if oj.is_file() else None
                    earlier = verdict_cause(src / "verdict.json") if src else None
                    if cause is None:          # the store gives no cause: keep the earlier build's
                        cause = earlier or "other"
                        out["fallback"].append((tag, cause, str(src)))
                    out["synth_rejected"].append((tag, cause, earlier, src is not None))
                elif kind == "mut_rejected":
                    out["mut_rejected"].append((tag, cause))
                elif kind == "obf_rejected":
                    out["obf_rejected"].append((tag, cause))
                elif kind == "obf_refused":
                    out["obf_refused"].append((tag, cause or "reversal_failed"))
                else:
                    out.setdefault("unknown", []).append(tag)
            ref = seed / "refused"                      # refused rewrites of a build made before PR #169
            for e in sorted(ref.iterdir()) if ref.is_dir() else []:
                out["obf_refused"].append((f"{part}/{seed.name}/refused/{e.name}", legacy_refused_cause(e)))
    out["D_rej"] += sum(1 for t, _ in out["obf_refused"] if "/refused/" in t)
    return out


def db_counts(db: Path, seeds: set[str]) -> Counter:
    """(store, step) -> programs of the synthetic seeds in the merged DB (what `vexds report rq1` counts)."""
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    c = Counter()
    for repo_path, store, step in con.execute("select repo_path, store, step from programs"):
        if (repo_path or "").split("/")[0] in seeds:
            c[(store, step)] += 1
    return c


def mutant_roles(r: dict) -> list[tuple[str, str]]:
    """(form, rejecting roles) for every rejected mutant of a seed row."""
    out = []
    seed_dir = Path(r["run"]) / r["seed_id"]
    mj = seed_dir / "metrics.json"
    mutants = json.loads(mj.read_text()).get("mutants") or [] if mj.is_file() else []
    for form, o in r["forms"].items():
        if o != "rejected":
            continue
        roles = "?"
        for m in mutants:
            if m.get("justification") == FORM_DIR[form] and m.get("applied") and not m.get("admitted"):
                # old layout <seed>/mut-<id>/, store layout (rebuild-2026-11-25) <seed>/D_rej/mut-<id>/
                sj = next((c for c in (seed_dir / "D_rej" / f"mut-{m['id']}" / "sample.json",
                                       seed_dir / f"mut-{m['id']}" / "sample.json") if c.is_file()), None)
                if sj is not None:
                    roles = "+".join(json.loads(sj.read_text())["provenance"].get("disagreement") or ["?"])
        out.append((form, roles))
    return out


def rate(k: int, n: int) -> str:
    return f"{k}/{n} = {k / n:.3f}" if n else f"{k}/{n}"


def notes_realworld(a, tex, chart, rows, st, rw_mut, part_dirs, tally, rejected, attempts,
                    mut_rej, mut_built, obf_rej, obf_ref, obf_cand) -> None:
    """Notes and checks of --part realworld (fig:rq2-rejections); seed ids of App A-D replaced by the alias."""
    ids = {r["seed_id"] for r in rows}
    md = ["## fig:rq2-rejections (Figures/eval-rq2-rejections.tex; `--part realworld`)", "",
          f"Source: SYNTH attempts and causes from the `seeds` rows of `{a.numbers}` (kinds {', '.join(RW_KINDS)}: "
          "`pocs` = attempts, `failed_attempts` = rejected, `rejection_causes` = first failed check of each; the build "
          "that produced the admitted PoC, report paper --synth-from), since the rejected attempts of a reused seed "
          "are not in the stores. MUT = `D/mut-*` + `D_rej/mut-*`, OBF = `D_obf/*` + `D_rej/*.obf-*` + refused rewrites "
          f"(rej_kind), from the stores {', '.join('`' + str(d) + '`' for d in part_dirs)} (only the dirs of the "
          f"{len(ids)} real-world seeds). Role of each rejected mutant: `provenance.disagreement` of its stored "
          "sample.json, without V_stat (advisory on a real-world app). No V_stat row: it never rejects there.", "",
          "| row | count |", "|---|---|"]
    for blame, text, n in chart:
        md.append(f"| {('**' + text + '**') if n is None else (blame + ' / ' + text)} | {'' if n is None else n} |")
    store_rej = Counter(t.split("/")[1] for t, *_ in st["synth_rejected"])
    md += ["", "SYNTH per seed (numbers.json; the stores' `D_rej/synth.attempt-*` count for comparison):", "",
           "| seed | build | attempts | rejected | causes | store D_rej synth |", "|---|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: (r["cve"], r["build"], r["seed_id"])):
        cs = Counter(r["rejection_causes"])
        md.append(f"| {r['seed_id']} | {r['build']} | {r['pocs']} | {r['failed_attempts']} | "
                  + (", ".join(f"{c} x{n}" for c, n in cs.items()) or "-") + f" | {store_rej.get(r['seed_id'], 0)} |")
    D_syn = attempts - rejected
    D = D_syn + st["mut_admitted"]
    Drej = rejected + mut_rej + obf_rej + obf_ref
    md += ["", "Rejection rates per type (rejected of that type / candidates of that stage):",
           f"- SYNTH attempts rejected: {rate(rejected, attempts)}",
           f"- MUT rejected: {rate(mut_rej, mut_built)}",
           f"- OBF rejected: {rate(obf_rej, obf_cand)}",
           f"- OBF refused: {rate(obf_ref, obf_cand)}",
           f"- pooled r_rej (SYNTH rejected from numbers.json) = rejected/(|D|+|D_OBF|+rejected) = "
           f"{Drej}/({D}+{st['D_obf']}+{Drej}) = {rate(Drej, D + st['D_obf'] + Drej)}", "",
           "Rejected mutants (store entry: form, gating roles; all roles in provenance.disagreement): "
           + ("; ".join(f"{s}:{f} ({g}; all {'+'.join(e)})" for s, f, g, e in rw_mut) or "none"), ""]
    if st.get("unknown"):
        md.append("D_rej entries of unknown type: " + ", ".join(st["unknown"]))
    chk = []
    bad = [r["seed_id"] for r in rows if len(r["rejection_causes"]) != r["failed_attempts"]]
    chk.append("every row's rejection_causes has failed_attempts entries: " + ("yes" if not bad else "NO: " + ", ".join(bad)))
    n_adm = sum(1 for r in rows if r["admitted"])
    chk.append(f"attempts - rejected = {D_syn} = admitted seeds of numbers.json ({n_adm}) = `D/synth` in the stores "
               f"({st['synth_admitted']}): " + ("yes" if D_syn == n_adm == st["synth_admitted"] else "NO"))
    chk.append(f"every real-world seed has a store dir ({len(st['seeds'])} of {len(ids)}): "
               + ("yes" if st["seeds"] == ids else "NO: missing " + ", ".join(sorted(ids - st["seeds"]))))
    sf = (fl.load(a.numbers).get("synth_failures") or {})
    want = {k: dict(Counter(c for r in rows if r["kind"] == k for c in r["rejection_causes"])) for k in RW_KINDS}
    chk.append(f"per-kind causes = numbers.json `synth_failures` {{{', '.join(f'{k}: {sf.get(k)}' for k in RW_KINDS)}}}: "
               + ("yes" if all(want[k] == sf.get(k, {}) for k in RW_KINDS) else f"NO (rows {want})"))
    rej_rows = sorted((r["seed_id"], f) for r in rows for f, o in r["forms"].items() if o == "rejected")
    rej_store = sorted((s, f) for s, f, _, _ in rw_mut)
    chk.append(f"rejected mutants in the stores ({len(rej_store)}) = `forms` rejected in the numbers.json rows "
               f"({len(rej_rows)}), seed and form: " + ("yes" if rej_rows == rej_store and len(rej_store) == mut_rej else "NO"))
    if a.check_table:
        texts = {c: t.replace("consumer", "app") for _, cs in GROUPS for c, t in cs}
        tab = {"direct": Counter(), "transitive": Counter()}
        tot = {}
        for line in a.check_table.read_text().splitlines():
            cells = [x.strip() for x in line.strip().rstrip("\\").split("&")]
            if len(cells) < 7:
                continue
            for cz, t in texts.items():
                if cells[0] in (t, REPORT_TEXT.get(cz)):
                    tab["direct"][cz], tab["transitive"][cz] = int(cells[4]), int(cells[5])
            if cells[0] in (r"\textbf{Rejected attempts}", "All attempts"):
                tot[cells[0]] = (int(cells[4]), int(cells[5]))
        mine = {b: Counter(c for r in rows if r["build"] == b for c in r["rejection_causes"]) for b in tab}
        bad = [f"{b} {c}: table {tab[b][c]} vs {mine[b][c]}" for b in tab for c in set(tab[b]) | set(mine[b])
               if tab[b][c] != mine[b][c]]
        rr = tuple(sum(r["failed_attempts"] for r in rows if r["build"] == b) for b in tab)
        aa = tuple(sum(r["pocs"] for r in rows if r["build"] == b) for b in tab)
        if tot.get(r"\textbf{Rejected attempts}") != rr or tot.get("All attempts") != aa:
            bad.append(f"rejected/all (direct, transitive) {rr}/{aa} vs table {tot}")
        chk.append(f"Real direct / Real trans. columns of `{a.check_table}` (per cause; rejected {rr}, attempts {aa}): "
                   "matches tables/synth-failures.tex: " + ("yes" if not bad else "NO: " + "; ".join(bad)))
    if a.check_percve:
        lines = a.check_percve.read_text().splitlines()
        body = [l for l in lines if l.strip().startswith(("&", "CVE-"))]
        n_x = sum(c.strip() == "$\\times$" for l in body for c in l.split("&")[4:8])   # the four MUT columns only
        tot = next(l for l in lines if l.strip().startswith("\\textbf{Total}"))
        cells = [c.strip() for c in tot.rstrip().rstrip("\\").split("&")]
        admitted = sum(int(c) for c in cells[4:8])
        kept, built, planned = map(int, cells[8].split("/"))
        ok = (n_x, admitted + n_x, built - kept, built, int(cells[3])) == (mut_rej, mut_built, obf_rej, obf_cand - obf_ref, attempts)
        chk.append(f"SYNTH attempts {attempts}, MUT {mut_rej} rejected of {mut_built} built, OBF {obf_rej} rejected of "
                   f"{obf_cand - obf_ref} built and not refused, against `{a.check_percve}` (PoC total {cells[3]}, {n_x} "
                   f"$\\times$ marks, {admitted} admitted mutants, variants {cells[8]}): matches tables/per-cve-realworld.tex: "
                   + ("yes" if ok else "NO"))
    md += ["Check: " + c for c in chk]
    fl.write(a.out, tex, a.notes, anonymize("\n".join(md) + "\n", rows))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stores", required=True, type=Path)
    ap.add_argument("--numbers", required=True, type=Path)
    ap.add_argument("--db", type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--notes", type=Path)
    ap.add_argument("--check-table", type=Path)
    ap.add_argument("--check-percve", type=Path, help="tables/per-cve-synthetic.tex, for the MUT and OBF counts")
    ap.add_argument("--part", choices=["synthetic", "realworld"], default="synthetic",
                    help="realworld: fig:rq2-rejections, real-world seeds (see the module docstring)")
    ap.add_argument("--add-part", type=Path, action="append", default=[],
                    help="--part realworld: a further store part dir holding seed dirs (repeatable)")
    a = ap.parse_args()
    rw = a.part == "realworld"

    nj = fl.load(a.numbers)
    if not rw:
        st = read_stores(a.stores)
        rows = [r for r in nj["seeds"] if r["kind"] in KINDS]

        tally = Counter(c for _, c, _, _ in st["synth_rejected"])
        rejected = len(st["synth_rejected"])
        attempts = rejected + st["synth_admitted"]
    else:
        # SYNTH from numbers.json (the reused seeds' rejected attempts are not in the stores); MUT, OBF from the stores
        rows = [r for r in nj["seeds"] if r["kind"] in RW_KINDS]
        ids = {r["seed_id"] for r in rows}
        part_dirs = [a.stores / p for p in RW_PARTS] + a.add_part
        st = read_stores(a.stores, part_dirs, ids)
        tally = Counter(c for r in rows for c in r["rejection_causes"])
        rejected = sum(r["failed_attempts"] for r in rows)
        attempts = sum(r["pocs"] for r in rows)
        by_build = {b: (sum(r["failed_attempts"] for r in rows if r["build"] == b),
                        sum(r["pocs"] for r in rows if r["build"] == b)) for b in ("direct", "transitive")}
        rw_mut = rw_store_mutants(part_dirs, ids)
    G = groups(a.part)
    known = {c for _, cs in G for c, _ in cs}
    other = {c: n for c, n in tally.items() if c not in known}
    mut_rej, mut_built = len(st["mut_rejected"]), len(st["mut_rejected"]) + st["mut_admitted"]
    rej_mut = ([x for r in rows if r["admitted"] for x in mutant_roles(r)] if not rw
               else [(form, roles) for _, form, roles, _ in rw_mut])
    roles = Counter(role for _, role in rej_mut)
    forms = Counter(form for form, _ in rej_mut)
    obf_rej, obf_ref = len(st["obf_rejected"]), len(st["obf_refused"])
    obf_cand = st["obf_admitted"] + obf_rej + obf_ref
    ref_causes = Counter(c for _, c in st["obf_refused"])

    # rows of the chart: (blamed-on, text, count) or a stage header (None, text, None)
    chart = [(None, f"\\textsc{{SYNTH}}: {rejected} of {attempts} attempts rejected, by the first check that failed", None)]
    for blame, cs in G:
        for i, (c, text) in enumerate(cs):
            chart.append((blame if i == 0 else "", text, tally.get(c, 0)))
    for c, n in sorted(other.items()):
        chart.append(("other", c, n))
    chart.append((None, f"\\textsc{{MUT}}: {mut_rej} of {mut_built} mutants rejected", None))
    if roles:
        for i, (role, n) in enumerate(sorted(roles.items())):
            fs = ", ".join(r"\textsf{" + f + "}" for f in sorted(forms))
            chart.append(("mutant" if i == 0 else "", f"{ROLE_TEX.get(role, role)} rejects the mutant (all {fs})", n))
    else:
        chart.append(("mutant", "rejected by a role", 0))
    chart.append((None, f"\\textsc{{OBF}}: {obf_rej} of {obf_cand} variants rejected, {obf_ref} refused as faulty rewrites", None))
    chart.append(("variant", "rejected: label not kept", obf_rej))
    for i, (c, text) in enumerate(REFUSED):
        chart.append(("rewrite" if i == 0 else "", text, ref_causes.get(c, 0)))

    # ---- geometry (cm)
    xb, x0 = 0.0, 6.2                      # blamed-on column; bars start at x0 (check text right-aligned before it)
    vmax = max(n for *_, n in chart if n is not None)
    step = 5
    top_tick = ((vmax + step - 1) // step) * step
    unit = 5.6 / top_tick
    pitch = 0.36
    src = (r"% Source: the stores " + str(a.stores) + " (SYNTH, MUT, OBF counts and causes, per rejection type); "
           r"mutant roles from each rejected mutant's sample.json (seeds rows of " + str(a.numbers) + ")." if not rw else
           r"% Source: real-world seeds; SYNTH counts and causes from the `seeds` rows of " + str(a.numbers) +
           "; MUT and OBF from the stores " + ", ".join(str(d) for d in part_dirs) + ".")
    hdr = fl.header("fig_rq1_rejections.py").rstrip("\n")
    if rw:      # header paths as the paper repository keeps them (as fig_rq1_outcomes.short; synthetic unchanged)
        hdr, src = (re.sub(r"/tmp/[^ ]*/(scratchpad/)", r"\1", x.replace("/home/user/Documents/", "")) for x in (hdr, src))
    L = [hdr, src,
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    y = 0.0
    ys = []
    for blame, text, n in chart:
        if n is None:
            y -= 0.12 if ys else 0
            T(f"    \\node[anchor=west, inner xsep=0pt, font=\\sffamily\\scriptsize\\bfseries] at ({fl.f(xb)},{fl.f(y)}) {{{text}}};")
            y -= pitch
            continue
        ys.append(y)
        if blame:
            T(f"    \\node[anchor=west, inner xsep=0pt, black!70] at ({fl.f(xb + 0.1)},{fl.f(y)}) {{{blame}}};")
        T(f"    \\node[anchor=east, inner xsep=0pt] at ({fl.f(x0 - 0.15)},{fl.f(y)}) {{{text}}};")
        if n:
            T(f"    \\fill[black!65] ({fl.f(x0)},{fl.f(y - 0.1)}) rectangle ({fl.f(x0 + n * unit)},{fl.f(y + 0.1)});")
        T(f"    \\node[anchor=west, inner xsep=2pt] at ({fl.f(x0 + n * unit)},{fl.f(y)}) {{{n}}};")
        y -= pitch
    ytop, ybot = ys[0] + 0.25, y + pitch - 0.2
    for t in range(0, top_tick + 1, step):
        xx = x0 + t * unit
        T(f"    \\draw[gridline] ({fl.f(xx)},{fl.f(ytop + 0.32)}) -- ({fl.f(xx)},{fl.f(ybot)});")
        T(f"    \\node[black!60, anchor=north] at ({fl.f(xx)},{fl.f(ybot)}) {{{t}}};")
    T(f"    \\node[black!60, anchor=north] at ({fl.f(x0 + top_tick * unit / 2)},{fl.f(ybot - 0.28)}) {{rejected candidates}};")
    T(f"    \\node[black!60, anchor=south west, inner xsep=0pt] at ({fl.f(xb + 0.1)},{fl.f(ytop + 0.32)}) {{blamed on}};")
    T(r"  \end{tikzpicture}")
    if not rw:
        T(r"  \caption{\jawed{Why candidates were rejected on the synthetic part, per rejection type: every one of them is"
          r" in $\Drej$. A \textsc{SYNTH} attempt (a consumer and a PoC) counts once, under the first check that failed;"
          r" most rejected attempts are PoCs whose effect was not observed. A refused variant is a faulty rewrite,"
          r" not a test of the label.}}")
        T(r"  \label{fig:rq1-rejections}")
    else:
        T(r"  \caption{\jawed{Why candidates were rejected on the real-world part, per rejection type. The app is given,"
          r" so a \textsc{SYNTH} attempt is a PoC run against it; it counts once, under the first check that failed"
          f" ({by_build['direct'][0]} of the {by_build['direct'][1]} attempts on the direct seeds were rejected,"
          f" {by_build['transitive'][0]} of the {by_build['transitive'][1]} on the transitive ones)."
          r" On a real-world app $V_{\text{stat}}$ is advisory and never rejects. The \textsc{SYNTH} attempts come from"
          r" the build that produced the admitted PoC, for some seeds an earlier build than the one that re-verified it;"
          r" most rejected attempts are PoCs that cause the effect themselves, or runs in which the effect appears"
          r" without the code of $L$, which blames the app."
          r" A refused variant is a faulty rewrite, not a test of the label.}}")
        T(r"  \label{fig:rq2-rejections}")
    T(r"\end{figure}")
    tex = "\n".join(L) + "\n"
    if rw:
        notes_realworld(a, tex, chart, rows, st, rw_mut, part_dirs, tally, rejected, attempts,
                        mut_rej, mut_built, obf_rej, obf_ref, obf_cand)
        return

    D, Dobf, Drej = st["D"], st["D_obf"], st["D_rej"]
    md = ["## fig:rq1-rejections (Figures/eval-rq1-rejections.tex)", "",
          f"Source: the stores `{a.stores}` ({', '.join(PARTS)}): SYNTH attempts = `D_rej/synth.attempt-*` (rejected) + "
          "`D/synth` (admitted), cause = first failed check of the stored `verdict.json` (report paper's rule + V_stat); "
          "MUT = `D/mut-*` + `D_rej/mut-*`; OBF = `D_obf/*` + `D_rej/*.obf-*` + refused rewrites (rej_kind obf_refused, "
          "or `<seed>/refused/` before PR #169). Role of each rejected mutant: `provenance.disagreement` of its "
          f"sample.json (seeds rows of `{a.numbers}`).", "",
          "| row | count |", "|---|---|"]
    for blame, text, n in chart:
        md.append(f"| {('**' + text + '**') if n is None else (blame + ' / ' + text)} | {'' if n is None else n} |")
    md += ["", "Rejection rates per type (eval RQ1 Metrics; rejected of that type / candidates of that stage):",
           f"- SYNTH attempts rejected: {rate(rejected, attempts)}",
           f"- MUT rejected: {rate(mut_rej, mut_built)}",
           f"- OBF rejected: {rate(obf_rej, obf_cand)}",
           f"- OBF refused: {rate(obf_ref, obf_cand)}",
           f"- pooled r_rej = |D_rej|/(|D|+|D_OBF|+|D_rej|) = {Drej}/({D}+{Dobf}+{Drej}) = {rate(Drej, D + Dobf + Drej)}",
           "",
           "Rejected SYNTH attempts (store entry: cause; cause of the earlier build's attempt it was copied from): "
           + "; ".join(f"{t}: {c}" + (f" (earlier {e})" if f else " (made in this build)")
                       for t, c, e, f in st["synth_rejected"]),
           "",
           "Attempts whose cause the store lacks (cause kept from the earlier build): "
           + ("; ".join(f"{t}: {c} from {s}" for t, c, s in st["fallback"]) if st["fallback"] else "none"),
           "",
           "Rejected mutants: " + ", ".join(f"{r['seed_id']}:{f} ({role})" for r in rows if r["admitted"]
                                            for f, role in mutant_roles(r))]
    if st.get("unknown"):
        md.append("D_rej entries of unknown type: " + ", ".join(st["unknown"]))
    mism = [(t, c, e) for t, c, e, f in st["synth_rejected"] if f and e is not None and c != e]
    md.append("Check: cause from the store = cause of the earlier build's attempt, for every copied attempt: "
              + ("yes" if not mism else "NO: " + "; ".join(f"{t} {c} vs {e}" for t, c, e in mism)))
    ok_rows = len(rej_mut) == mut_rej
    md.append(f"Check: rejected mutants in the stores ({mut_rej}) = rejected mutants of the numbers.json rows "
              f"({len(rej_mut)}): " + ("yes" if ok_rows else "NO"))
    if a.db:
        c = db_counts(a.db, st["seeds"])
        got = {"D_rej/synth": c[("D_rej", "synth")], "D/synth": c[("D", "synth")], "D_rej/mutate": c[("D_rej", "mutate")],
               "D/mutate": c[("D", "mutate")], "D_obf/obfuscate": c[("D_obf", "obfuscate")],
               "D_rej/obfuscate+refused": c[("D_rej", "obfuscate")] + sum(v for (s, _), v in c.items() if s == "refused")}
        want = {"D_rej/synth": rejected, "D/synth": st["synth_admitted"], "D_rej/mutate": mut_rej,
                "D/mutate": st["mut_admitted"], "D_obf/obfuscate": st["obf_admitted"], "D_rej/obfuscate+refused": obf_rej + obf_ref}
        md.append(f"Check: programs.store/step of the synthetic seeds in `{a.db}` {got} = the stores: "
                  + ("yes" if got == want else f"NO (stores {want})"))
    if a.check_table:
        # The table holds the earlier builds' SYNTH counts (report paper --synth-from): compare it with the
        # attempts of the stores that were copied from those builds.
        txt = a.check_table.read_text()
        copied = Counter(c for _, c, _, f in st["synth_rejected"] if f)
        texts = {c: t for _, cs in GROUPS for c, t in cs}
        tab = Counter()
        tab_rej = tab_all = None
        for line in txt.splitlines():
            cells = [x.strip() for x in line.strip().rstrip("\\").split("&")]
            if len(cells) < 6:
                continue
            for cz, t in texts.items():
                if cells[0] in (t, t.replace("consumer", "app"), REPORT_TEXT.get(cz)):     # report paper says "app"
                    tab[cz] = int(cells[2]) + int(cells[3])
            if cells[0] == r"\textbf{Rejected attempts}":
                tab_rej = int(cells[2]) + int(cells[3])
            if cells[0] == "All attempts":
                tab_all = int(cells[2]) + int(cells[3])
        bad = [f"{cz}: table {tab[cz]} vs copied {copied[cz]}" for cz in set(tab) | set(copied) if tab[cz] != copied[cz]]
        new = [t for t, _, _, f in st["synth_rejected"] if not f]
        md += ["", f"Check: SYNTH counts per check of the earlier builds (`{a.check_table}`: {tab_rej} rejected of "
               f"{tab_all} attempts) = the {sum(copied.values())} rejected attempts of the stores copied from those builds: "
               + ("yes" if not bad and tab_rej == sum(copied.values()) else "NO: " + "; ".join(bad)),
               f"Difference stores - earlier builds: rejected {rejected} - {tab_rej} = attempts made in this build "
               f"({', '.join(new) or 'none'}); attempts {attempts} - {tab_all}: per seed below."]
        prev = {r["seed_id"]: r["pocs"] for r in rows}
        diff = []
        for seed in sorted(st["seeds"]):
            n_rej = sum(1 for t, *_ in st["synth_rejected"] if t.split("/")[1] == seed)
            n_adm = 1 if any((a.stores / p / seed / "D" / "synth").is_dir() for p in PARTS) else 0
            if n_rej + n_adm != prev.get(seed, 0):
                diff.append(f"{seed}: stores {n_rej} rejected + {n_adm} admitted, earlier build {prev.get(seed, 0)} attempts")
        md.append("Seeds whose attempt count differs: " + ("; ".join(diff) or "none"))
    if a.check_percve:
        body = [l for l in a.check_percve.read_text().splitlines() if l.strip().startswith(("&", "\\texttt"))]
        n_x = sum(c.strip() == "$\\times$" for l in body for c in l.split("&")[5:9])   # the four MUT columns only
        tot = next(l for l in a.check_percve.read_text().splitlines() if l.strip().startswith("\\textbf{Total}"))
        cells = [c.strip() for c in tot.rstrip().rstrip("\\").split("&")]
        admitted = sum(int(c) for c in cells[5:9])
        kept, built, planned = map(int, cells[9].split("/"))
        ok = (n_x, admitted + n_x, built - kept, built) == (mut_rej, mut_built, obf_rej, obf_cand - obf_ref)
        md.append(f"Check: MUT {mut_rej} rejected of {mut_built} built, OBF {obf_rej} rejected of {obf_cand - obf_ref} "
                  f"built and not refused, against `{a.check_percve}` ({n_x} $\\times$ marks, {admitted} admitted mutants, "
                  f"variants {cells[9]}): matches tables/per-cve-synthetic.tex: " + ("yes" if ok else "NO"))
    fl.write(a.out, tex, a.notes, "\n".join(md) + "\n")


if __name__ == "__main__":
    main()
