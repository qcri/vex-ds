"""tab:rq1-outcomes: outcome matrix of the synthetic builds, written as a `table` (caption on top;
replaces Table per-cve-synthetic and the two synthetic Sankeys). Was fig:rq1-outcomes until 2026-11-26.

Input: numbers.json written by `vexds report paper` (its `seeds` rows, synthetic kinds only).
Optional: --stores, the store layout: the reason shown for a build with no admitted affected program is the
first failed check of its rejected SYNTH attempts, read as fig_rq1_rejections.py reads it (without --stores:
numbers.json `rejection_causes` / `rejected_by`).
Optional: --check-table tables/per-cve-synthetic.tex, compared cell by cell.

python3 fig_rq1_outcomes.py --numbers NUMBERS.json --out Figures/eval-rq1-outcomes.tex \
    [--stores STORES] [--notes notes/rq1-outcomes.md] [--check-table tables/per-cve-synthetic.tex]

--part realworld (2026-11-26, for RQ2; default --part synthetic is unchanged): tab:rq2-outcomes, the same matrix
for the real-world seeds (numbers.json kinds realworld-direct/realworld-transitive of the RQ2 report): one row per
seed, i.e. app and build (featurebyte has a direct and a transitive seed), grouped by CVE in the order of Table
per-cve-realworld, with CVE (library), app and build columns; an anonymized app is shown by its numbers.json `alias`
(App A-D). The reason of a build with no admitted affected program comes from numbers.json `rejection_causes` (the
build that produced the PoC, report paper --synth-from; the stores lack a reused seed's attempts), so --stores is
not taken. --check-table tables/per-cve-realworld.tex, compared cell by cell.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import figlib as fl  # noqa: E402
import fig_rq1_rejections as rj  # noqa: E402  (cause of a rejected SYNTH attempt, and its wording)

FORMS = ["CNP", "VCNP", "VCNIEP", "VCCA"]
TABLE_MARK = {r"\checkmark": "yes", r"$\times$": "rejected", "--": "refused", r"$\circ$": "skip"}


CAUSE_TEXT = {c: t for _, items in rj.GROUPS for c, t in items}    # same wording as tab/fig:rq1-rejections
NUMBERS_CAUSE = {"fixed_run": "fixed_no_effect"}                    # numbers.json rejected_by -> cause


def name(lib: str, versions: list[str]) -> str:
    """L@v of the row; the pinned version of each build, one value when they agree."""
    return r"\texttt{" + lib.replace("_", r"\_") + "}@" + "/".join(versions)


def reason(causes: list[str]) -> str:
    """Why a build has no admitted affected program: the first failed check of its rejected attempts."""
    if not causes:
        raise SystemExit("a build with no admitted affected program has no recorded cause; pass --stores")
    out = []
    for c in sorted(set(causes), key=causes.index):
        k = causes.count(c)
        out.append(CAUSE_TEXT[c] + (f" in all {k} attempts" if k == len(causes) and k > 1 else
                                    f" ({k} attempts)" if k > 1 else ""))
    return "; ".join(out)


def short(line: str) -> str:
    """Paths in the header comments as the paper repository keeps them (no home or session prefix)."""
    return re.sub(r"/tmp/[^ ]*/(scratchpad/)", r"\1", line.replace("/home/user/Documents/", ""))


def store_causes(stores: Path) -> dict:
    """seed_id -> causes of its rejected SYNTH attempts, from the stores (fig_rq1_rejections.read_stores)."""
    out = {}
    for tag, cause, _earlier, _copied in rj.read_stores(stores)["synth_rejected"]:
        out.setdefault(tag.split("/")[1], []).append(cause)
    return out


def mark(kind: str, x, y=None) -> str:
    """A cell mark at (x, y), or at the TikZ coordinate x (a string like `(m1)`) when y is None."""
    P = x if y is None else f"({fl.f(x)},{fl.f(y)})"
    if kind == "yes":
        return f"\\fill[black] {P} circle (1.7pt);"
    if kind == "rejected":
        return (f"\\draw[figaccent, line width=1.1pt] ($ {P}+(-2.1pt,-2.1pt)$) -- ($ {P}+(2.1pt,2.1pt)$) "
                f"($ {P}+(-2.1pt,2.1pt)$) -- ($ {P}+(2.1pt,-2.1pt)$);")
    if kind == "skip":
        return f"\\draw[black!60, line width=0.5pt, fill=white] {P} circle (1.6pt);"
    if kind == "refused":
        return f"\\draw[black!60, line width=0.9pt] ($ {P}+(-2.4pt,0)$) -- ($ {P}+(2.4pt,0)$);"
    raise ValueError(kind)


def parse_table(path: Path) -> tuple[dict, str]:
    """(library, cve, build) -> {'forms': {...}, 'obf': 'k/b/p'} from per-cve-synthetic.tex; + total line."""
    out, lib, cve, total = {}, None, None, ""
    for line in path.read_text().splitlines():
        s = line.strip()
        if s.startswith(r"\textbf{Total}"):
            total = s
            continue
        if not (s.startswith(r"\texttt{") or s.startswith("&")):
            continue
        cells = [c.strip() for c in s.rstrip("\\").split("&")]
        if len(cells) < 3 or not cells[2].startswith(("direct", "transitive")):
            continue
        if cells[0]:
            lib = re.sub(r"\\texttt\{(.*)\}", r"\1", cells[0]).replace(r"\_", "_")
            cve = cells[1]
        build = "transitive" if cells[2].startswith("transitive") else "direct"
        if r"\multicolumn{7}" in s:
            out[(lib, cve, build)] = {"forms": None, "obf": None}
            continue
        out[(lib, cve, build)] = {"forms": {k: TABLE_MARK[c] for k, c in zip(FORMS, cells[5:9])}, "obf": cells[9]}
    return out, total


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--numbers", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--notes", type=Path)
    ap.add_argument("--stores", type=Path)
    ap.add_argument("--check-table", type=Path)
    ap.add_argument("--part", choices=["synthetic", "realworld"], default="synthetic",
                    help="realworld: tab:rq2-outcomes, real-world seeds (see the module docstring)")
    a = ap.parse_args()
    if a.part == "realworld":
        return realworld(a)

    seeds = [r for r in fl.load(a.numbers)["seeds"] if r["kind"].startswith("synthetic")]
    by = {}
    for r in seeds:
        by[(r["library"], r["cve"], r["build"])] = r
    cves = sorted({(r["library"], r["cve"]) for r in seeds},
                  key=lambda lc: (lc[0], [int(x) for x in by.get((*lc, "direct"), by.get((*lc, "transitive")))["version"].split(".")]))
    versions = {lc: list(dict.fromkeys(by[(*lc, b)]["version"] for b in ("direct", "transitive") if (*lc, b) in by))
                for lc in cves}
    causes_of = store_causes(a.stores) if a.stores else {}
    for r in seeds:
        if not r["admitted"] and r["seed_id"] not in causes_of:
            causes_of[r["seed_id"]] = list(r["rejection_causes"]) or (
                [NUMBERS_CAUSE[r["rejected_by"]]] if r["rejected_by"] in NUMBERS_CAUSE else [])

    # ---- geometry (cm)
    namew, gap = 3.45, 0.35
    cw = [1.1, 0.85, 0.85, 0.85, 0.85, 0.95]       # affected, CNP, VCNP, VCNIEP, VCCA, variants
    blockw = sum(cw)
    x0 = {"direct": namew, "transitive": namew + blockw + gap}
    centers = {b: [x0[b] + sum(cw[:i]) + cw[i] / 2 for i in range(6)] for b in x0}
    pitch = 0.34
    L = [short(fl.header("fig_rq1_outcomes.py")).rstrip("\n"),
         short(r"% Source: the `seeds` rows of " + str(a.numbers) + " (synthetic kinds)" +
               (f"; reasons from the stores {a.stores}." if a.stores else ".")),
         r"\begin{table}[tbp]",
         r"  \caption{\jawed{What the pipeline built from each seed: one row per pinned library $L@v$"
         r" (Table~\ref{tab:seedset} gives its CVE), its direct and its transitive build side by side."
         r" A mutation is either built and then admitted or rejected by $V$, or not built; every variant that was built"
         r" kept its parent's label. A grey band marks a build with no admitted \textsf{affected} program and"
         r" gives the reason: the first failed check of its rejected \textsc{SYNTH} attempts"
         r" (Figure~\ref{fig:rq1-rejections}).}}",
         r"  \label{tab:rq1-outcomes}",
         r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    top = 0.0
    # header
    for b, title in (("direct", "direct build"), ("transitive", "transitive build")):
        xa, xb = x0[b] + 0.05, x0[b] + blockw - 0.05
        T(f"    \\node[font=\\sffamily\\footnotesize\\bfseries] at ({fl.f((xa + xb) / 2)},{fl.f(top + 0.95)}) {{{title}}};")
        T(f"    \\draw[black!70, line width=0.4pt] ({fl.f(xa)},{fl.f(top + 0.78)}) -- ({fl.f(xb)},{fl.f(top + 0.78)});")
        c = centers[b]
        xa2, xb2 = c[1] - 0.4, c[4] + 0.4
        T(f"    \\node[black!70] at ({fl.f((xa2 + xb2) / 2)},{fl.f(top + 0.6)}) {{\\textsf{{not\\_affected}} mutations}};")
        T(f"    \\draw[black!40, line width=0.3pt] ({fl.f(xa2)},{fl.f(top + 0.47)}) -- ({fl.f(xb2)},{fl.f(top + 0.47)});")
        heads = [r"\textsf{affected}", r"\textsf{CNP}", r"\textsf{VCNP}", r"\textsf{VCNIEP}", r"\textsf{VCCA}", "variants"]
        for i, h in enumerate(heads):
            T(f"    \\node at ({fl.f(c[i])},{fl.f(top + 0.27)}) {{{h}}};")
    T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(top + 0.27)}) {{\\textsf{{Library}}@\\textsf{{version}}}};")
    T(f"    \\draw[black, line width=0.5pt] (0,{fl.f(top + 0.1)}) -- ({fl.f(x0['transitive'] + blockw)},{fl.f(top + 0.1)});")

    tot = {b: {"aff": [0, 0], **{k: [0, 0, 0] for k in FORMS}, "var": [0, 0, 0]} for b in x0}
    rows_md = []
    y = top - pitch / 2 - 0.05
    for i, (lib, cve) in enumerate(cves):
        if i % 2 == 1:
            T(f"    \\fill[black!5] (0,{fl.f(y + pitch / 2)}) rectangle ({fl.f(x0['transitive'] + blockw)},{fl.f(y - pitch / 2)});")
        T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(y)}) {{{name(lib, versions[(lib, cve)])}}};")
        for b in ("direct", "transitive"):
            c = centers[b]
            r = by.get((lib, cve, b))
            if r is None:
                T(f"    \\node[black!50, font=\\sffamily\\tiny\\itshape] at ({fl.f(x0[b] + blockw / 2)},{fl.f(y)}) {{no {b} seed}};")
                rows_md.append(f"| {lib}@{'/'.join(versions[(lib, cve)])} {cve} | {b} | (no seed) | | | | | |")
                continue
            tot[b]["aff"][1] += 1
            if not r["admitted"]:
                T(mark("rejected", c[0], y))
                xa, xb = c[1] - cw[1] / 2 + 0.06, x0[b] + blockw - 0.06
                T(f"    \\fill[black!12] ({fl.f(xa)},{fl.f(y + 0.13)}) rectangle ({fl.f(xb)},{fl.f(y - 0.13)});")
                why = reason(causes_of[r["seed_id"]])
                T(f"    \\node[black!80, font=\\sffamily\\scriptsize\\itshape] at ({fl.f((xa + xb) / 2)},{fl.f(y)}) {{{why}}};")
                rows_md.append(f"| {lib}@{r['version']} {cve} | {b} | not admitted: {why} (causes: {', '.join(f'{c} x{causes_of[r["seed_id"]].count(c)}' for c in dict.fromkeys(causes_of[r['seed_id']]))}) | - | - | - | - | - |")
                continue
            tot[b]["aff"][0] += 1
            T(mark("yes", c[0], y))
            for j, k in enumerate(FORMS):
                o = r["forms"][k]
                T(mark(o, c[j + 1], y))
                t = tot[b][k]
                t[2] += 1                                   # planned
                if o in ("yes", "rejected"):
                    t[1] += 1                               # built
                if o == "yes":
                    t[0] += 1                               # admitted
            kept, built, planned = r["obf_kept"], r["obf_tried"], r["obf_planned"]
            tot[b]["var"][0] += kept
            tot[b]["var"][1] += built
            tot[b]["var"][2] += planned
            T(f"    \\node at ({fl.f(c[5])},{fl.f(y)}) {{{kept}\\textcolor{{black!55}}{{/{planned}}}}};")
            rows_md.append(f"| {lib}@{r['version']} {cve} | {b} | admitted | " + " | ".join(r["forms"][k] for k in FORMS) +
                           f" | {kept}/{built}/{planned} |")
        y -= pitch
    # totals
    ybar = y + pitch / 2 - 0.03
    T(f"    \\draw[black, line width=0.5pt] (0,{fl.f(ybar)}) -- ({fl.f(x0['transitive'] + blockw)},{fl.f(ybar)});")
    y = ybar - 0.22
    T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(y)}) {{admitted / built}};")
    for b in ("direct", "transitive"):
        c, t = centers[b], tot[b]
        cells = [f"{t['aff'][0]}/{t['aff'][1]}"] + [f"{t[k][0]}/{t[k][1]}" for k in FORMS]
        for j, s in enumerate(cells):
            T(f"    \\node at ({fl.f(c[j])},{fl.f(y)}) {{{s}}};")
        T(f"    \\node at ({fl.f(c[5])},{fl.f(y)}) {{{t['var'][0]}\\textcolor{{black!55}}{{/{t['var'][2]}}}}};")
    aff = [tot["direct"]["aff"][i] + tot["transitive"]["aff"][i] for i in (0, 1)]
    mut = [sum(tot[b][k][i] for b in x0 for k in FORMS) for i in (0, 1, 2)]
    var = [tot["direct"]["var"][i] + tot["transitive"]["var"][i] for i in (0, 1, 2)]
    rej = mut[1] - mut[0]
    y -= 0.36
    T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(y)}) {{All {aff[1]} builds: \\textsf{{affected}} program admitted for {aff[0]};"
      f" mutations {mut[2]} planned, {mut[1]} built, {mut[0]} admitted; variants {var[2]} planned, {var[1]} built, {var[0]} kept.}};")
    # legend: each item placed after the previous one's text
    y -= 0.42
    items = [("yes", "admitted"), ("rejected", "rejected by $V$"), ("skip", "skipped by the seed"),
             ("refused", "not built: refused before a candidate exists")]
    prev = None
    for i, (k, txt) in enumerate(items):
        at = f"(0.1,{fl.f(y)})" if prev is None else f"($({prev}.east)+(0.32,0)$)"
        T(f"    \\coordinate (lgm{i}) at {at};")
        T("    " + mark(k, f"(lgm{i})"))
        T(f"    \\node[anchor=west, inner xsep=2pt] (lg{i}) at ($(lgm{i})+(0.08,0)$) {{{txt}}};")
        prev = f"lg{i}"
    T(f"    \\node[anchor=west, inner xsep=1pt] (lgv) at ($({prev}.east)+(0.32,0)$) "
      f"{{variants: kept\\textcolor{{black!55}}{{/planned}}}};")
    T(r"    \fill[black!12] ($(lgv.east)+(0.3,-0.11)$) rectangle ($(lgv.east)+(0.6,0.11)$);")
    T(r"    \node[anchor=west, inner xsep=2pt] at ($(lgv.east)+(0.65,0)$) {no \textsf{affected} program: why};")
    T(r"  \end{tikzpicture}")
    T(r"\end{table}")
    tex = "\n".join(L) + "\n"

    # ---- notes and checks
    md = ["## tab:rq1-outcomes (Figures/eval-rq1-outcomes.tex; a `table`, was fig:rq1-outcomes)", "",
          f"Source: `{a.numbers}` (`vexds report paper` numbers.json, `seeds` rows of the synthetic kinds;"
          " forms = `forms`, variants = `obf_kept`/`obf_tried`/`obf_planned`, affected = `admitted`,"
          " L@v = `library`@`version`). Reason of a build with no admitted affected program: first failed check of its"
          " rejected SYNTH attempts, " + (f"from the stores `{a.stores}` (fig_rq1_rejections.read_stores)"
                                          if a.stores else "from numbers.json `rejection_causes`/`rejected_by`") + ".", "",
          "| L@v CVE | build | affected | CNP | VCNP | VCNIEP | VCCA | variants kept/built/planned |",
          "|---|---|---|---|---|---|---|---|", *rows_md, "",
          "Totals (admitted / built / planned):", ""]
    for b in x0:
        t = tot[b]
        md.append(f"- {b}: affected {t['aff'][0]}/{t['aff'][1]} seeds; " +
                  "; ".join(f"{k} {t[k][0]}/{t[k][1]}/{t[k][2]}" for k in FORMS) +
                  f"; variants kept {t['var'][0]}, built {t['var'][1]}, planned {t['var'][2]}")
    md.append(f"- all: affected {aff[0]}/{aff[1]}; mutations admitted {mut[0]}, built {mut[1]}, planned {mut[2]}, "
              f"rejected {rej}; variants kept {var[0]}, built {var[1]}, planned {var[2]}")
    if a.check_table:
        table, total = parse_table(a.check_table)
        bad = []
        for (lib, cve, b), r in by.items():
            t = table.get((lib, cve, b))
            if t is None:
                bad.append(f"{lib} {cve} {b}: not in the table")
                continue
            if not r["admitted"]:
                if t["forms"] is not None:
                    bad.append(f"{lib} {cve} {b}: no affected program here, the table has marks")
                continue
            if t["forms"] != r["forms"]:
                bad.append(f"{lib} {cve} {b}: forms {r['forms']} vs table {t['forms']}")
            if t["obf"] != f"{r['obf_kept']}/{r['obf_tried']}/{r['obf_planned']}":
                bad.append(f"{lib} {cve} {b}: variants vs table {t['obf']}")
        if len(table) != len(by):
            bad.append(f"{len(by)} builds here, {len(table)} rows in the table")
        want = (f"& {sum(tot[b]['CNP'][0] for b in x0)} & {sum(tot[b]['VCNP'][0] for b in x0)} & "
                f"{sum(tot[b]['VCNIEP'][0] for b in x0)} & {sum(tot[b]['VCCA'][0] for b in x0)} & "
                f"{var[0]}/{var[1]}/{var[2]} ")
        if want not in total or f"{aff[1]} builds" not in total:
            bad.append(f"total row: want `{want}` and `{aff[1]} builds` in `{total}`")
        md += ["", f"Check: every cell (forms, variants kept/built/planned, no-affected rows) and the total row "
               f"against `{a.check_table}`: matches tables/per-cve-synthetic.tex: "
               + ("yes" if not bad else "NO\n  - " + "\n  - ".join(bad))]
    fl.write(a.out, tex, a.notes, "\n".join(md) + "\n")


RW_KINDS = ("realworld-direct", "realworld-transitive")
RW_CAUSE_TEXT = {c: t.replace("consumer", "app") for _, items in rj.GROUPS for c, t in items}   # as fig:rq2-rejections


def app_plain(r: dict) -> str:
    """The app of a real-world seed: its alias (App A-D) or the seed id without commit, advisory id and build."""
    return r.get("alias") or re.sub(r"-(?:[0-9a-f]{7}-)?ghsa-[a-z0-9-]+$", "", r["seed_id"])


def app_name(r: dict) -> str:
    """app_plain as Table per-cve-realworld writes it: an alias as is, a named app in \\texttt."""
    return r["alias"] if r.get("alias") else r"\texttt{" + app_plain(r) + "}"


def parse_table_rw(path: Path) -> tuple[dict, str]:
    """(cve, app, build) -> {'forms': {...} or None, 'obf': 'k/b/p' or None} from per-cve-realworld.tex; + total."""
    out, cve, total = {}, None, ""
    for line in path.read_text().splitlines():
        s = line.strip()
        if s.startswith(r"\textbf{Total}"):
            total = s
            continue
        if not s.startswith(("CVE-", "&")):
            continue
        cells = [c.strip() for c in s.rstrip("\\").split("&")]
        if len(cells) < 5 or cells[2] not in ("direct", "transitive"):
            continue
        if cells[0]:
            cve = cells[0].split()[0]
        if r"\multicolumn{7}" in s:
            out[(cve, cells[1], cells[2])] = {"forms": None, "obf": None}
            continue
        out[(cve, cells[1], cells[2])] = {"forms": {k: TABLE_MARK[c] for k, c in zip(FORMS, cells[4:8])}, "obf": cells[8]}
    return out, total


def realworld(a) -> None:
    """tab:rq2-outcomes: one row per real-world seed (app and build), grouped by CVE."""
    if a.stores:
        raise SystemExit("--part realworld takes the reasons from numbers.json (the stores lack the reused seeds' "
                         "SYNTH attempts); drop --stores")
    seeds = sorted((r for r in fl.load(a.numbers)["seeds"] if r["kind"] in RW_KINDS),
                   key=lambda r: (r["cve"], r["build"], r["seed_id"]))      # the order of Table per-cve-realworld
    libs = {}
    for r in seeds:
        libs.setdefault(r["cve"], r["library"])
        if libs[r["cve"]] != r["library"]:
            raise SystemExit(f"{r['cve']}: two libraries")

    # ---- geometry (cm)
    cvew, appw, buildw = 3.3, 2.0, 1.35
    cw = [1.1, 0.85, 0.85, 0.85, 0.85, 0.95]       # affected, CNP, VCNP, VCNIEP, VCCA, variants
    blockw = sum(cw)
    xa_, xb_ = cvew, cvew + appw                    # app and build columns
    x0 = cvew + appw + buildw
    c = [x0 + sum(cw[:i]) + cw[i] / 2 for i in range(6)]
    W = x0 + blockw
    pitch = 0.34
    L = [short(fl.header("fig_rq1_outcomes.py")).rstrip("\n"),
         short(r"% Source: the `seeds` rows of " + str(a.numbers) + " (real-world kinds); reasons from their"
               " `rejection_causes`. Apps A-D by the numbers.json `alias`."),
         r"\begin{table}[tbp]",
         r"  \caption{\jawed{What the pipeline built from each real-world seed: one row per app and build"
         r" (11 seeds of 10 apps; \texttt{featurebyte} is the seed of a direct and of a transitive build), grouped by CVE."
         r" Apps that are live and unpatched are not named (App~A--D, as in Table~\ref{tab:per-cve-realworld})."
         r" The app is given, so \textsc{SYNTH} writes only the PoC."
         r" A mutation is either built and then admitted or rejected by $V$, or not built: it does not apply to the app,"
         r" or the seed skips it; every variant that was built kept its parent's label. A grey band marks a build with no"
         r" admitted \textsf{affected} program and gives the reason: the first failed check of its rejected \textsc{SYNTH}"
         r" attempts (Figure~\ref{fig:rq2-rejections}). The \textsc{SYNTH} attempts come from the build that produced"
         r" the admitted PoC, for some seeds an earlier build than the one that re-verified it.}}",
         r"  \label{tab:rq2-outcomes}",
         r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    top = 0.0
    xa2, xb2 = c[1] - 0.4, c[4] + 0.4
    T(f"    \\node[black!70] at ({fl.f((xa2 + xb2) / 2)},{fl.f(top + 0.6)}) {{\\textsf{{not\\_affected}} mutations}};")
    T(f"    \\draw[black!40, line width=0.3pt] ({fl.f(xa2)},{fl.f(top + 0.47)}) -- ({fl.f(xb2)},{fl.f(top + 0.47)});")
    heads = [r"\textsf{affected}", r"\textsf{CNP}", r"\textsf{VCNP}", r"\textsf{VCNIEP}", r"\textsf{VCCA}", "variants"]
    for i, h in enumerate(heads):
        T(f"    \\node at ({fl.f(c[i])},{fl.f(top + 0.27)}) {{{h}}};")
    for x, h in ((0, r"CVE (\textsf{library})"), (xa_, "app"), (xb_, "build")):
        T(f"    \\node[anchor=west, inner xsep=1pt] at ({fl.f(x)},{fl.f(top + 0.27)}) {{{h}}};")
    T(f"    \\draw[black, line width=0.5pt] (0,{fl.f(top + 0.1)}) -- ({fl.f(W)},{fl.f(top + 0.1)});")

    tot = {b: {"aff": [0, 0], **{k: [0, 0, 0] for k in FORMS}, "var": [0, 0, 0]} for b in ("direct", "transitive")}
    rows_md = []
    y = top - pitch / 2 - 0.05
    prev_cve = None
    for i, r in enumerate(seeds):
        b = r["build"]
        if prev_cve is not None and r["cve"] != prev_cve:
            T(f"    \\draw[black!35, line width=0.3pt] (0,{fl.f(y + pitch / 2)}) -- ({fl.f(W)},{fl.f(y + pitch / 2)});")
        if i % 2 == 1:
            T(f"    \\fill[black!5] (0,{fl.f(y + pitch / 2)}) rectangle ({fl.f(W)},{fl.f(y - pitch / 2)});")
        if r["cve"] != prev_cve:
            lib = r"\texttt{" + r["library"].replace("_", r"\_") + "}"
            T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(y)}) {{{r['cve']} ({lib})}};")
        prev_cve = r["cve"]
        app = app_name(r)
        T(f"    \\node[anchor=west, inner xsep=1pt] at ({fl.f(xa_)},{fl.f(y)}) {{{app}}};")
        T(f"    \\node[anchor=west, inner xsep=1pt] at ({fl.f(xb_)},{fl.f(y)}) {{{b}}};")
        tag = f"{r['cve']} {app_plain(r)} {r['library']}@{r['version']}"
        tot[b]["aff"][1] += 1
        if not r["admitted"]:
            T(mark("rejected", c[0], y))
            xa, xb = c[1] - cw[1] / 2 + 0.06, W - 0.06
            T(f"    \\fill[black!12] ({fl.f(xa)},{fl.f(y + 0.13)}) rectangle ({fl.f(xb)},{fl.f(y - 0.13)});")
            causes = list(r["rejection_causes"])
            why = reason_rw(causes)
            T(f"    \\node[black!80, font=\\sffamily\\scriptsize\\itshape] at ({fl.f((xa + xb) / 2)},{fl.f(y)}) {{{why}}};")
            rows_md.append(f"| {tag} | {b} | not admitted: {why} (causes: "
                           f"{', '.join(f'{x} x{causes.count(x)}' for x in dict.fromkeys(causes))}) | - | - | - | - | - |")
            y -= pitch
            continue
        tot[b]["aff"][0] += 1
        T(mark("yes", c[0], y))
        for j, k in enumerate(FORMS):
            o = r["forms"][k]
            T(mark(o, c[j + 1], y))
            t = tot[b][k]
            t[2] += 1
            if o in ("yes", "rejected"):
                t[1] += 1
            if o == "yes":
                t[0] += 1
        kept, built, planned = r["obf_kept"], r["obf_tried"], r["obf_planned"]
        for j, v in enumerate((kept, built, planned)):
            tot[b]["var"][j] += v
        T(f"    \\node at ({fl.f(c[5])},{fl.f(y)}) {{{kept}\\textcolor{{black!55}}{{/{planned}}}}};")
        rows_md.append(f"| {tag} | {b} | admitted | " + " | ".join(r["forms"][k] for k in FORMS) +
                       f" | {kept}/{built}/{planned} |")
        y -= pitch
    # totals: one line per build, then all
    ybar = y + pitch / 2 - 0.03
    T(f"    \\draw[black, line width=0.5pt] (0,{fl.f(ybar)}) -- ({fl.f(W)},{fl.f(ybar)});")
    y = ybar - 0.22
    for b in ("direct", "transitive"):
        t = tot[b]
        T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(y)}) {{admitted / built}};")
        T(f"    \\node[anchor=west, inner xsep=1pt] at ({fl.f(xb_)},{fl.f(y)}) {{{b}}};")
        cells = [f"{t['aff'][0]}/{t['aff'][1]}"] + [f"{t[k][0]}/{t[k][1]}" for k in FORMS]
        for j, s_ in enumerate(cells):
            T(f"    \\node at ({fl.f(c[j])},{fl.f(y)}) {{{s_}}};")
        T(f"    \\node at ({fl.f(c[5])},{fl.f(y)}) {{{t['var'][0]}\\textcolor{{black!55}}{{/{t['var'][2]}}}}};")
        y -= pitch
    B = ("direct", "transitive")
    aff = [sum(tot[b]["aff"][i] for b in B) for i in (0, 1)]
    mut = [sum(tot[b][k][i] for b in B for k in FORMS) for i in (0, 1, 2)]
    var = [sum(tot[b]["var"][i] for b in B) for i in (0, 1, 2)]
    napps = len({app_name(r) for r in seeds})
    y -= 0.02
    T(f"    \\node[anchor=west, inner xsep=1pt] at (0,{fl.f(y)}) {{All {aff[1]} builds ({napps} apps): \\textsf{{affected}}"
      f" program admitted for {aff[0]}; mutations {mut[2]} planned, {mut[1]} built, {mut[0]} admitted;"
      f" variants {var[2]} planned, {var[1]} built, {var[0]} kept.}};")
    # legend, two lines: the marks, then variants and the grey band
    y -= 0.42
    items = [("yes", "admitted"), ("rejected", "rejected by $V$"), ("skip", "skipped by the seed"),
             ("refused", "not built: does not apply to the app")]
    prev = None
    for i, (k, txt) in enumerate(items):
        at = f"(0.1,{fl.f(y)})" if prev is None else f"($({prev}.east)+(0.32,0)$)"
        T(f"    \\coordinate (lgm{i}) at {at};")
        T("    " + mark(k, f"(lgm{i})"))
        T(f"    \\node[anchor=west, inner xsep=2pt] (lg{i}) at ($(lgm{i})+(0.08,0)$) {{{txt}}};")
        prev = f"lg{i}"
    y -= 0.36
    T(f"    \\node[anchor=west, inner xsep=1pt] (lgv) at (0,{fl.f(y)}) {{variants: kept\\textcolor{{black!55}}{{/planned}}}};")
    T(r"    \fill[black!12] ($(lgv.east)+(0.3,-0.11)$) rectangle ($(lgv.east)+(0.6,0.11)$);")
    T(r"    \node[anchor=west, inner xsep=2pt] at ($(lgv.east)+(0.65,0)$) {no \textsf{affected} program: why};")
    T(r"  \end{tikzpicture}")
    T(r"\end{table}")
    tex = "\n".join(L) + "\n"

    # ---- notes and checks
    md = ["## tab:rq2-outcomes (Figures/eval-rq2-outcomes.tex; `--part realworld`)", "",
          f"Source: `{a.numbers}` (`vexds report paper` numbers.json of RQ2, `seeds` rows of kinds {', '.join(RW_KINDS)};"
          " forms = `forms` (refused = does not apply, shown --), variants = `obf_kept`/`obf_tried`/`obf_planned`,"
          " affected = `admitted`). One row per seed (app and build), order (CVE, build, seed id) as Table"
          " per-cve-realworld. Reason of a build with no admitted affected program: `rejection_causes` (first failed"
          " check of its rejected SYNTH attempts).", "",
          "| CVE app L@v | build | affected | CNP | VCNP | VCNIEP | VCCA | variants kept/built/planned |",
          "|---|---|---|---|---|---|---|---|", *rows_md, "",
          "Totals (admitted / built / planned):", ""]
    for b in B:
        t = tot[b]
        md.append(f"- {b}: affected {t['aff'][0]}/{t['aff'][1]} seeds; " +
                  "; ".join(f"{k} {t[k][0]}/{t[k][1]}/{t[k][2]}" for k in FORMS) +
                  f"; variants kept {t['var'][0]}, built {t['var'][1]}, planned {t['var'][2]}")
    md.append(f"- all ({napps} apps): affected {aff[0]}/{aff[1]}; mutations admitted {mut[0]}, built {mut[1]}, "
              f"planned {mut[2]}, rejected {mut[1] - mut[0]}; variants kept {var[0]}, built {var[1]}, planned {var[2]}")
    if a.check_table:
        table, total = parse_table_rw(a.check_table)
        bad = []
        for r in seeds:
            key = (r["cve"], app_name(r), r["build"])
            t = table.get(key)
            if t is None:
                bad.append(f"{key}: not in the table")
                continue
            if not r["admitted"]:
                if t["forms"] is not None:
                    bad.append(f"{key}: no affected program here, the table has marks")
                continue
            if t["forms"] != r["forms"]:
                bad.append(f"{key}: forms {r['forms']} vs table {t['forms']}")
            if t["obf"] != f"{r['obf_kept']}/{r['obf_tried']}/{r['obf_planned']}":
                bad.append(f"{key}: variants vs table {t['obf']}")
        if len(table) != len(seeds):
            bad.append(f"{len(seeds)} seeds here, {len(table)} rows in the table")
        want = (f"& {sum(tot[b]['CNP'][0] for b in B)} & {sum(tot[b]['VCNP'][0] for b in B)} & "
                f"{sum(tot[b]['VCNIEP'][0] for b in B)} & {sum(tot[b]['VCCA'][0] for b in B)} & "
                f"{var[0]}/{var[1]}/{var[2]} ")
        if want not in total or f"{aff[1]} seeds" not in total:
            bad.append(f"total row: want `{want}` and `{aff[1]} seeds` in `{total}`")
        md += ["", f"Check: every cell (app name, forms, variants kept/built/planned, no-affected rows) and the total row "
               f"against `{a.check_table}`: matches tables/per-cve-realworld.tex: "
               + ("yes" if not bad else "NO\n  - " + "\n  - ".join(bad))]
    fl.write(a.out, tex, a.notes, rj.anonymize("\n".join(md) + "\n", seeds))


def reason_rw(causes: list[str]) -> str:
    """reason() with the real-world wording (app, not consumer)."""
    if not causes:
        raise SystemExit("a real-world build with no admitted affected program has no rejection_causes")
    out = []
    for c in sorted(set(causes), key=causes.index):
        k = causes.count(c)
        out.append(RW_CAUSE_TEXT[c] + (f" in all {k} attempts" if k == len(causes) and k > 1 else
                                       f" ({k} attempts)" if k > 1 else ""))
    return "; ".join(out)


if __name__ == "__main__":
    main()
