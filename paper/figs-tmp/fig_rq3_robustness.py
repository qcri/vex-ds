"""fig:rq3-robustness: paired status-flip rate under label-preserving obfuscation, per part and per label,
for the generator versions (released, fixes), with Wilson 95% intervals (replaces Table rq3-robustness and Fig. rq3-flips).

Inputs: one directory per version of `vexds report rq3` JSON (paired_flips of synthetic-direct, transitive-merged,
realworld-merged): --released, --fixes (one per figlib.VERSIONS).
Checks (optional): --check-table tables/rq3-robustness.tex, --check-figure tables/rq3-flips.tex (released),
--compare COMPARE-3way.txt (flips line, each version against its column; the third, fixes + search, not shown).

python3 fig_rq3_robustness.py --released DIR --fixes DIR --out Figures/eval-rq3-robustness.tex \
    [--notes notes/rq3-robustness.md] [--check-table T] [--check-figure F] [--compare C]
"""
import argparse
import math
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import figlib as fl  # noqa: E402

SYN = ["synthetic-direct", "transitive-merged"]


def main() -> None:
    ap = argparse.ArgumentParser()
    for v, _ in fl.VERSIONS:
        ap.add_argument(f"--{v}", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--notes", type=Path)
    ap.add_argument("--check-table", type=Path)
    ap.add_argument("--check-figure", type=Path)
    ap.add_argument("--compare", type=Path)
    a = ap.parse_args()

    pf = {(v, p): fl.load(getattr(a, v) / f"{p}.rq3.json")["paired_flips"] for v, _ in fl.VERSIONS for p, _ in fl.PARTS}
    part_rows = []                                   # (label tex, {version: (k, n)})
    for p, name in fl.PARTS:
        part_rows.append((name, {v: fl.raw(pf[(v, p)]["flip_rate"]["raw"]) for v, _ in fl.VERSIONS}))
    label_rows = []
    for lab, ltex in fl.LABELS:
        d = {}
        for v, _ in fl.VERSIONS:
            k = sum(pf[(v, p)]["per_label"][lab]["n_flips"] for p in SYN)
            n = sum(pf[(v, p)]["per_label"][lab]["n_pairs"] for p in SYN)
            d[v] = (k, n)
        label_rows.append((ltex, d))
    for v, _ in fl.VERSIONS:                          # report's intervals = ours
        for p, _ in fl.PARTS:
            k, n = fl.raw(pf[(v, p)]["flip_rate"]["raw"])
            assert tuple(pf[(v, p)]["flip_rate"]["wilson95"]) == fl.wilson(k, n)
    hi_max = max(fl.wilson(*kn)[1] for _, d in part_rows + label_rows for kn in d.values())
    xmax = math.ceil(hi_max * 5) / 5                  # axis end: next multiple of 0.2

    # ---- geometry (cm)
    panels = [("by part", part_rows, 2.45, 0.0), ("by label (synthetic, direct and transitive)", label_rows, 1.35, 7.75)]
    pw, rowh, off = 4.7, 0.62, 0.19
    L = [fl.header("fig_rq3_robustness.py").rstrip("\n"),
         r"% Source: paired_flips (flip_rate; per_label n_flips/n_pairs) of <part>.rq3.json in "
         + ", ".join(f"{v}={getattr(a, v)}" for v, _ in fl.VERSIONS),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    nrows = max(len(r) for _, r, _, _ in panels)
    ybot = -(nrows - 1) * rowh - rowh / 2 - 0.02
    ytop = rowh / 2 + 0.02
    for title, rows, labw, xl in panels:
        x0 = xl + labw
        sx = lambda t, x0=x0: x0 + t / xmax * pw       # noqa: E731
        yb = -(len(rows) - 1) * rowh - rowh / 2 - 0.02
        for i, (name, d) in enumerate(rows):
            yc = -i * rowh
            if i % 2 == 0:
                T(f"    \\fill[black!5] ({fl.f(xl)},{fl.f(yc + rowh / 2)}) rectangle ({fl.f(x0 + pw)},{fl.f(yc - rowh / 2)});")
            npairs = sorted({n for _, n in d.values()})
            nt = "=".join(str(n) for n in npairs)
            T(f"    \\node[anchor=west, inner xsep=1pt, align=left] at ({fl.f(xl)},{fl.f(yc)}) "
              f"{{{name}\\\\[-1pt]{{\\color{{black!60}}{nt} pairs}}}};")
        t = 0.0
        while t <= xmax + 1e-9:
            T(f"    \\draw[gridline] ({fl.f(sx(t))},{fl.f(ytop)}) -- ({fl.f(sx(t))},{fl.f(yb)});")
            T(f"    \\draw[black!60, line width=0.4pt] ({fl.f(sx(t))},{fl.f(yb)}) -- ++(0,-0.06);")
            T(f"    \\node[black!60, anchor=north, inner sep=1.5pt] at ({fl.f(sx(t))},{fl.f(yb - 0.05)}) {{{t:.1f}}};")
            t += 0.2
        T(f"    \\draw[black!60, line width=0.4pt] ({fl.f(sx(0))},{fl.f(yb)}) -- ({fl.f(sx(xmax))},{fl.f(yb)});")
        T(f"    \\node[anchor=south west, inner xsep=0pt, font=\\sffamily\\footnotesize] at ({fl.f(xl)},{fl.f(ytop)}) {{{title}}};")
        T(f"    \\node[black!60, anchor=north] at ({fl.f(sx(xmax / 2))},{fl.f(yb - 0.3)}) {{paired status-flip rate}};")
        for i, (name, d) in enumerate(rows):
            yc = -i * rowh
            for j, (v, _) in enumerate(fl.VERSIONS):
                k, n = d[v]
                lo, hi = fl.wilson(k, n)
                y = yc + fl.offsets(off)[j]
                T(f"    \\draw[whisker] ({fl.f(sx(lo))},{fl.f(y)}) -- ({fl.f(sx(hi))},{fl.f(y)});")
                T("    " + fl.marker(v, sx(k / n), y))
    # legend under the left panel's axis title
    y = ybot - 0.85 if len(part_rows) == nrows else -(len(part_rows) - 1) * rowh - rowh / 2 - 0.95
    prev = None
    for j, (v, vname) in enumerate(fl.VERSIONS):
        at = f"(0.05,{fl.f(y)})" if prev is None else f"($({prev})+(0,-0.32)$)"
        T(f"    \\coordinate (lgm{j}) at {at};")
        T(f"    \\node[v{v}] at ($(lgm{j})+(0.08,0)$) {{}};")
        T(f"    \\node[anchor=west, inner xsep=2pt, inner ysep=1pt] (lg{j}) at ($(lgm{j})+(0.16,0)$) {{{vname}}};")
        prev = f"lgm{j}"
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Robustness under obfuscation: the share of variants whose emitted status differs from that of"
      r" their admitted parent, per part and, on the synthetic part, per label, for the released generator and \emph{fixes}"
      r" (Wilson~95\% intervals).}}")
    T(r"  \label{fig:rq3-robustness}")
    T(r"\end{figure}")
    tex = "\n".join(L) + "\n"

    md = ["## fig:rq3-robustness (Figures/eval-rq3-robustness.tex)", "",
          "Source: `paired_flips` of `<part>.rq3.json` in " + ", ".join(f"{v} = `{getattr(a, v)}`" for v, _ in fl.VERSIONS) +
          ". Per part: `flip_rate.raw` (and its `wilson95`, asserted equal to ours). Per label: `per_label.<label>.n_flips` / "
          "`n_pairs`, summed over synthetic-direct and transitive-merged; Wilson interval computed here.", "",
          "| row | " + " | ".join(n for _, n in fl.VERSIONS) + " |", fl.mdrule(1 + len(fl.VERSIONS))]
    for name, d in part_rows + label_rows:
        md.append(f"| {name} | " + " | ".join(f"{k}/{n} [{fl.wilson(k, n)[0]:.2f}, {fl.wilson(k, n)[1]:.2f}]"
                                            for k, n in (d[v] for v, _ in fl.VERSIONS)) + " |")
    md.append("")
    md.append("Per label and build (" + " / ".join(n for _, n in fl.VERSIONS) + "): " + "; ".join(
        f"{lab} {p}: " + " / ".join(pf[(v, p)]["per_label"][lab]["flip_rate"]["raw"] for v, _ in fl.VERSIONS)
        for lab, _ in fl.LABELS for p in SYN))
    if a.check_table:
        bad = []
        rows = {"Synthetic, direct": "synthetic-direct", "Synthetic, transitive": "transitive-merged", "Real-world": "realworld-merged"}
        for line in a.check_table.read_text().splitlines():
            cells = [c.strip() for c in line.strip().rstrip("\\").split("&")]
            if cells[0] in rows:
                k, n = fl.raw(pf[("released", rows[cells[0]])]["flip_rate"]["raw"])
                lo, hi = fl.wilson(k, n)
                if cells[2] != f"${k}/{n}$ {{\\scriptsize[{lo:.2f},{hi:.2f}]}}" or cells[1] != str(n):
                    bad.append(f"{cells[0]}: {k}/{n} [{lo:.2f},{hi:.2f}] vs `{cells[1]}`, `{cells[2]}`")
        md += ["", f"Check (released, per part, against `{a.check_table}`): matches tables/rq3-robustness.tex: "
               + ("yes" if not bad else "NO: " + "; ".join(bad))]
    if a.check_figure:
        got = re.findall(r"at \(9\.1,[-0-9.]+\) \{\$(\d+/\d+)\$\}", a.check_figure.read_text())
        want = [pf[("released", p)]["per_label"][lab]["flip_rate"]["raw"] for lab, _ in fl.LABELS for p in SYN]
        md += [f"Check (released, status flips per label and build, against `{a.check_figure}`; the figure pools the two "
               "builds): matches tables/rq3-flips.tex: " + ("yes" if got == want else f"NO: {got} vs {want}")]
    if a.compare:
        bad = []
        for line in a.compare.read_text().splitlines():
            m = re.match(r"(\S+)\s+flips\s+(.*)", line)
            if not m:
                continue
            vals = [x.strip() for x in m.group(2).split("->")]
            for (v, _), g in zip(fl.VERSIONS, vals):
                if pf[(v, m.group(1))]["flip_rate"]["raw"] != g:
                    bad.append(f"{m.group(1)} {v}: {g}")
        md += ["Check (" + ", ".join(n for _, n in fl.VERSIONS) + f", per part, against `{a.compare}`): matches COMPARE-3way.txt: "
               + ("yes" if not bad else "NO: " + "; ".join(bad))]
    fl.write(a.out, tex, a.notes, "\n".join(md) + "\n")


if __name__ == "__main__":
    main()
