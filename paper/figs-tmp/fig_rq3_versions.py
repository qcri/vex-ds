"""fig:rq3-versions: status-level metrics of the generator versions (released, fixes), per part, on the admitted
samples (canonical scope), with Wilson 95% intervals (replaces Table rq3-utility).

Inputs: one directory per version of `vexds report rq3` JSON (<part>.rq3.json for synthetic-direct,
transitive-merged, realworld-merged): --released, --fixes (one option per entry of figlib.VERSIONS).
Checks (optional): --check-table tables/rq3-utility.tex (released), --compare COMPARE-3way.txt (each version
shown against its column there; the file's third column, fixes + search, is not shown).

python3 fig_rq3_versions.py --released DIR --fixes DIR --out Figures/eval-rq3-versions.tex \
    [--notes notes/rq3-versions.md] [--check-table tables/rq3-utility.tex] [--compare COMPARE-3way.txt]
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import figlib as fl  # noqa: E402

# (key in the rq3 JSON canonical scope, panel title, short name in COMPARE-3way.txt)
METRICS = [("status_accuracy", r"status accuracy\,$\uparrow$", "acc"),
           ("fnr", r"FNR, strict\,$\downarrow$", "FNR"),
           ("fpr", r"FPR\,$\downarrow$", "FPR"),
           ("rawr", r"RAWR\,$\downarrow$", "RAWR"),
           ("off", r"\textsf{Off}\,$\downarrow$", "Off")]


def metric(scope: dict, key: str) -> tuple[int, int, tuple[float, float]]:
    if key == "off":                                  # share of outputs scored Off
        k, n = scope["n_off_out_of_vocab"], scope["n"]
        return k, n, fl.wilson(k, n)
    k, n = fl.raw(scope[key]["raw"])
    w = tuple(scope[key]["wilson95"])
    assert w == fl.wilson(k, n), (key, w, fl.wilson(k, n))
    return k, n, w


def main() -> None:
    ap = argparse.ArgumentParser()
    for v, _ in fl.VERSIONS:
        ap.add_argument(f"--{v}", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--notes", type=Path)
    ap.add_argument("--check-table", type=Path)
    ap.add_argument("--compare", type=Path)
    a = ap.parse_args()

    data = {}                                         # (version, part, metric) -> (k, n, (lo, hi))
    nsamp = {}
    for v, _ in fl.VERSIONS:
        for part, _ in fl.PARTS:
            sc = fl.load(getattr(a, v) / f"{part}.rq3.json")["scopes"]["canonical"]
            nsamp.setdefault(part, sc["n"])
            assert nsamp[part] == sc["n"], f"{v} {part}: n {sc['n']} != {nsamp[part]}"
            for key, _, _ in METRICS:
                data[(v, part, key)] = metric(sc, key)

    # ---- geometry (cm)
    labw, pw, gap = 2.55, 2.1, 0.32
    rowh, off = 0.75, 0.22
    L = [fl.header("fig_rq3_versions.py").rstrip("\n"),
         r"% Source: <part>.rq3.json (scopes.canonical) in " + ", ".join(f"{v}={getattr(a, v)}" for v, _ in fl.VERSIONS),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    ybot = -(len(fl.PARTS) - 1) * rowh - 0.48
    ytop = 0.48
    right = labw + len(METRICS) * pw + (len(METRICS) - 1) * gap
    for i, (part, name) in enumerate(fl.PARTS):
        yc = -i * rowh
        if i % 2 == 0:
            T(f"    \\fill[black!5] (0,{fl.f(yc + rowh / 2)}) rectangle ({fl.f(right)},{fl.f(yc - rowh / 2)});")
        T(f"    \\node[anchor=west, inner xsep=1pt, align=left] at (0,{fl.f(yc)}) {{{name}\\\\[-1pt]{{\\color{{black!60}}$n={nsamp[part]}$}}}};")
    for m, (key, title, _) in enumerate(METRICS):
        x0 = labw + m * (pw + gap)
        sx = lambda v: x0 + v * pw                    # noqa: E731
        for t in (0, 0.25, 0.5, 0.75, 1):
            T(f"    \\draw[gridline] ({fl.f(sx(t))},{fl.f(ytop)}) -- ({fl.f(sx(t))},{fl.f(ybot)});")
        T(f"    \\draw[black!60, line width=0.4pt] ({fl.f(sx(0))},{fl.f(ybot)}) -- ({fl.f(sx(1))},{fl.f(ybot)});")
        for t, s in ((0, "0"), (0.5, ".5"), (1, "1")):
            T(f"    \\draw[black!60, line width=0.4pt] ({fl.f(sx(t))},{fl.f(ybot)}) -- ++(0,-0.06);")
            T(f"    \\node[black!60, anchor=north, inner sep=1.5pt] at ({fl.f(sx(t))},{fl.f(ybot - 0.05)}) {{{s}}};")
        T(f"    \\node[anchor=south, font=\\sffamily\\footnotesize] at ({fl.f(sx(0.5))},{fl.f(ytop)}) {{{title}}};")
        for i, (part, _) in enumerate(fl.PARTS):
            yc = -i * rowh
            for j, (v, _) in enumerate(fl.VERSIONS):
                k, n, (lo, hi) = data[(v, part, key)]
                y = yc + fl.offsets(off)[j]
                T(f"    \\draw[whisker] ({fl.f(sx(lo))},{fl.f(y)}) -- ({fl.f(sx(hi))},{fl.f(y)});")
                T("    " + fl.marker(v, sx(k / n), y))
    # legend, centred under the panels
    y = ybot - 0.62
    prev = None
    for j, (v, vname) in enumerate(fl.VERSIONS):
        at = f"({fl.f(labw)},{fl.f(y)})" if prev is None else f"($({prev}.east)+(0.45,0)$)"
        T(f"    \\coordinate (lgm{j}) at {at};")
        T(f"    \\node[v{v}] at (lgm{j}) {{}};")
        T(f"    \\node[anchor=west, inner xsep=2pt] (lg{j}) at ($(lgm{j})+(0.08,0)$) {{{vname}}};")
        prev = f"lg{j}"
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Scores of the two generator versions, released and \emph{fixes} (its six defects fixed),"
      r" on the admitted samples of each part (variants excluded): point estimate and Wilson~95\% interval. Arrows"
      r" give the better direction.}}")
    T(r"  \label{fig:rq3-versions}")
    T(r"\end{figure}")
    tex = "\n".join(L) + "\n"

    md = ["## fig:rq3-versions (Figures/eval-rq3-versions.tex)", "",
          "Source: `scopes.canonical` of `<part>.rq3.json` in " +
          ", ".join(f"{v} = `{getattr(a, v)}`" for v, _ in fl.VERSIONS) +
          ". Off = `n_off_out_of_vocab`/`n`, its Wilson interval computed here (same formula as the report; the "
          "report's own intervals for the other metrics are asserted equal to it).", "",
          "| part | metric | " + " | ".join(n for _, n in fl.VERSIONS) + " |", fl.mdrule(2 + len(fl.VERSIONS))]
    for part, pname in fl.PARTS:
        for key, _, short in METRICS:
            cells = []
            for v, _ in fl.VERSIONS:
                k, n, (lo, hi) = data[(v, part, key)]
                cells.append(f"{k}/{n} [{lo:.2f}, {hi:.2f}]")
            md.append(f"| {pname} (n={nsamp[part]}) | {short} | " + " | ".join(cells) + " |")
    if a.check_table:
        txt = a.check_table.read_text().splitlines()
        rows = {"Synthetic, direct": "synthetic-direct", "Synthetic, transitive": "transitive-merged",
                "Real-world": "realworld-merged"}
        cols = {"status_accuracy": 2, "fnr": 3, "fpr": 5, "rawr": 6, "off": 7}
        bad = []
        for i, line in enumerate(txt):
            cells = [c.strip() for c in line.strip().rstrip("\\").split("&")]
            if cells[0] in rows:
                part = rows[cells[0]]
                ivals = [c.strip() for c in txt[i + 1].strip().rstrip("\\").split("&")]
                for key, c in cols.items():
                    k, n, (lo, hi) = data[("released", part, key)]
                    if cells[c] != f"${k}/{n}$":
                        bad.append(f"{part} {key}: {k}/{n} vs table {cells[c]}")
                    if key != "off" and ivals[c] != f"{{\\scriptsize[{lo:.2f},{hi:.2f}]}}":
                        bad.append(f"{part} {key}: [{lo:.2f},{hi:.2f}] vs table {ivals[c]}")
        md += ["", f"Check (released: counts and Wilson intervals against `{a.check_table}`; Off has no interval there): "
               "matches tables/rq3-utility.tex: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
    if a.compare:
        bad = []
        part_of = {"synthetic-direct": "synthetic-direct", "transitive-merged": "transitive-merged",
                   "realworld-merged": "realworld-merged"}
        for line in a.compare.read_text().splitlines():
            m = re.match(r"(\S+)\s+canonical\s+n=\s*(\d+)\s*\|(.*)", line)
            if not m or m.group(1) not in part_of:
                continue
            part = part_of[m.group(1)]
            for seg in m.group(3).split("|"):
                seg = seg.strip()
                name, _, vals = seg.partition(" ")
                key = {"acc": "status_accuracy", "FNR": "fnr", "FPR": "fpr", "RAWR": "rawr", "Off": "off"}.get(name)
                if not key:
                    continue
                got = [x.strip() for x in vals.split("->")]
                for (v, _), g in zip(fl.VERSIONS, got):
                    k, n, _w = data[(v, part, key)]
                    if g not in (f"{k}/{n}", str(k)):
                        bad.append(f"{part} {key} {v}: {k}/{n} vs {g}")
        md += ["Check (" + ", ".join(n for _, n in fl.VERSIONS) + f", canonical, against `{a.compare}`): "
               "matches COMPARE-3way.txt: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
    fl.write(a.out, tex, a.notes, "\n".join(md) + "\n")


if __name__ == "__main__":
    main()
