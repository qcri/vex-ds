"""Fig. 13, fig:rq3-tradeoff: misses against false alarms, strict FNR over FPR, of the blueprint (NAT) and OWASP's
tool, one arrow per tool from released to fixes, on the samples both are scored on (CNP and VCNP samples dropped:
--skip-form 'cnp_*' 'vcnp_*'), admitted samples only (canonical scope). Two panels: synthetic (direct and
transitive builds pooled) and real-world. Port of paper-figs-tmp/fig_rq3_tradeoff.py (2026-11-28); same output
apart from the header lines.

Pooling: the rq3 JSONs are per part, so the synthetic rate adds the two parts' k and n (raw "k/n" fields of
scopes.canonical); its Wilson 95% interval is computed from the pooled counts (figlib.wilson, the formula of
`vexds report rq3`; each part's own interval in the JSON is asserted equal to figlib.wilson of its counts).
Reference marks: "always affected" (FPR 1, FNR 0), "always not_affected" (FPR 0, FNR 1), and the line
FNR + FPR = 1 on which a tool whose answer does not depend on the sample lies (it says affected with the same
probability q on every sample: FPR = q, FNR = 1 - q).

Inputs (keys of the inputs file; each `<tool>-<version>` is a folder of `vexds report rq3` JSON, <part>.rq3.json):
  nat-subset-released, nat-subset-fixes   the blueprint re-scored on OWASP's subset (script: --nat-released,
                                 --nat-fixes; the source line and notes still call them nat-released, nat-fixes)
  owasp-released, owasp-fixes    OWASP shipped/patched on its subset
  owasp-compare                  (optional check) COMPARE.md of the OWASP run: the per-part canonical strict FNR
                                 and FPR cells (script: --compare)
Every part's n must be the same for all four runs (same samples: FigureError otherwise).
"""
from __future__ import annotations

import re
from pathlib import Path

from vexds.evaluate.figures import figlib as fl
from vexds.evaluate.figures.inputs import FigureError, Inputs

NAME = "fig13-tradeoff"
PAPER_FILE = "Figures/eval-rq3-tradeoff.tex"         # where the paper keeps the output (informational)
KEY = {"nat": "nat-subset", "owasp": "owasp"}       # tool -> inputs-file key prefix
REQUIRED = [f"{KEY[t]}-{v}" for t, _ in fl.TOOLS for v, _ in fl.VERSIONS]
OPTIONAL = ["owasp-compare"]

PANELS = [("synthetic", ["synthetic-direct", "transitive-merged"], "synthetic, direct and transitive"),
          ("real", ["realworld-merged"], "real-world")]
METRICS = [("fnr", "strict FNR"), ("fpr", "FPR")]
WCOL = {"nat": "vexRule", "owasp": "vexOwFixes"}       # light whiskers, per tool (the crosses would hide the arrows)
ACOL = {"nat": "vexInkSoft", "owasp": "vexAccent"}      # arrow, per tool


def counts(sc: dict) -> dict:
    out = {}
    for key, _ in METRICS:
        k, n = fl.raw(sc[key]["raw"])
        if tuple(sc[key]["wilson95"]) != fl.wilson(k, n):
            raise FigureError(f"{key}: wilson95 {sc[key]['wilson95']} in the JSON != {fl.wilson(k, n)}")
        out[key] = (k, n)
    return out


def parse_compare(path: Path) -> dict:
    """COMPARE.md canonical rows: (part, tool, version) -> {column: cell}."""
    names = {"NAT released": ("nat", "released"), "NAT fixes": ("nat", "fixes"),
             "OWASP shipped": ("owasp", "released"), "OWASP patched": ("owasp", "fixes")}
    out, part, head = {}, None, None
    for line in path.read_text().splitlines():
        m = re.match(r"### (\S+)", line)
        if m:
            part = m.group(1)
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0] == "tool" and "scope" in cells:
            head = cells
            continue
        if head and len(cells) == len(head) and cells[0] in names and cells[1] == "canonical":
            out[(part,) + names[cells[0]]] = dict(zip(head, cells))
    return out


def build(inputs: Inputs) -> tuple[str, str]:
    src = {(t, v): inputs.get(f"{KEY[t]}-{v}") for t, _ in fl.TOOLS for v, _ in fl.VERSIONS}
    compare = inputs.opt("owasp-compare")

    per, nsamp = {}, {}                               # (tool, version, part) -> {fnr, fpr: (k, n)}
    for (t, v), d in src.items():
        for _, parts, _ in PANELS:
            for part in parts:
                sc = fl.load(d / f"{part}.rq3.json")["scopes"]["canonical"]
                nsamp.setdefault(part, sc["n"])
                if nsamp[part] != sc["n"]:
                    raise FigureError(f"{t} {v} {part}: n {sc['n']} != {nsamp[part]}")
                per[(t, v, part)] = counts(sc)
    pooled = {(t, v, pk): {key: tuple(sum(per[(t, v, p)][key][i] for p in parts) for i in (0, 1)) for key, _ in METRICS}
              for (t, v) in src for pk, parts, _ in PANELS}

    # ---- geometry (cm): two square panels side by side
    side, gap, x_first = 5.3, 1.5, 0.9
    YTITLE = 0.62 if fl.SHARE_SCALE == "percent" else 0.42   # y-axis title left of the tick labels (100 % is wider)
    L = [fl.header(NAME, inputs.command()).rstrip("\n"),
         r"% Source: scopes.canonical fnr, fpr of <part>.rq3.json (synthetic: direct and transitive k and n summed) in "
         + ", ".join(f"{t}-{v}={d}" for (t, v), d in src.items()),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + ", " + fl.TOOL_STYLES + "]"]
    T = L.append
    for pi, (pk, parts, ptitle) in enumerate(PANELS):
        ox = x_first + pi * (side + gap)
        sx = lambda u, ox=ox: ox + u * side          # noqa: E731
        sy = lambda u: u * side                      # noqa: E731
        n_tot = sum(nsamp[p] for p in parts)
        n_aff = pooled[("nat", "released", pk)]["fnr"][1]
        n_na = pooled[("nat", "released", pk)]["fpr"][1]
        for t_ in (0, 0.25, 0.5, 0.75, 1):
            T(f"    \\draw[gridline] ({fl.f(sx(t_))},0) -- ({fl.f(sx(t_))},{fl.f(sy(1))});")
            T(f"    \\draw[gridline] ({fl.f(sx(0))},{fl.f(sy(t_))}) -- ({fl.f(sx(1))},{fl.f(sy(t_))});")
        T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(0))},{fl.f(sy(1))}) -- ({fl.f(sx(0))},0) -- ({fl.f(sx(1))},0);")
        for t_ in (0, 0.5, 1):
            T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(t_))},0) -- ++(0,-0.06);")
            T(f"    \\node[{fl.TICK}] at ({fl.f(sx(t_))},-0.05) {{{fl.share_tick(t_, t_ == 1)}}};")
            T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(0))},{fl.f(sy(t_))}) -- ++(-0.06,0);")
            T(f"    \\node[vexMuted, anchor=east, inner sep=1.5pt] at ({fl.f(sx(0) - 0.05)},{fl.f(sy(t_))}) {{{fl.share_tick(t_, t_ == 1)}}};")
        T(f"    \\node[{fl.AXIS}, anchor=north] at ({fl.f(sx(0.5))},-0.32) {{FPR\\,$\\downarrow$ (of {n_na} \\textsf{{not\\_affected}})}};")
        T(f"    \\node[{fl.AXIS}, anchor=south, rotate=90] at ({fl.f(sx(0) - YTITLE)},{fl.f(sy(0.5))}) {{strict FNR\\,$\\downarrow$ "
          f"(of {n_aff} \\textsf{{affected}})}};")
        # panel titles on one baseline (anchor=base: a descender no longer lifts one title above the other)
        T(f"    \\node[anchor=base, {fl.TITLE}] at ({fl.f(sx(0.5))},{fl.f(sy(1) + 0.15)}) "
          f"{{{ptitle} {{\\mdseries\\color{{vexMuted}}$n={n_tot}$}}}};")
        # reference: the line of sample-independent answers and its two ends
        T(f"    \\draw[vexMuted, dashed, line width=0.4pt] ({fl.f(sx(0))},{fl.f(sy(1))}) -- ({fl.f(sx(1))},{fl.f(sy(0))});")
        T(f"    \\draw[vexInk, fill=white, line width=0.5pt] ({fl.f(sx(1) - 0.06)},{fl.f(sy(0) - 0.06)}) rectangle ++(0.12,0.12);")
        T(f"    \\node[anchor=south east, vexInkSoft, inner sep=1.5pt] at ({fl.f(sx(1) - 0.42)},{fl.f(sy(0) + 0.02)}) {{always \\textsf{{affected}}}};")
        T(f"    \\draw[vexInk, fill=white, line width=0.5pt] ({fl.f(sx(0) - 0.06)},{fl.f(sy(1) - 0.06)}) rectangle ++(0.12,0.12);")
        T(f"    \\node[anchor=north west, vexInkSoft, inner sep=1.5pt] at ({fl.f(sx(0) + 0.35)},{fl.f(sy(1) - 0.03)}) {{always \\textsf{{not\\_affected}}}};")
        # whiskers first, then arrows, then markers on top
        pts = {}
        for (t, v) in src:
            (kf, nf), (kp, np_) = pooled[(t, v, pk)]["fnr"], pooled[(t, v, pk)]["fpr"]
            x, y = kp / np_, kf / nf
            pts[(t, v)] = (x, y)
            (xl, xh), (yl, yh) = fl.wilson(kp, np_), fl.wilson(kf, nf)
            T(f"    \\draw[{WCOL[t]}, line width=0.5pt] ({fl.f(sx(xl))},{fl.f(sy(y))}) -- ({fl.f(sx(xh))},{fl.f(sy(y))});")
            T(f"    \\draw[{WCOL[t]}, line width=0.5pt] ({fl.f(sx(x))},{fl.f(sy(yl))}) -- ({fl.f(sx(x))},{fl.f(sy(yh))});")
        for t, _ in fl.TOOLS:
            (x1, y1), (x2, y2) = pts[(t, "released")], pts[(t, "fixes")]
            T(f"    \\draw[{ACOL[t]}, line width=0.9pt, -{{Stealth[length=4.5pt]}}, shorten <=2.6pt, shorten >=3.4pt] "
              f"({fl.f(sx(x1))},{fl.f(sy(y1))}) -- ({fl.f(sx(x2))},{fl.f(sy(y2))});")
        for (t, v), (x, y) in pts.items():
            T(f"    \\node[{fl.MSTYLE[(t, v)]}] at ({fl.f(sx(x))},{fl.f(sy(y))}) {{}};")
    # legend under both panels
    y = -1.05
    prev = None
    for t, tn in fl.TOOLS:
        for v, vn in fl.VERSIONS:
            at = f"({fl.f(x_first)},{fl.f(y)})" if prev is None else f"($({prev}.east)+(0.4,0)$)"
            j = f"{t}{v}"
            T(f"    \\coordinate (lgm{j}) at {at};")
            T(f"    \\node[{fl.MSTYLE[(t, v)]}] at ($(lgm{j})+(0.08,0)$) {{}};")
            T(f"    \\node[anchor=west, inner xsep=2pt] (lg{j}) at ($(lgm{j})+(0.16,0)$) {{{tn}, {fl.vtex(v)}}};")
            prev = f"lg{j}"
    T(f"    \\draw[vexMuted, dashed, line width=0.4pt] ($({prev}.east)+(0.4,0)$) -- ++(0.45,0) "
      r"node[anchor=west, vexInk, inner xsep=2pt] {answer independent of the sample};")
    T(r"  \end{tikzpicture}")
    npool = sum(nsamp[p] for p in PANELS[0][1])
    T(r"  \caption{\jawed{Misses against false alarms of the blueprint and OWASP's tool on the admitted samples both are"
      r" scored on (\textsf{affected}, \textsf{VCNIEP}, \textsf{VCCA}): " + str(npool) + r" synthetic samples, direct and"
      r" transitive builds pooled by adding their counts, and " + str(nsamp["realworld-merged"]) + r" real-world"
      r" samples. Each arrow goes from the released version to \emph{fixes}; whiskers give Wilson~95\% intervals."
      r" Strict FNR counts an \textsf{Off} answer on an \textsf{affected} sample as a miss. A tool whose answer does"
      r" not depend on the sample lies on the dashed line.}}")
    T(r"  \label{fig:rq3-tradeoff}")
    T(r"  \Description{Scatter plot in two panels, synthetic samples (direct and transitive builds pooled) and"
      r" real-world samples, of strict FNR (misses) against FPR (false alarms) for the blueprint and OWASP's tool,"
      r" each tool drawn as an arrow from its released version to its fixes version, with Wilson 95 percent"
      r" whiskers. A dashed diagonal marks where a tool whose answer does not depend on the sample would lie.}")
    T(r"\end{figure}")
    tex = fl.with_palette("\n".join(L) + "\n")

    vname = dict(fl.VERSIONS)
    md = ["## fig:rq3-tradeoff (Figures/eval-rq3-tradeoff.tex)", "",
          "Source: `scopes.canonical.fnr.raw` (strict FNR) and `fpr.raw` of `<part>.rq3.json` in " +
          ", ".join(f"{t} {vname[v]} = `{d}`" for (t, v), d in src.items()) +
          ". OWASP shipped = released, patched = fixes. CNP and VCNP samples dropped by the report "
          "(`--skip-form 'cnp_*' --skip-form 'vcnp_*'`). Synthetic = synthetic-direct + transitive-merged, k and n "
          "summed; Wilson 95% of the pooled counts computed here. Samples: " +
          ", ".join(f"{p} {n}" for p, n in nsamp.items()) + ".", "",
          "| panel | tool | version | strict FNR [Wilson95] | FPR [Wilson95] | per part (FNR; FPR) |", fl.mdrule(6)]
    for pk, parts, _ in PANELS:
        for t, tn in fl.TOOLS:
            for v, vn in fl.VERSIONS:
                cells = []
                for key, _ in METRICS:
                    k, n = pooled[(t, v, pk)][key]
                    lo, hi = fl.wilson(k, n)
                    cells.append(f"{k}/{n} = {k / n:.2f} [{lo:.2f}, {hi:.2f}]")
                pp = ", ".join(f"{p}: " + "; ".join(f"{per[(t, v, p)][key][0]}/{per[(t, v, p)][key][1]}" for key, _ in METRICS)
                               for p in parts)
                md.append(f"| {pk} | {tn} | {vn} | {cells[0]} | {cells[1]} | {pp} |")
    if compare:
        cmp_ = parse_compare(compare)
        bad = []
        for (t, v, part), got in per.items():
            row = cmp_.get((part, t, v))
            if row is None:
                bad.append(f"{part} {t} {v}: no row")
                continue
            for key, col in METRICS:
                if row[col] != f"{got[key][0]}/{got[key][1]}":
                    bad.append(f"{part} {t} {v} {key}: {got[key]} vs {row[col]}")
        md += ["", "Check (per part, canonical strict FNR and FPR, against `" + str(compare) + "`): matches COMPARE.md: "
               + ("yes" if not bad else "NO: " + "; ".join(bad))]
    return tex, "\n".join(md) + "\n"
