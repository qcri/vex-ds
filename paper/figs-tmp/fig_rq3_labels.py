"""fig:rq3-labels: where the generator's verdicts go, per true label, for the generator versions (released, fixes),
on the admitted synthetic samples (direct and transitive builds pooled) (replaces Fig. rq3-verdicts).

Inputs: one directory per version of `vexds report rq3` JSON (synthetic-direct.rq3.json, transitive-merged.rq3.json;
scopes.canonical.table6 = truth label x emitted label): --released, --fixes (one per figlib.VERSIONS).
Check (optional): --check-figure tables/rq3-verdicts.tex (released, per build).

python3 fig_rq3_labels.py --released DIR --fixes DIR --out Figures/eval-rq3-labels.tex \
    [--notes notes/rq3-labels.md] [--check-figure tables/rq3-verdicts.tex]
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import figlib as fl  # noqa: E402

SYN = ["synthetic-direct", "transitive-merged"]
# outcome categories, in bar order: (key, legend text, fill style, text colour inside the segment)
CATS = [("ok", "correct status and justification", "fill=black!80", "white"),
        ("reason", "correct status, wrong justification (RAWR)", "fill=figaccent", "white"),
        ("status", "wrong status", "fill=black!30", "black"),
        ("off", r"\textsf{Off}", "fill=white, postaction={pattern=north east lines, pattern color=black!45}", "black")]


def outcomes(cells: dict, label: str) -> dict:
    r = cells[label]
    tot = sum(r.values())
    if label == "affected":
        ok, off = r["affected"], r["Off"]
        return {"ok": ok, "reason": 0, "status": tot - ok - off, "off": off, "n": tot}
    ok, off, ws = r[label], r["Off"], r["affected"]
    return {"ok": ok, "reason": tot - ok - off - ws, "status": ws, "off": off, "n": tot}


def parse_verdicts(path: Path) -> list[dict]:
    """Rows of tables/rq3-verdicts.tex in order (A dir, A trans, CNP dir, ...): category -> count."""
    rows, cur, pending = [], {}, None
    for line in path.read_text().splitlines():
        m = re.search(r"\\fill\[rq(ok|reason|status|off)\]", line)
        if m:
            pending = m.group(1)
            continue
        m = re.search(r"\\node\[(?:white|black),font=\\tiny\\bfseries\] at \([^)]*\) \{(\d+)\}", line)
        if m and pending:
            cur[pending] = int(m.group(1))
            pending = None
            continue
        m = re.search(r"\{\$n=(\d+)\$\}", line)
        if m:
            cur["n"] = int(m.group(1))
            rows.append({k: cur.get(k, 0) for k in ("ok", "reason", "status", "off", "n")})
            cur, pending = {}, None
        elif pending and "\\node" in line:
            pending = None
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    for v, _ in fl.VERSIONS:
        ap.add_argument(f"--{v}", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--notes", type=Path)
    ap.add_argument("--check-figure", type=Path)
    a = ap.parse_args()

    per = {}                                          # (version, part, label) -> outcomes
    for v, _ in fl.VERSIONS:
        for part in SYN:
            cells = fl.load(getattr(a, v) / f"{part}.rq3.json")["scopes"]["canonical"]["table6"]["cells"]
            for lab, _ in fl.LABELS:
                per[(v, part, lab)] = outcomes(cells, lab)
    pooled = {(v, lab): {k: sum(per[(v, p, lab)][k] for p in SYN) for k in ("ok", "reason", "status", "off", "n")}
              for v, _ in fl.VERSIONS for lab, _ in fl.LABELS}

    # ---- geometry (cm)
    xlab, xver, x0, bw = 0.0, 1.35, 4.1, 9.2
    bh, vp, gp = 0.24, 0.3, 0.2
    L = [fl.header("fig_rq3_labels.py").rstrip("\n"),
         r"% Source: scopes.canonical.table6 of " + ", ".join(f"{p}.rq3.json" for p in SYN) + " in "
         + ", ".join(f"{v}={getattr(a, v)}" for v, _ in fl.VERSIONS),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    # legend on top
    prev = None
    for i, (k, txt, fill, _) in enumerate(CATS):
        at = f"({fl.f(x0)},0.55)" if prev is None else f"($({prev}.east)+(0.3,0)$)"
        T(f"    \\coordinate (lgc{i}) at {at};")
        T(f"    \\draw[{fill}, draw=black, line width=0.3pt] ($(lgc{i})+(0,-0.09)$) rectangle ($(lgc{i})+(0.3,0.09)$);")
        T(f"    \\node[anchor=west, inner xsep=2pt] (lgt{i}) at ($(lgc{i})+(0.3,0)$) {{{txt}}};")
        prev = f"lgt{i}"
    for t in (0, 0.25, 0.5, 0.75, 1):
        T(f"    \\draw[gridline] ({fl.f(x0 + t * bw)},0.3) -- ({fl.f(x0 + t * bw)},BOTTOM);")
    y = 0.05
    for lab, ltex in fl.LABELS:
        ytop_g = y
        for j, (v, _) in enumerate(fl.VERSIONS):
            yc = y - bh / 2
            o = pooled[(v, lab)]
            T(f"    \\node[v{v}] at ({fl.f(xver + 0.08)},{fl.f(yc)}) {{}};")
            T(f"    \\node[anchor=west, inner xsep=2pt] at ({fl.f(xver + 0.16)},{fl.f(yc)}) {{{fl.VSHORT[v]}}};")
            xa = x0
            for k, _, fill, tcol in CATS:
                w = bw * o[k] / o["n"] if o["n"] else 0
                if o[k]:
                    T(f"    \\draw[{fill}, draw=white, line width=0.6pt] ({fl.f(xa)},{fl.f(y)}) rectangle ({fl.f(xa + w)},{fl.f(y - bh)});")
                    if w >= 0.3:
                        bg = ", fill=white, inner sep=0.6pt" if k == "off" else ", inner sep=0pt"
                        T(f"    \\node[{tcol}, font=\\sffamily\\tiny\\bfseries{bg}] at ({fl.f(xa + w / 2)},{fl.f(yc)}) {{{o[k]}}};")
                xa += w
            T(f"    \\node[anchor=west, black!60, inner xsep=2pt] at ({fl.f(x0 + bw)},{fl.f(yc)}) {{$n={o['n']}$}};")
            y -= vp
        T(f"    \\node[anchor=west, inner xsep=0pt, font=\\sffamily\\footnotesize] at ({fl.f(xlab)},{fl.f((ytop_g + y + vp - bh) / 2)}) {{{ltex}}};")
        y -= gp
    ybot = y + gp - 0.02
    for t, s in ((0, "0"), (0.25, "25"), (0.5, "50"), (0.75, "75"), (1, r"100\,\%")):
        T(f"    \\node[black!60, anchor=north, inner sep=1.5pt] at ({fl.f(x0 + t * bw)},{fl.f(ybot)}) {{{s}}};")
    T(f"    \\node[black!60, anchor=north] at ({fl.f(x0 + bw / 2)},{fl.f(ybot - 0.25)}) {{share of the admitted samples with this label}};")
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Where the generator's verdicts go, per label of the admitted synthetic samples (direct and"
      r" transitive builds together), for the released generator and \emph{fixes}.}}")
    T(r"  \label{fig:rq3-labels}")
    T(r"\end{figure}")
    tex = "\n".join(L).replace("BOTTOM", fl.f(ybot)) + "\n"

    md = ["## fig:rq3-labels (Figures/eval-rq3-labels.tex)", "",
          "Source: `scopes.canonical.table6.cells` of `synthetic-direct.rq3.json` + `transitive-merged.rq3.json` in " +
          ", ".join(f"{v} = `{getattr(a, v)}`" for v, _ in fl.VERSIONS) +
          ". Categories: correct = emitted label equals the truth; RAWR = truth not_affected, emitted another "
          "not_affected justification; wrong status = truth affected emitted not_affected (any justification), or truth "
          "not_affected emitted affected; Off = column Off. Shown: direct + transitive pooled (per build in brackets).", "",
          "| label | version | correct | RAWR | wrong status | Off | n | (direct; transitive) |", fl.mdrule(8)]
    for lab, _ in fl.LABELS:
        for v, vn in fl.VERSIONS:
            o = pooled[(v, lab)]
            pb = "; ".join("/".join(str(per[(v, p, lab)][k]) for k in ("ok", "reason", "status", "off", "n")) for p in SYN)
            md.append(f"| {lab} | {vn} | {o['ok']} | {o['reason']} | {o['status']} | {o['off']} | {o['n']} | {pb} |")
    if a.check_figure:
        rows = parse_verdicts(a.check_figure)
        want = [per[("released", p, lab)] for lab, _ in fl.LABELS for p in SYN]
        bad = [f"row {i}: {w} vs figure {r}" for i, (w, r) in enumerate(zip(want, rows)) if w != r]
        if len(rows) != len(want):
            bad.append(f"{len(rows)} rows in the figure, {len(want)} here")
        md += ["", f"Check (released, per build and label, every segment and n, against `{a.check_figure}`): "
               "matches tables/rq3-verdicts.tex: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
        # correct-justification recall per label, as cited in the text (CNP 9/13, 13/15 ...): the 'ok' cells.
    fl.write(a.out, tex, a.notes, "\n".join(md) + "\n")


if __name__ == "__main__":
    main()
