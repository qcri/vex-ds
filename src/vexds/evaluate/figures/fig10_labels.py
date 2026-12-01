"""Fig. 10, fig:rq3-labels: where the verdicts go, per true label, for the blueprint (NAT) and OWASP's tool, released
and fixes, on the admitted synthetic samples (direct and transitive builds pooled). Port of
paper-figs-tmp/fig_rq3_labels.py (2026-11-28, Jawed's two-panel option "BA"); same output apart from the header lines.

This is the template module of the package (README.md): constants, then `build(inputs) -> (tex, notes)`.

Inputs (keys of the inputs file; each `<tool>-<version>` is a folder of `vexds report rq3` JSON with
synthetic-direct.rq3.json and transitive-merged.rq3.json, read at scopes.canonical.table6 = truth x emitted label):
  nat-released, nat-fixes        the blueprint, all labels
  owasp-released, owasp-fixes    OWASP shipped/patched, scored without CNP and VCNP (no OWASP bars on those two)
  nat-subset-released, nat-subset-fixes   (optional check) the blueprint re-scored on OWASP's subset: its rows of
                                 the shared labels must equal those of nat-* (same samples, same verdicts)
  check-rq3-verdicts             (optional check) tables/rq3-verdicts.tex (blueprint released, per build)
The blueprint's and OWASP's n per shared label and build must be equal (asserted: FigureError).
"""
from __future__ import annotations

import re
from pathlib import Path

from vexds.evaluate.figures import figlib as fl
from vexds.evaluate.figures.inputs import FigureError, Inputs

NAME = "fig10-labels"
PAPER_FILE = "Figures/eval-rq3-labels.tex"           # where the paper keeps the output (informational)
REQUIRED = [f"{t}-{v}" for t in ("nat", "owasp") for v, _ in fl.VERSIONS]
OPTIONAL = [f"nat-subset-{v}" for v, _ in fl.VERSIONS] + ["check-rq3-verdicts"]

SYN = ["synthetic-direct", "transitive-merged"]
# outcome categories, in bar order: (key, legend text, fill style, text colour inside the segment)
# Colours (palette.tex, 2026-12-01): greys for the right status, a muted warm colour for the wrong one, so a grey
# never means "wrong" next to the figures where the light grey is the fixes version.
CATS = [("ok", "correct status and justification", "fill=vexOutCorrect", "white"),
        ("reason", "correct status, wrong justification (RAWR)",
         "fill=vexOutRawr, postaction={pattern=crosshatch dots, pattern color=white!70!vexOutRawr}", "white"),
        ("status", "wrong status", "fill=vexOutWrong", "black"),
        ("off", r"\textsf{Off}", "fill=white, postaction={pattern=north east lines, pattern color=vexOutOff}", "black")]
OWASP_LABELS = ["affected", "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary"]
KEYS = ("ok", "reason", "status", "off", "n")


def outcomes(cells: dict, label: str) -> dict:
    """One truth row of table6 -> correct / RAWR / wrong status / Off counts and n."""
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


def _cells(d: Path, part: str) -> dict:
    return fl.load(d / f"{part}.rq3.json")["scopes"]["canonical"]["table6"]["cells"]


def build(inputs: Inputs) -> tuple[str, str]:
    src = {("nat", v): inputs.get(f"nat-{v}") for v, _ in fl.VERSIONS}
    src.update({("owasp", v): inputs.get(f"owasp-{v}") for v, _ in fl.VERSIONS})
    sub = {v: inputs.opt(f"nat-subset-{v}") for v, _ in fl.VERSIONS}
    if any(sub.values()) and not all(sub.values()):
        raise FigureError("nat-subset-*: give all of " + ", ".join(f"nat-subset-{v}" for v in sub) + " or none")
    check_figure = inputs.opt("check-rq3-verdicts")

    per = {}                                          # (tool, version, part, label) -> outcomes
    for (t, v), d in src.items():
        for part in SYN:
            cells = _cells(d, part)
            for lab, _ in fl.LABELS:
                if t == "nat" or lab in OWASP_LABELS:
                    per[(t, v, part, lab)] = outcomes(cells, lab)
    pooled = {(t, v, lab): {k: sum(per[(t, v, p, lab)][k] for p in SYN) for k in KEYS}
              for (t, v, p, lab) in per}
    for lab in OWASP_LABELS:                          # same samples: n per label and build equal for both tools
        for v, _ in fl.VERSIONS:
            for p in SYN:
                nn, no = per[("nat", v, p, lab)]["n"], per[("owasp", v, p, lab)]["n"]
                if nn != no:
                    raise FigureError(f"n differs: {lab} {v} {p}: blueprint {nn}, OWASP {no}")
    sub_bad = None
    if all(sub.values()):                             # the blueprint re-scored on OWASP's subset: same rows
        sub_bad = []
        for v, _ in fl.VERSIONS:
            for part in SYN:
                cells = _cells(sub[v], part)
                for lab in OWASP_LABELS:
                    if outcomes(cells, lab) != per[("nat", v, part, lab)]:
                        sub_bad.append(f"{v} {part} {lab}")

    # ---- geometry (cm): two panels side by side, blueprint | OWASP's tool; the tool is named by the panel title,
    # so no marker colour is needed (the version is the row: released, fixes)
    xlab, xver, bw, pg = 0.0, 1.3, 4.85, 0.7        # label column, version column, panel width, gap between panels
    px = {"nat": 2.75, "owasp": 2.75 + bw + pg}       # left edge of each panel
    xn = px["owasp"] + bw                             # n column (same n for both tools on the shared labels)
    bh, vp, gp = 0.24, 0.3, 0.2                       # bar, bar pitch, gap between labels
    L = [fl.header(NAME, inputs.command()).rstrip("\n"),
         r"% Source: scopes.canonical.table6 of " + ", ".join(f"{p}.rq3.json" for p in SYN) + " in "
         + ", ".join(f"{t}-{v}={d}" for (t, v), d in src.items()),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    # light bands behind every other label (as the row bands of Figs. 11, 12, 14), then the grid, then the bars
    y = 0.05
    for i, (lab, _) in enumerate(fl.LABELS):
        yb = y - (len(fl.VERSIONS) - 1) * vp - bh
        if i % 2 == 0:
            T(f"    \\fill[rowband] ({fl.f(xlab)},{fl.f(y + gp / 2)}) rectangle ({fl.f(xn + 0.75)},{fl.f(yb - gp / 2)});")
        y -= len(fl.VERSIONS) * vp + gp
    for t, tn in fl.TOOLS:                            # panel titles
        T(f"    \\node[anchor=base, {fl.TITLE}, inner sep=1pt] at ({fl.f(px[t] + bw / 2)},0.4) {{{tn}}};")
        for g in (0, 0.25, 0.5, 0.75, 1):
            T(f"    \\draw[gridline] ({fl.f(px[t] + g * bw)},0.25) -- ({fl.f(px[t] + g * bw)},BOTTOM);")
    y = 0.05
    for lab, ltex in fl.LABELS:
        ytop_g = y
        for v, _ in fl.VERSIONS:
            yc = y - bh / 2
            T(f"    \\node[anchor=west, inner xsep=0pt] at ({fl.f(xver)},{fl.f(yc)}) {{{fl.vtex(v)}}};")
            for t, _ in fl.TOOLS:
                if (t, v, lab) not in pooled:
                    continue
                o = pooled[(t, v, lab)]
                xa = px[t]
                for k, _, fill, tcol in CATS:
                    w = bw * o[k] / o["n"] if o["n"] else 0
                    if o[k]:
                        T(f"    \\draw[{fill}, draw=white, line width=0.6pt] ({fl.f(xa)},{fl.f(y)}) rectangle ({fl.f(xa + w)},{fl.f(y - bh)});")
                        if w >= 0.15:
                            bg = {"off": ", fill=white, inner sep=0.5pt", "reason": ", fill=vexOutRawr, inner sep=0.5pt"}.get(k, ", inner sep=0pt")
                            T(f"    \\node[{tcol}, font=\\sffamily\\tiny\\bfseries{bg}] at ({fl.f(xa + w / 2)},{fl.f(yc)}) {{{o[k]}}};")
                    xa += w
            T(f"    \\node[anchor=west, {fl.AXIS}, inner xsep=2pt] at ({fl.f(xn)},{fl.f(yc)}) {{$n={pooled[('nat', v, lab)]['n']}$}};")
            y -= vp
        if lab not in OWASP_LABELS:                   # OWASP's tool is not scored on CNP and VCNP
            T(f"    \\node[vexMuted, font=\\sffamily\\scriptsize\\itshape] at ({fl.f(px['owasp'] + bw / 2)},{fl.f((ytop_g + y + vp - bh) / 2)}) {{not scored on this label}};")
        T(f"    \\node[anchor=west, inner xsep=0pt, font=\\sffamily\\footnotesize] at ({fl.f(xlab)},{fl.f((ytop_g + y + vp - bh) / 2)}) {{{ltex}}};")
        y -= gp
    ybot = y + gp - 0.02
    for t, _ in fl.TOOLS:
        for g in (0, 0.25, 0.5, 0.75, 1):
            T(f"    \\node[{fl.TICK}] at ({fl.f(px[t] + g * bw)},{fl.f(ybot)}) {{{fl.share_tick(g, g == 1)}}};")
    T(f"    \\node[{fl.AXIS}, anchor=north] at ({fl.f((px['nat'] + xn) / 2)},{fl.f(ybot - 0.25)}) {{share of the admitted samples with this label}};")
    # legend under the axis title, from the left edge of the bars (as in every data figure)
    prev = None
    for i, (k, txt, fill, _) in enumerate(CATS):
        at = f"({fl.f(px['nat'])},{fl.f(ybot - 0.95)})" if prev is None else f"($({prev}.east)+(0.3,0)$)"
        T(f"    \\coordinate (lgc{i}) at {at};")
        T(f"    \\draw[{fill}, draw=vexInk, line width=0.3pt] ($(lgc{i})+(0,-0.09)$) rectangle ($(lgc{i})+(0.3,0.09)$);")
        T(f"    \\node[anchor=west, inner xsep=2pt] (lgt{i}) at ($(lgc{i})+(0.3,0)$) {{{txt}}};")
        prev = f"lgt{i}"
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Where the verdicts of the blueprint and of OWASP's tool go, released and \emph{fixes}, per label"
      r" of the admitted synthetic samples, run 1 (direct and transitive builds together). OWASP's tool is not scored on"
      r" \textsf{CNP} and \textsf{VCNP} samples; on the other labels both tools see the same samples. A bar splits"
      r" the samples into: correct status and justification; RAWR, the correct \textsf{not\_affected} status with"
      r" another justification than the label's; wrong status; and \textsf{Off}, an output with no counterpart in"
      r" the labels (an abstention, no statement for the CVE, \textsf{fixed}, or a justification outside the CISA"
      r" vocabulary).}}")
    T(r"  \label{fig:rq3-labels}")
    T(r"  \Description{Stacked horizontal bar chart in two panels, the blueprint and OWASP's tool, with one bar per"
      r" version, released and fixes, for each label of the admitted synthetic samples. Each bar splits the samples"
      r" into correct status and justification, correct status with another justification (RAWR), wrong status, and"
      r" Off, an output with no counterpart in the labels; OWASP's tool is not scored on CNP and VCNP samples.}")
    T(r"\end{figure}")
    tex = fl.with_palette("\n".join(L).replace("BOTTOM", fl.f(ybot)) + "\n")

    md = ["## fig:rq3-labels (Figures/eval-rq3-labels.tex)", "",
          "Source: `scopes.canonical.table6.cells` of `synthetic-direct.rq3.json` + `transitive-merged.rq3.json` in " +
          ", ".join(f"{t} {v} = `{d}`" for (t, v), d in src.items()) +
          ". OWASP shipped = released, patched = fixes; OWASP scored without CNP and VCNP (`--skip-form`), so it has "
          "rows for affected, VCNIEP and VCCA only. Categories: correct = emitted label equals the truth; RAWR = truth "
          "not_affected, emitted another not_affected justification; wrong status = truth affected emitted not_affected "
          "(any justification), or truth not_affected emitted affected; Off = column Off. Shown: direct + transitive "
          "pooled (per build in brackets, ok/RAWR/wrong/Off/n).", "",
          "| label | tool | version | correct | RAWR | wrong status | Off | n | (direct; transitive) |", fl.mdrule(9)]
    for lab, _ in fl.LABELS:
        for t, tn in fl.TOOLS:
            for v, vn in fl.VERSIONS:
                if (t, v, lab) not in pooled:
                    continue
                o = pooled[(t, v, lab)]
                pb = "; ".join("/".join(str(per[(t, v, p, lab)][k]) for k in KEYS) for p in SYN)
                md.append(f"| {lab} | {tn} | {vn} | {o['ok']} | {o['reason']} | {o['status']} | {o['off']} | {o['n']} | {pb} |")
    md += ["", "Check (n per shared label and build, blueprint = OWASP, asserted): yes"]
    if sub_bad is not None:
        md += ["Check (the blueprint's rows of affected, VCNIEP, VCCA equal those of its re-scoring on OWASP's subset, `"
               + "`, `".join(str(sub[v]) for v, _ in fl.VERSIONS) + "`): matches nat-subset: "
               + ("yes" if not sub_bad else "NO: " + "; ".join(sub_bad))]
    if check_figure:
        rows = parse_verdicts(check_figure)
        want = [per[("nat", "released", p, lab)] for lab, _ in fl.LABELS for p in SYN]
        bad = [f"row {i}: {w} vs figure {r}" for i, (w, r) in enumerate(zip(want, rows)) if w != r]
        if len(rows) != len(want):
            bad.append(f"{len(rows)} rows in the figure, {len(want)} here")
        md += [f"Check (blueprint released, per build and label, every segment and n, against `{check_figure}`): "
               "matches tables/rq3-verdicts.tex: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
    return tex, "\n".join(md) + "\n"
