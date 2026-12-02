"""Fig. 14, fig:rq3-robustness: paired status-flip rate under label-preserving obfuscation, per part and per label,
for the blueprint (NAT) and OWASP's tool, released and fixes, on the pairs both are scored on (CNP and VCNP samples
dropped: --skip-form 'cnp_*' 'vcnp_*'), with Wilson 95% intervals. Port of paper-figs-tmp/fig_rq3_robustness.py
(2026-11-28, both tools), extended (2026-11-29, #163) with the run-to-run flip rate of the same variants next to the
obfuscation flip rate, per part, tool and version: open markers and dashed whiskers (`RERUN_WHY` says which count).

Inputs (keys of the inputs file; each `<tool>-<version>` is a folder of `vexds report rq3` JSON, paired_flips of
synthetic-direct, transitive-merged, realworld-merged):
  nat-subset-released, nat-subset-fixes   the blueprint re-scored on OWASP's subset (no CNP/VCNP)
  owasp-released, owasp-fixes             OWASP shipped/patched on its subset
  owasp-compare                           (optional check) COMPARE.md of the OWASP run: flips per part
  replicate-nat-released, replicate-nat-fixes, replicate-owasp-released, replicate-owasp-fixes
                                          #163 `vexds report rq3 --replicate` folders; read: subset/<part>.rq3.json,
                                          replicate_flips.scopes.held_out (plotted) and .canonical (notes only)
  replicate-compare                       (optional check) COMPARE.md of the #163 tables, subset section
The two tools' pairs per part and label must be equal, and the run-to-run pairs equal to them (asserted: FigureError).
"""
from __future__ import annotations

import math
import re

from vexds.evaluate.figures import figlib as fl
from vexds.evaluate.figures.inputs import FigureError, Inputs

NAME = "fig14-robustness"
PAPER_FILE = "Figures/eval-rq3-robustness.tex"       # where the paper keeps the output (informational)
REQUIRED = ([f"nat-subset-{v}" for v, _ in fl.VERSIONS] + [f"owasp-{v}" for v, _ in fl.VERSIONS]
            + [f"replicate-{t}-{v}" for t, _ in fl.TOOLS for v, _ in fl.VERSIONS])
OPTIONAL = ["owasp-compare", "replicate-compare"]

SYN = ["synthetic-direct", "transitive-merged"]
LABS = [(lab, t) for lab, t in fl.LABELS if lab in
        ("affected", "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary")]
RERUN_WHISKER, RERUN_MARK = ", densely dashed", ", fill=white"   # rerun: open marker, dashed whisker
LEGEND_KIND = [("", "", "obfuscation: a variant vs.\\ its parent, same run"),
               (RERUN_WHISKER, RERUN_MARK, "rerun: a variant vs.\\ itself in a second run of the same version (by part)")]
CMP_NAME = {("nat", "released"): "NAT released", ("nat", "fixes"): "NAT fixes",
            ("owasp", "released"): "OWASP shipped", ("owasp", "fixes"): "OWASP patched"}
KEY = {"nat": "nat-subset", "owasp": "owasp"}         # tool -> inputs key prefix
RERUN_SCOPE = "held_out"                              # replicate_flips scope plotted: the variants (COMPARE "twins")
RERUN_WHY = (
    "Which run-to-run count: `replicate_flips.scopes.held_out` of the subset JSON (COMPARE.md column \"run-to-run, "
    "twins\"): each variant's status in run 1 against the same variant's status in run 2, same version, same samples. "
    "An obfuscation flip compares two generator calls in run 1, one on the parent and one on its variant. If the "
    "obfuscation changed nothing the generator relies on, the call on the variant is one more draw on the parent's "
    "program, and the obfuscation flip rate is the chance that two calls on one program disagree. The variants' "
    "rerun estimates that chance on exactly the units of the obfuscation rate: the same variants, one comparison per "
    "pair, the same n ({pairs} here; asserted equal). The canonical rerun (`scopes.canonical`, "
    "\"run-to-run, canonical\") estimates the same chance on the parents, but counts each canonical sample once "
    "(a parent can have several variants, and unadmitted canonical samples are excluded) while the obfuscation rate "
    "counts each pair, so its n and its weights differ; it is listed below as a check, not plotted. `combined` pools "
    "both and is not used. The obfuscation flips themselves are run 1's (`paired_flips`); the replicate JSON's "
    "`paired_flips` (run 1 = the rows of record) must equal those plotted (check below).")


def build(inputs: Inputs) -> tuple[str, str]:
    src = {(t, v): inputs.get(f"{KEY[t]}-{v}") for t, _ in fl.TOOLS for v, _ in fl.VERSIONS}
    compare = inputs.opt("owasp-compare")
    series = list(src)                                # marker order within a row

    pf = {(t, v, p): fl.load(d / f"{p}.rq3.json")["paired_flips"] for (t, v), d in src.items() for p, _ in fl.PARTS}
    part_rows = []                                   # (label tex, {(tool, version): (k, n)})
    for p, name in fl.PARTS:
        part_rows.append((name, {s: fl.raw(pf[s + (p,)]["flip_rate"]["raw"]) for s in series}))
    label_rows = []
    for lab, ltex in LABS:
        d = {}
        for s in series:
            k = sum(pf[s + (p,)]["per_label"][lab]["n_flips"] for p in SYN)
            n = sum(pf[s + (p,)]["per_label"][lab]["n_pairs"] for p in SYN)
            d[s] = (k, n)
        label_rows.append((ltex, d))
    for name, d in part_rows + label_rows:            # same pairs for every tool and version
        if len({n for _, n in d.values()}) != 1:
            raise FigureError(f"pairs differ between tools or versions: {name}: {d}")
    for s in series:                                  # report's intervals = ours
        for p, _ in fl.PARTS:
            k, n = fl.raw(pf[s + (p,)]["flip_rate"]["raw"])
            if tuple(pf[s + (p,)]["flip_rate"]["wilson95"]) != fl.wilson(k, n):
                raise FigureError(f"wilson95 of {s} {p} differs from figlib.wilson({k}, {n})")
    # ---- run-to-run (#163): the same variants in run 1 and run 2, per part (subset JSON, no CNP/VCNP)
    rsrc = {(t, v): inputs.get(f"replicate-{t}-{v}") for t, _ in fl.TOOLS for v, _ in fl.VERSIONS}
    rcompare = inputs.opt("replicate-compare")
    rj = {(t, v, p): fl.load(d / "subset" / f"{p}.rq3.json") for (t, v), d in rsrc.items() for p, _ in fl.PARTS}
    rerun, canon = {}, {}                             # (tool, version, part) -> (k, n)
    for s in series:
        for (p, name), (_, d) in zip(fl.PARTS, part_rows):
            sc = rj[s + (p,)]["replicate_flips"]["scopes"]
            for scope, out in ((RERUN_SCOPE, rerun), ("canonical", canon)):
                k, n = fl.raw(sc[scope]["status_flip_rate"]["raw"])
                if (k, n) != (sc[scope]["n_status_flips"], sc[scope]["n_pairs"]):
                    raise FigureError(f"replicate_flips {scope} of {s} {p}: raw {k}/{n} vs n_status_flips/n_pairs")
                if tuple(sc[scope]["status_flip_rate"]["wilson95"]) != fl.wilson(k, n):
                    raise FigureError(f"wilson95 of the {scope} rerun of {s} {p} differs from figlib.wilson({k}, {n})")
                out[s + (p,)] = (k, n)
            if rerun[s + (p,)][1] != d[s][1]:
                raise FigureError(f"run-to-run pairs differ from the obfuscation pairs: {s} {p}: "
                                  f"{rerun[s + (p,)][1]} rerun, {d[s][1]} obfuscation")
    run1_bad = []                                     # replicate run 1 = the obfuscation flips plotted
    for s in series:
        for p, _ in fl.PARTS:
            a, b = rj[s + (p,)]["paired_flips"], pf[s + (p,)]
            fa = sorted((x["sample_id"], x["flip"]) for x in a.get("flipped_samples", []))
            fb = sorted((x["sample_id"], x["flip"]) for x in b.get("flipped_samples", []))
            la = {lab: (x["n_flips"], x["n_pairs"]) for lab, x in a.get("per_label", {}).items()}
            lb = {lab: (x["n_flips"], x["n_pairs"]) for lab, x in b.get("per_label", {}).items()}
            if a["flip_rate"]["raw"] != b["flip_rate"]["raw"] or fa != fb or la != lb:
                run1_bad.append(f"{s[0]} {s[1]} {p}: {a['flip_rate']['raw']} vs {b['flip_rate']['raw']}")
    hi_max = max([fl.wilson(*kn)[1] for _, d in part_rows + label_rows for kn in d.values()]
                 + [fl.wilson(*kn)[1] for kn in rerun.values()])
    xmax = math.ceil(hi_max * 5) / 5                  # axis end: next multiple of 0.2

    # ---- geometry (cm)
    panels = [("by part", part_rows, 2.45, 0.0), ("by label (synthetic, direct and transitive)", label_rows, 1.35, 7.75)]
    # panel width, row height, series pitch; obfuscation/rerun offset a quarter of the pitch, so a by-part row's eight
    # markers sit at one even pitch (0.18 cm, a marker's height) and none hides another where values coincide
    pw, rowh, gp = 4.7, 1.44, 0.36
    ip = gp / 4
    L = [fl.header(NAME, inputs.command()).rstrip("\n"),
         r"% Source: paired_flips (flip_rate; per_label n_flips/n_pairs) of <part>.rq3.json in "
         + ", ".join(f"{t}-{v}={d}" for (t, v), d in src.items()),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + ", " + fl.TOOL_STYLES + "]"]
    T = L.append
    nrows = max(len(r) for _, r, _, _ in panels)
    ybot = -(nrows - 1) * rowh - rowh / 2 - 0.02
    ytop = rowh / 2 + 0.02
    offs = [gp * (1.5 - j) for j in range(len(series))]
    for title, rows, labw, xl in panels:
        x0 = xl + labw
        sx = lambda t, x0=x0: x0 + t / xmax * pw       # noqa: E731
        yb = -(len(rows) - 1) * rowh - rowh / 2 - 0.02
        for i, (name, d) in enumerate(rows):
            yc = -i * rowh
            if i % 2 == 0:
                T(f"    \\fill[rowband] ({fl.f(xl)},{fl.f(yc + rowh / 2)}) rectangle ({fl.f(x0 + pw)},{fl.f(yc - rowh / 2)});")
            nt = next(iter(d.values()))[1]
            T(f"    \\node[anchor=west, inner xsep=1pt, align=left] at ({fl.f(xl)},{fl.f(yc)}) "
              f"{{{name}\\\\[-1pt]{{\\color{{vexMuted}}{nt} pairs}}}};")
        t = 0.0
        while t <= xmax + 1e-9:
            T(f"    \\draw[gridline] ({fl.f(sx(t))},{fl.f(ytop)}) -- ({fl.f(sx(t))},{fl.f(yb)});")
            T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(t))},{fl.f(yb)}) -- ++(0,-0.06);")
            T(f"    \\node[{fl.TICK}] at ({fl.f(sx(t))},{fl.f(yb - 0.05)}) {{{fl.share_tick(round(t, 6), t + 0.2 > xmax + 1e-9)}}};")
            t += 0.2
        T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(0))},{fl.f(yb)}) -- ({fl.f(sx(xmax))},{fl.f(yb)});")
        T(f"    \\node[anchor=base west, inner xsep=0pt, {fl.TITLE}] at ({fl.f(xl)},{fl.f(ytop + 0.12)}) {{{title}}};")
        T(f"    \\node[{fl.AXIS}, anchor=north] at ({fl.f(sx(xmax / 2))},{fl.f(yb - 0.3)}) {{paired status-flip rate}};")
        by_part = rows is part_rows
        for i, (name, d) in enumerate(rows):
            yc = -i * rowh
            for j, s in enumerate(series):
                wc = ", " + fl.WHISKER[s[0]]
                marks = [(d[s], yc + offs[j] + (ip if by_part else 0), "", "")]
                if by_part:                           # the rerun of the same variants, just below
                    marks.append((rerun[s + (fl.PARTS[i][0],)], yc + offs[j] - ip, RERUN_WHISKER, RERUN_MARK))
                for (k, n), y, wx, mx in marks:
                    lo, hi = fl.wilson(k, n)
                    T(f"    \\draw[whisker{wc}{wx}] ({fl.f(sx(lo))},{fl.f(y)}) -- ({fl.f(sx(hi))},{fl.f(y)});")
                    T(f"    \\node[{fl.MSTYLE[s]}{mx}] at ({fl.f(sx(k / n))},{fl.f(y)}) {{}};")
    # legend under both panels: line 1 tool and version (marker shape and colour), line 2 what is compared
    y = ybot - 0.95
    prev = None
    for s in series:
        at = f"(0.05,{fl.f(y)})" if prev is None else f"($({prev}.east)+(0.4,0)$)"
        j = "".join(s)
        T(f"    \\coordinate (lgm{j}) at {at};")
        T(f"    \\node[{fl.MSTYLE[s]}] at ($(lgm{j})+(0.08,0)$) {{}};")
        T(f"    \\node[anchor=west, inner xsep=2pt, inner ysep=1pt] (lg{j}) at ($(lgm{j})+(0.16,0)$) "
          f"{{{dict(fl.TOOLS)[s[0]]}, {fl.vtex(s[1])}}};")
        prev = f"lg{j}"
    y2 = y - 0.42
    prev = None
    for j, (wx, mx, txt) in enumerate(LEGEND_KIND):
        at = f"(0.05,{fl.f(y2)})" if prev is None else f"($({prev}.east)+(0.4,0)$)"
        T(f"    \\coordinate (lgk{j}) at {at};")
        T(f"    \\draw[whisker{wx}] (lgk{j}) -- ++(0.5,0);")
        T(f"    \\node[vreleased{mx}] at ($(lgk{j})+(0.25,0)$) {{}};")
        T(f"    \\node[anchor=west, inner xsep=2pt, inner ysep=1pt] (lgk{j}t) at ($(lgk{j})+(0.5,0)$) {{{txt}}};")
        prev = f"lgk{j}t"
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Robustness under obfuscation against run-to-run variation, for the blueprint and OWASP's tool,"
      r" released and \emph{fixes} (Wilson~95\% intervals). Filled markers: the share of variants whose emitted status"
      r" differs from that of their admitted parent, per part and, on the synthetic part, per label. Open markers"
      r" (per part only): the share of the same variants whose status differs between two runs of the same version on"
      r" the same samples; where the two rates of a series are close, obfuscation flips about as many verdicts as a"
      r" second run does. Both tools on the pairs both are scored on, without the"
      r" \textsf{CNP} and \textsf{VCNP} samples: " + "/".join(str(next(iter(d.values()))[1]) for _, d in part_rows)
      + r" pairs per part, where the text gives the blueprint's flips on all its pairs. OWASP's tool flips less,"
      r" consistent with a status that does not depend on the code the variants change (\S\ref{sec:rq3-robustness}).}}")
    T(r"  \label{fig:rq3-robustness}")
    T(r"  \Description{Dot plot with Wilson 95 percent intervals of the paired status-flip rate for the blueprint and"
      r" OWASP's tool, released and fixes, by part (left) and, on the synthetic part, by label (right): filled"
      r" markers give flips under obfuscation, a variant against its admitted parent, and open markers, by part only,"
      r" flips between two runs of the same version on the same samples. Where the two rates of a series are close,"
      r" obfuscation flips about as many verdicts as a second run does; OWASP's tool flips less.}")
    T(r"\end{figure}")
    tex = fl.with_palette("\n".join(L) + "\n")

    sname = {s: f"{dict(fl.TOOLS)[s[0]]} {dict(fl.VERSIONS)[s[1]]}" for s in series}
    md = ["## fig:rq3-robustness (Figures/eval-rq3-robustness.tex)", "",
          "Source: `paired_flips` of `<part>.rq3.json` in " + ", ".join(f"{sname[s]} = `{src[s]}`" for s in series) +
          ". OWASP shipped = released, patched = fixes; both tools without CNP and VCNP (`--skip-form`). Per part: "
          "`flip_rate.raw` (and its `wilson95`, asserted equal to ours). Per label: `per_label.<label>.n_flips` / "
          "`n_pairs`, summed over synthetic-direct and transitive-merged; Wilson interval computed here. Pairs per "
          "row equal for every tool and version (asserted).", "",
          "| row | " + " | ".join(sname[s] for s in series) + " |", fl.mdrule(1 + len(series))]
    for name, d in part_rows + label_rows:
        md.append(f"| {name} | " + " | ".join(f"{k}/{n} [{fl.wilson(k, n)[0]:.2f}, {fl.wilson(k, n)[1]:.2f}]"
                                            for k, n in (d[s] for s in series)) + " |")
    md.append("")
    md.append("Per label and build (" + " / ".join(sname[s] for s in series) + "): " + "; ".join(
        f"{lab} {p}: " + " / ".join(pf[s + (p,)]["per_label"][lab]["flip_rate"]["raw"] for s in series)
        for lab, _ in LABS for p in SYN))
    md += ["", "### Run-to-run flips (#163): open markers, by part", "",
           RERUN_WHY.format(pairs="/".join(str(d[series[0]][1]) for _, d in part_rows)), "",
           "Source: `replicate_flips.scopes` of `subset/<part>.rq3.json` in "
           + ", ".join(f"{sname[s]} = `{rsrc[s]}`" for s in series)
           + " (`vexds report rq3 --replicate`, run 1 = the rows of record, run 2 = the replicate). Plotted: "
           f"`{RERUN_SCOPE}.status_flip_rate` (`wilson95` asserted equal to ours). Cells: obfuscation (plotted, filled) "
           "/ rerun of the variants (plotted, open) / rerun of the canonical samples (not plotted).", "",
           "| part | " + " | ".join(sname[s] for s in series) + " |", fl.mdrule(1 + len(series))]
    for (p, name), (_, d) in zip(fl.PARTS, part_rows):
        md.append(f"| {name} | " + " | ".join(
            " / ".join(f"{k}/{n} [{fl.wilson(k, n)[0]:.2f}, {fl.wilson(k, n)[1]:.2f}]"
                       for k, n in (d[s], rerun[s + (p,)], canon[s + (p,)])) for s in series) + " |")
    md += ["", "Check (run-to-run pairs = obfuscation pairs, per part, tool and version, asserted): yes",
           "Check (`paired_flips` of the replicate JSON, run 1, equal those plotted: flip rate, per-label counts, "
           "flipped samples and directions): matches run 1: " + ("yes" if not run1_bad else "NO: " + "; ".join(run1_bad))]
    if rcompare:
        want = {(CMP_NAME[s], p): (pf[s + (p,)]["flip_rate"]["raw"], "/".join(map(str, canon[s + (p,)])),
                                   "/".join(map(str, rerun[s + (p,)]))) for s in series for p, _ in fl.PARTS}
        seen, rbad, in_sub = set(), [], False
        for line in rcompare.read_text().splitlines():
            if line.startswith("## "):
                in_sub = "subset" in line.lower()
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if in_sub and len(cells) >= 5 and (cells[0], cells[1]) in want:
                seen.add((cells[0], cells[1]))
                if tuple(cells[2:5]) != want[(cells[0], cells[1])]:
                    rbad.append(f"{cells[1]} {cells[0]}: {'/'.join(want[(cells[0], cells[1])])} vs {' '.join(cells[2:5])}")
        rbad += [f"{p} {t}: no row" for t, p in sorted(set(want) - seen)]
        md += [f"Check (obfuscation flips, run-to-run canonical and twins, per part, each tool and version, against "
               f"the subset section of `{rcompare}`): matches replicate COMPARE.md: "
               + ("yes" if not rbad else "NO: " + "; ".join(rbad))]
    if compare:
        bad, part, in_flips = [], None, False
        for line in compare.read_text().splitlines():
            m = re.match(r"### (\S+)", line)
            if m:
                part, in_flips = m.group(1), False
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells[:3] == ["tool", "pairs", "flips"]:
                in_flips = True
                continue
            if in_flips and len(cells) >= 3:
                for s in series:
                    if cells[0] == CMP_NAME[s] and pf[s + (part,)]["flip_rate"]["raw"] != cells[2]:
                        bad.append(f"{part} {cells[0]}: {pf[s + (part,)]['flip_rate']['raw']} vs {cells[2]}")
        md += ["", f"Check (flips per part, each tool and version, against `{compare}`): matches COMPARE.md: "
               + ("yes" if not bad else "NO: " + "; ".join(bad))]
    return tex, "\n".join(md) + "\n"
