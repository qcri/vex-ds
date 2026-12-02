"""Fig. 12, fig:rq3-versions: status-level metrics of the two versions (released, fixes), per part, on the admitted
samples (canonical scope), with Wilson 95% intervals (replaces Table rq3-utility), for the blueprint (NAT) and
OWASP's tool. Port of paper-figs-tmp/fig_rq3_versions.py (2026-11-26, the run of record with featurebyte direct),
extended with OWASP's tool (Jawed, PDF comment p. 47: "can we have double fig for the OWASP also").

Layout: two blocks, one under the other, the tool named by the block's title (as Fig. 10, no colour): the blueprint
block is the script's figure, line for line (plus its title); OWASP's block is the same block (same five metric
columns, same [0, 1] axes, same markers: released circle, fixes triangle) inside a TikZ scope shifted down, so a
metric of the two tools is read down one column. OWASP "shipped" = released, "patched" = fixes.

Inputs (keys of the inputs file; each `<tool>-<version>` is a folder of `vexds report rq3` JSON with
synthetic-direct.rq3.json, transitive-merged.rq3.json and realworld-merged.rq3.json, read at scopes.canonical):
  nat-fbd-released, nat-fbd-fixes   the blueprint, all admitted samples (script: --released, --fixes)
  owasp-released, owasp-fixes       OWASP's tool on its subset (no CNP, VCNP samples: affected, VCNIEP, VCCA)
  fig12-blueprint-released, fig12-blueprint-fixes
                                    (optional, both or none) the OPTION "blueprint on OWASP's subset": the blueprint
                                    block reads these folders instead of nat-fbd-* (point them at the nat-subset-*
                                    folders, `vexds report rq3 --skip-form 'cnp_*' --skip-form 'vcnp_*'`), so both
                                    blocks show the same samples; n per part must then equal OWASP's (FigureError).
                                    Without them the blueprint block shows all its samples (the paper's figure).
  check-rq3-utility                 (optional check) tables/rq3-utility.tex, blueprint released on all samples
                                    (script: --check-table); not applicable with the option
  compare-3way                      (optional check) COMPARE-3way.txt, each version shown against its column
                                    (script: --compare; the data of record has none); not applicable with the option
  owasp-compare                     (optional check) COMPARE.md of the OWASP run: status accuracy, strict FNR, FPR
                                    and Off per part of OWASP's block (and, with the option, of the blueprint's)
"""
from __future__ import annotations

import re
from pathlib import Path

from vexds.evaluate.figures import figlib as fl
from vexds.evaluate.figures.inputs import FigureError, Inputs

NAME = "fig12-versions"
PAPER_FILE = "Figures/eval-rq3-versions.tex"         # where the paper keeps the output (informational)
REQUIRED = [f"{t}-{v}" for t in ("nat-fbd", "owasp") for v, _ in fl.VERSIONS]
OPTIONAL = [f"fig12-blueprint-{v}" for v, _ in fl.VERSIONS] + ["check-rq3-utility", "compare-3way", "owasp-compare"]

# (key in the rq3 JSON canonical scope, panel title, short name in COMPARE-3way.txt)
METRICS = [("status_accuracy", r"status accuracy\,$\uparrow$", "acc"),
           ("fnr", r"FNR, strict\,$\downarrow$", "FNR"),
           ("fpr", r"FPR\,$\downarrow$", "FPR"),
           ("rawr", r"RAWR\,$\downarrow$", "RAWR"),
           ("off", r"\textsf{Off}\,$\downarrow$", "Off")]
# metric -> column of COMPARE.md (the OWASP run's; it has no RAWR column)
OWASP_COMPARE_COLS = {"status_accuracy": "status acc", "fnr": "strict FNR", "fpr": "FPR", "off": "Off"}
SUBSET = r"no \textsf{CNP}, \textsf{VCNP}"           # second line of a block title: which samples
BLOCK_SHIFT = 3.75                                    # cm between the tops of the two blocks
# label column, panel width, gap between panels (cm); the gap leaves room between one panel's "100 %" and the next
# one's "0" (2026-12-01 style pass: 2.1 and 0.32 before, when the ticks read 0 .5 1)
LABW, PW, GAP = 2.55, 2.0, 0.55


def metric(scope: dict, key: str) -> tuple[int, int, tuple[float, float]]:
    if key == "off":                                  # share of outputs scored Off
        k, n = scope["n_off_out_of_vocab"], scope["n"]
        return k, n, fl.wilson(k, n)
    k, n = fl.raw(scope[key]["raw"])
    w = tuple(scope[key]["wilson95"])
    if w != fl.wilson(k, n):
        raise FigureError(f"{key}: report interval {w} != Wilson {fl.wilson(k, n)} of {k}/{n}")
    return k, n, w


def read_tool(src: dict[str, Path], who: str) -> tuple[dict, dict]:
    """(version, part, metric) -> (k, n, (lo, hi)) and part -> n, for one tool's folders (one per version)."""
    data, nsamp = {}, {}
    for v, _ in fl.VERSIONS:
        for part, _ in fl.PARTS:
            sc = fl.load(src[v] / f"{part}.rq3.json")["scopes"]["canonical"]
            nsamp.setdefault(part, sc["n"])
            if nsamp[part] != sc["n"]:
                raise FigureError(f"{who}{v} {part}: n {sc['n']} != {nsamp[part]}")
            for key, _, _ in METRICS:
                data[(v, part, key)] = metric(sc, key)
    return data, nsamp


def parse_owasp_compare(path: Path) -> dict:
    """COMPARE.md of the OWASP run, canonical rows: (part, tool, version) -> {column: cell}."""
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
    alt = {v: inputs.opt(f"fig12-blueprint-{v}") for v, _ in fl.VERSIONS}
    if any(alt.values()) and not all(alt.values()):
        raise FigureError("fig12-blueprint-*: give all of " + ", ".join(f"fig12-blueprint-{v}" for v in alt) + " or none")
    on_subset = all(alt.values())                     # the option: the blueprint on OWASP's subset
    src = alt if on_subset else {v: inputs.get(f"nat-fbd-{v}") for v, _ in fl.VERSIONS}
    osrc = {v: inputs.get(f"owasp-{v}") for v, _ in fl.VERSIONS}
    check_table = inputs.opt("check-rq3-utility")
    compare = inputs.opt("compare-3way")
    owasp_compare = inputs.opt("owasp-compare")

    data, nsamp = read_tool(src, "blueprint " if on_subset else "")
    odata, onsamp = read_tool(osrc, "OWASP ")
    if on_subset:                                     # like for like: the same samples in both blocks
        bad = [f"{p}: blueprint {nsamp[p]}, OWASP {onsamp[p]}" for p, _ in fl.PARTS if nsamp[p] != onsamp[p]]
        if bad:
            raise FigureError("fig12-blueprint-* is not the blueprint on OWASP's subset, n differs: " + "; ".join(bad))

    # ---- geometry (cm)
    labw, pw, gap = LABW, PW, GAP
    rowh, off = 0.75, 0.22
    L = [fl.header(NAME, inputs.command()).rstrip("\n"),
         r"% Source: <part>.rq3.json (scopes.canonical) in " + ", ".join(f"{v}={src[v]}" for v, _ in fl.VERSIONS)
         + "; OWASP's tool: " + ", ".join(f"{v}={osrc[v]}" for v, _ in fl.VERSIONS),
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + ", " + fl.TOOL_STYLES + "]"]
    ybot = -(len(fl.PARTS) - 1) * rowh - 0.48
    ytop = 0.48
    right = labw + len(METRICS) * pw + (len(METRICS) - 1) * gap

    def block(T, data: dict, nsamp: dict, title: str, scope: str, tool: str) -> None:
        """One tool: the script's figure without its legend, under a title naming the tool and its samples."""
        T(f"    \\node[anchor=south west, inner xsep=1pt, inner ysep=2pt, align=left, font=\\sffamily\\footnotesize]"
          f" at (0,{fl.f(ytop)}) {{\\textbf{{{title}}}\\\\[-1pt]{{\\scriptsize\\color{{vexMuted}}{scope}}}}};")
        for i, (part, name) in enumerate(fl.PARTS):
            yc = -i * rowh
            if i % 2 == 0:
                T(f"    \\fill[rowband] (0,{fl.f(yc + rowh / 2)}) rectangle ({fl.f(right)},{fl.f(yc - rowh / 2)});")
            T(f"    \\node[anchor=west, inner xsep=1pt, align=left] at (0,{fl.f(yc)}) {{{name}\\\\[-1pt]{{\\color{{vexMuted}}$n={nsamp[part]}$}}}};")
        for m, (key, mtitle, _) in enumerate(METRICS):
            x0 = labw + m * (pw + gap)
            sx = lambda v: x0 + v * pw                # noqa: E731
            for t in (0, 0.25, 0.5, 0.75, 1):
                T(f"    \\draw[gridline] ({fl.f(sx(t))},{fl.f(ytop)}) -- ({fl.f(sx(t))},{fl.f(ybot)});")
            T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(0))},{fl.f(ybot)}) -- ({fl.f(sx(1))},{fl.f(ybot)});")
            for t in (0, 0.5, 1):
                T(f"    \\draw[vexMuted, line width=0.4pt] ({fl.f(sx(t))},{fl.f(ybot)}) -- ++(0,-0.06);")
                T(f"    \\node[{fl.TICK}] at ({fl.f(sx(t))},{fl.f(ybot - 0.05)}) {{{fl.share_tick(t, t == 1)}}};")
            T(f"    \\node[anchor=south, font=\\sffamily\\footnotesize] at ({fl.f(sx(0.5))},{fl.f(ytop)}) {{{mtitle}}};")
            for i, (part, _) in enumerate(fl.PARTS):
                yc = -i * rowh
                for j, (v, _) in enumerate(fl.VERSIONS):
                    k, n, (lo, hi) = data[(v, part, key)]
                    if not n:                         # no sample for this rate (e.g. RAWR with no not_affected hit)
                        continue
                    y = yc + fl.offsets(off)[j]
                    T(f"    \\draw[whisker, {fl.WHISKER[tool]}] ({fl.f(sx(lo))},{fl.f(y)}) -- ({fl.f(sx(hi))},{fl.f(y)});")
                    T(f"    \\node[{fl.MSTYLE[(tool, v)]}] at ({fl.f(sx(k / n))},{fl.f(y)}) {{}};")

    block(L.append, data, nsamp, "blueprint", SUBSET if on_subset else "all samples", "nat")
    L.append(f"    \\begin{{scope}}[yshift=-{fl.f(BLOCK_SHIFT)}cm]")
    block(L.append, odata, onsamp, "OWASP's tool", SUBSET, "owasp")
    L.append(r"    \end{scope}")
    T = L.append
    # legend, under both blocks: tool and version (marker colour and shape), as in Figs. 13 and 14
    y = ybot - BLOCK_SHIFT - 0.62
    prev = None
    for t, tn in fl.TOOLS:
        for v, _ in fl.VERSIONS:
            at = f"({fl.f(labw)},{fl.f(y)})" if prev is None else f"($({prev}.east)+(0.4,0)$)"
            j = f"{t}{v}"
            T(f"    \\coordinate (lgm{j}) at {at};")
            T(f"    \\node[{fl.MSTYLE[(t, v)]}] at ($(lgm{j})+(0.08,0)$) {{}};")
            T(f"    \\node[anchor=west, inner xsep=2pt] (lg{j}) at ($(lgm{j})+(0.16,0)$) {{{tn}, {fl.vtex(v)}}};")
            prev = f"lg{j}"
    T(r"  \end{tikzpicture}")
    samples = (r" Both tools are scored on the same samples, those labelled \textsf{affected}, \textsf{VCNIEP} or"
               r" \textsf{VCCA} (OWASP's tool is not scored on \textsf{CNP} and \textsf{VCNP})."
               if on_subset else
               r" The blueprint is scored on all its admitted samples, OWASP's tool on those labelled"
               r" \textsf{affected}, \textsf{VCNIEP} or \textsf{VCCA} only (it is not scored on \textsf{CNP} and"
               r" \textsf{VCNP}), hence the smaller $n$.")
    T(r"  \caption{\jawed{Scores of the two versions, released and \emph{fixes} (each tool's defects fixed), of the"
      r" blueprint (top) and of OWASP's tool (bottom), on the admitted samples of each part (variants excluded):"
      r" point estimate and Wilson~95\% interval. Arrows give the better direction." + samples + "}}")
    T(r"  \label{fig:rq3-versions}")
    T(r"  \Description{Dot plot with intervals in two panels, the blueprint (top) and OWASP's tool (bottom): for each"
      r" part of the admitted samples and each score, one marker per version, released and fixes, with its Wilson 95"
      r" percent interval, and an arrow by each score name giving its better direction."
      + (r" Both tools are scored on the same samples, those labelled affected, VCNIEP or VCCA."
         if on_subset else
         r" The blueprint is scored on all its admitted samples, OWASP's tool only on those labelled affected,"
         r" VCNIEP or VCCA.") + "}")
    T(r"\end{figure}")
    tex = fl.with_palette("\n".join(L) + "\n")

    def table(d: dict, ns: dict) -> list[str]:
        rows = ["| part | metric | " + " | ".join(n for _, n in fl.VERSIONS) + " |", fl.mdrule(2 + len(fl.VERSIONS))]
        for part, pname in fl.PARTS:
            for key, _, short in METRICS:
                cells = []
                for v, _ in fl.VERSIONS:
                    k, n, (lo, hi) = d[(v, part, key)]
                    cells.append(f"{k}/{n} [{lo:.2f}, {hi:.2f}]")
                rows.append(f"| {pname} (n={ns[part]}) | {short} | " + " | ".join(cells) + " |")
        return rows

    bscope = ("OWASP's subset (option fig12-blueprint-*: no CNP, VCNP samples), the same samples as OWASP's block"
              if on_subset else "all its admitted samples (all five labels)")
    md = ["## fig:rq3-versions (Figures/eval-rq3-versions.tex)", "",
          "Two blocks, one under the other, same metric columns and [0, 1] axes: the blueprint (top) on "
          + bscope + "; OWASP's tool (bottom) on its subset only (admitted samples labelled affected, VCNIEP or "
          "VCCA; not scored on CNP and VCNP), OWASP shipped = released, patched = fixes.", "",
          "n per part for the caption: "
          + "; ".join(f"{pname}: blueprint {nsamp[p]}, OWASP's tool {onsamp[p]}" for p, pname in fl.PARTS)
          + f" (synthetic: blueprint {nsamp['synthetic-direct'] + nsamp['transitive-merged']}, OWASP's tool "
          + f"{onsamp['synthetic-direct'] + onsamp['transitive-merged']}).", "",
          "### blueprint, " + bscope, "",
          "Source: `scopes.canonical` of `<part>.rq3.json` in " +
          ", ".join(f"{v} = `{src[v]}`" for v, _ in fl.VERSIONS) +
          ". Off = `n_off_out_of_vocab`/`n`, its Wilson interval computed here (same formula as the report; the "
          "report's own intervals for the other metrics are asserted equal to it).", ""]
    md += table(data, nsamp)
    md += ["", "### OWASP's tool, its subset (no CNP, VCNP samples)", "",
           "Source: `scopes.canonical` of `<part>.rq3.json` in " +
           ", ".join(f"{v} = `{osrc[v]}`" for v, _ in fl.VERSIONS) +
           ". Same rules as the blueprint's. A rate with n = 0 has no marker.", ""]
    md += table(odata, onsamp)
    md.append("")
    if check_table:
        if on_subset:
            md += [f"Check against `{check_table}`: not applicable (the blueprint block shows OWASP's subset, the "
                   "table all samples)."]
        else:
            txt = check_table.read_text().splitlines()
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
            md += [f"Check (blueprint released: counts and Wilson intervals against `{check_table}`; Off has no "
                   "interval there): matches tables/rq3-utility.tex: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
    if compare:
        if on_subset:
            md += [f"Check against `{compare}`: not applicable (the blueprint block shows OWASP's subset)."]
        else:
            bad = []
            part_of = {p: p for p, _ in fl.PARTS}
            for line in compare.read_text().splitlines():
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
            md += ["Check (blueprint " + ", ".join(n for _, n in fl.VERSIONS) + f", canonical, against `{compare}`): "
                   "matches COMPARE-3way.txt: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
    if owasp_compare:
        cmp_ = parse_owasp_compare(owasp_compare)
        shown = [("owasp", odata)] + ([("nat", data)] if on_subset else [])
        bad = []
        for t, d in shown:
            for part, _ in fl.PARTS:
                for v, _ in fl.VERSIONS:
                    row = cmp_.get((part, t, v))
                    if row is None:
                        bad.append(f"{part} {t} {v}: no row")
                        continue
                    for key, col in OWASP_COMPARE_COLS.items():
                        k, n, _w = d[(v, part, key)]
                        if row.get(col) not in (f"{k}/{n}", str(k) if key == "off" else None):
                            bad.append(f"{part} {t} {v} {key}: {k}/{n} vs {row.get(col)}")
        who = "OWASP's tool and the blueprint" if on_subset else "OWASP's tool"
        md += [f"Check ({who}, per part and version, canonical status accuracy, strict FNR, FPR, Off (COMPARE.md has "
               f"no RAWR), against `{owasp_compare}`): matches COMPARE.md: " + ("yes" if not bad else "NO: " + "; ".join(bad))]
    return tex, "\n".join(md) + "\n"
