"""Fig. 11, fig:rq3-causes: the causes of the generator's failures, runs affected per cause, released vs fixes, on
the admitted synthetic samples and their variants. Port of paper-figs-tmp/fig_rq3_causes.py, restyled (P03b: row
bands, labels left-aligned on one edge, colour = cause group, shade = version); same counts and bar lengths.

Inputs (keys of the inputs file):
  nat-released, nat-fixes        folders of `vexds report rq3` JSON (synthetic-direct.rq3.json and
                                 transitive-merged.rq3.json), for the number of CNP and VCCA runs (table6 rows of
                                 scopes canonical + held_out); each also holds nat-failures/synthetic.json
  nat-released-failures, nat-fixes-failures   (optional) synthetic.json of `vexds report nat-failures`
                                 (groups.pooled); default <dir>/nat-failures/synthetic.json, released also
                                 <dir>/../nat-failures/synthetic.json (the script's --released-failures/--fixes-failures)
VCNP runs (rq3 = nat-failures item 3 n), run counts and populations across versions are asserted equal (FigureError).
"""
from __future__ import annotations

from pathlib import Path

from vexds.evaluate.figures import figlib as fl
from vexds.evaluate.figures.inputs import FigureError, Inputs

NAME = "fig11-causes"
PAPER_FILE = "Figures/eval-rq3-causes.tex"           # where the paper keeps the output (informational)
REQUIRED = [f"nat-{v}" for v, _ in fl.VERSIONS]
OPTIONAL = [f"nat-{v}-failures" for v, _ in fl.VERSIONS]

SYN = ["synthetic-direct", "transitive-merged"]

# Style of this figure only (figlib unchanged). Colour is the cause group, shade the version: green for how the
# blueprint reasons, ochre for the defect in its package lookup; released the dark shade, fixes the light one, each
# outlined in a darker step so the light bars stay visible on the band and in print. The group also has a side bar in
# its dark shade and its name in black, so colour is never the only cue; the legend shows both shades per version.
# dataviz checks: within a group the shades pass the ordinal ramp check (light shade >= 2.1:1 on the band; a dark vs
# light gap that survives greyscale); across groups dark/dark CVD dE 8.4, normal 17.3 and light/light 12.0, 16.8. None
# is the blue, green or orange of the revision marks nor OWASP's magenta. Light grey bands behind every other cause row
# of a group lead the eye from a label to its bars.
SHADES = {"reason": ("00785C", "52B59A", "003D2F"),       # released, fixes, outline
          "defect": ("A07000", "CFA22E", "5A3F00")}
COLORS = "".join(rf"\definecolor{{grp{g}{n}}}{{HTML}}{{{h}}}" for g, sh in SHADES.items()
                 for n, h in zip(("released", "fixes", "edge"), sh))
STYLES = (r"rowband/.style={fill=black!5}, "
          r"baseline/.style={black!60, line width=0.4pt}")
BAR = {(g, v): f"fill=grp{g}{v}, draw=grp{g}edge, line width=0.4pt" for g in SHADES for v, _ in fl.VERSIONS}
GROUP_COLOR = {g: f"grp{g}released" for g in SHADES}


def runs_with_label(d: Path, label: str) -> int:
    n = 0
    for part in SYN:
        sc = fl.load(d / f"{part}.rq3.json")["scopes"]
        for scope in ("canonical", "held_out"):
            n += sum(sc[scope]["table6"]["cells"][label].values())
    return n


def causes(g: dict, pop: dict) -> list[tuple[str, str, str, int, int]]:
    """(group, cause, population text, k, n) from one nat-failures `groups.pooled`."""
    v, c, va, h, m = g["3_vcnp"], g["4_cnp_misses"], g["5_vcca_affected"], g["6_hyphen"], g["7_transitive_m"]
    k_open, n_vcnp = fl.raw(v["a_stub_opened"])
    k_decl, _ = fl.raw(c["cites_declaration"])
    k_ack, n_aff = fl.raw(va["c_constant_acknowledged"])
    k_ff, n_hy = fl.raw(h["hyphen_found_false"])            # found=False on hyphen seeds, CNP runs included
    _, n_hy_inst = fl.raw(h["false_cnp_hyphen"])              # denominator: hyphen-seed runs with L installed
    k_m, n_t = fl.raw(m["m_opened"])
    k_cve, n_all = fl.raw(g["1_no_cve_info"])
    return [
        ("reason", r"no vulnerable range or function in the CVE report", rf"all {n_all} runs", k_cve, n_all),
        ("reason", r"stub file never opened", rf"{n_vcnp} \textsf{{VCNP}} runs", n_vcnp - k_open, n_vcnp),
        ("reason", r"missed, the declared $L$ taken as installed", rf"{pop['CNP']} \textsf{{CNP}} runs", k_decl, pop["CNP"]),
        ("reason", r"called \textsf{affected}, constant not mentioned", rf"{pop['VCCA']} \textsf{{VCCA}} runs", n_aff - k_ack, pop["VCCA"]),
        ("reason", r"no agent opened the code of $M$", rf"{n_t} transitive \textsf{{affected}} runs", n_t - k_m, n_t),
        ("defect", r"pre-triage reports the installed $L$ absent", rf"{n_hy_inst} runs with a hyphenated $L$ installed", k_ff - (n_hy - n_hy_inst), n_hy_inst),
    ]


def build(inputs: Inputs) -> tuple[str, str]:
    rows, src = {}, {}
    for v, _ in fl.VERSIONS:
        d = inputs.get(f"nat-{v}")
        ff = inputs.opt(f"nat-{v}-failures") or (d / "nat-failures" / "synthetic.json")
        if v == "released" and not ff.is_file():
            ff = d.parent / "nat-failures" / "synthetic.json"
        src[v] = ff
        if not ff.is_file():
            raise FigureError(f"{v}: no nat-failures synthetic.json at {ff}")
        nf = fl.load(ff)
        pop = {"CNP": runs_with_label(d, "component_not_present"),
               "VCCA": runs_with_label(d, "vulnerable_code_cannot_be_controlled_by_adversary"),
               "VCNP": runs_with_label(d, "vulnerable_code_not_present")}
        if pop["VCNP"] != nf["groups"]["pooled"]["3_vcnp"]["n"]:
            raise FigureError(f"{v}: VCNP runs differ between rq3 and nat-failures: rq3 {pop['VCNP']}, "
                              f"nat-failures {nf['groups']['pooled']['3_vcnp']['n']}")
        n_rq3 = sum(sum(fl.load(d / f"{p}.rq3.json")["scopes"][s]["n"] for s in ("canonical", "held_out"))
                    for p in SYN)
        if nf["n_runs"] != n_rq3:
            raise FigureError(f"{v}: run counts differ: nat-failures {nf['n_runs']}, rq3 {n_rq3}")
        rows[v] = causes(nf["groups"]["pooled"], pop)
        rows[v + "_nruns"] = nf["n_runs"]
    base = rows["released"]
    for v, _ in fl.VERSIONS:                           # same populations across versions
        if [r[4] for r in rows[v]] != [r[4] for r in base]:
            raise FigureError(f"{v}: populations differ from released: {[r[4] for r in rows[v]]} vs "
                              f"{[r[4] for r in base]}")

    # ---- geometry (cm): bands = one row per cause, labels left-aligned at LX, bars from the common baseline x0
    LX, x0, bw = 0.26, 4.85, 7.6
    gx, gw = 0.14, 0.08                                # bands start at gx; the group side bar is [0, gw]
    bh, vp = 0.17, 0.2                                 # bar height; distance between the two bars of a row
    rp, gh, gg = 0.62, 0.38, 0.14                      # row (band) height; group heading; gap before a later group
    xr = x0 + bw + 0.45                                # right end of the bands (room for a full bar's label)
    L = [fl.header(NAME, inputs.command()).rstrip("\n"),
         r"% Source: groups.pooled of " + ", ".join(f"{v}={src[v]}" for v, _ in fl.VERSIONS) + "; CNP/VCCA run counts from the rq3 JSON.",
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS + COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + ", " + STYLES + "]"]
    T = L.append
    prev = None
    for j, (v, vname) in enumerate(fl.VERSIONS):
        at = f"({fl.f(x0)},0.5)" if prev is None else f"($({prev}.east)+(0.35,0)$)"
        T(f"    \\coordinate (lgc{j}) at {at};")
        for m, g in enumerate(SHADES):                  # one swatch per group in this version's shade
            T(f"    \\draw[{BAR[g, v]}] ($(lgc{j})+({fl.f(0.17 * m)},-0.08)$) rectangle ($(lgc{j})+({fl.f(0.17 * m + 0.14)},0.08)$);")
        T(f"    \\node[anchor=west, inner xsep=2pt] (lgt{j}) at ($(lgc{j})+(0.31,0)$) {{{vname}}};")
        prev = f"lgt{j}"
    # layout first (bands and grid go under the bars), then draw
    heads = {"reason": "how the blueprint reasons", "defect": "a defect in its package lookup"}
    y, heads_at, rows_at, prev_grp, j_in, span = 0.3, [], [], None, 0, {}
    for i, (grp, *_rest) in enumerate(base):
        if grp != prev_grp:
            y -= gg if prev_grp else 0
            heads_at.append((grp, y - gh / 2))
            span[grp] = [y, None]
            y -= gh
            prev_grp, j_in = grp, 0
        rows_at.append((y, j_in))                      # top of the row's band, index within its group
        y -= rp
        span[grp][1] = y
        j_in += 1
    ytop, ybot = rows_at[0][0], y
    for yt, j in rows_at:
        if j % 2 == 0:
            T(f"    \\fill[rowband] ({fl.f(gx)},{fl.f(yt)}) rectangle ({fl.f(xr)},{fl.f(yt - rp)});")
    for t in (0.25, 0.5, 0.75, 1):
        T(f"    \\draw[gridline] ({fl.f(x0 + t * bw)},{fl.f(ytop)}) -- ({fl.f(x0 + t * bw)},{fl.f(ybot)});")
    T(f"    \\draw[baseline] ({fl.f(x0)},{fl.f(ytop)}) -- ({fl.f(x0)},{fl.f(ybot)});")
    for grp, (ya, yb) in span.items():
        T(f"    \\fill[{GROUP_COLOR[grp]}] (0,{fl.f(ya)}) rectangle ({fl.f(gw)},{fl.f(yb)});")
    for grp, yh in heads_at:
        T(f"    \\node[anchor=west, inner xsep=0pt, font=\\sffamily\\scriptsize\\bfseries] at ({fl.f(LX)},{fl.f(yh)}) {{{heads[grp]}}};")
    for i, (yt, _j) in enumerate(rows_at):
        grp, cause, poptxt, _, n = base[i]
        ym = yt - rp / 2
        for jv, (v, _) in enumerate(fl.VERSIONS):
            k = rows[v][i][3]
            w = bw * k / n
            yc = ym + vp * ((len(fl.VERSIONS) - 1) / 2 - jv)
            if k:
                T(f"    \\draw[{BAR[grp, v]}] ({fl.f(x0)},{fl.f(yc + bh / 2)}) rectangle ({fl.f(x0 + w)},{fl.f(yc - bh / 2)});")
            T(f"    \\node[anchor=west, inner xsep=2pt, font=\\sffamily\\tiny] at ({fl.f(x0 + w)},{fl.f(yc)}) {{{k}}};")
        T(f"    \\node[anchor=west, inner xsep=0pt, align=left] at ({fl.f(LX)},{fl.f(ym)}) "
          f"{{{cause}\\\\[-1pt]{{\\color{{black!60}}of {poptxt}}}}};")
    for t, s in ((0, "0"), (0.25, "25"), (0.5, "50"), (0.75, "75"), (1, r"100\,\%")):
        T(f"    \\node[black!60, anchor=north, inner sep=1.5pt] at ({fl.f(x0 + t * bw)},{fl.f(ybot)}) {{{s}}};")
    T(f"    \\node[black!60, anchor=north] at ({fl.f(x0 + bw / 2)},{fl.f(ybot - 0.25)}) {{share of the runs in which the cause can occur; bar labels: runs}};")
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Conditions behind the blueprint's failures, per version, in its"
      rf" {rows['released_nruns']} runs on the admitted synthetic samples and their variants. A bar is the share of the"
      r" runs in which the cause can occur (named under it), its label the number of runs. The"
      r" \emph{fixes} remove the failed package lookups and most runs that never open $M$, but few of the other causes.}}")
    T(r"  \label{fig:rq3-causes}")
    T(r"\end{figure}")
    tex = "\n".join(L) + "\n"

    md = ["## fig:rq3-causes (Figures/eval-rq3-causes.tex)", "",
          "Source: `groups.pooled` of `vexds report nat-failures` synthetic.json: " +
          ", ".join(f"{v} = `{src[v]}`" for v, _ in fl.VERSIONS) +
          f" ({rows['released_nruns']} runs each: admitted synthetic samples + variants). Population of CNP and VCCA runs: "
          "table6 rows (canonical + held_out) of synthetic-direct.rq3.json + transitive-merged.rq3.json (VCNP from the same "
          "rows asserted equal to item 3 n).", "",
          "| cause (report field) | population | " + " | ".join(n for _, n in fl.VERSIONS) + " |", fl.mdrule(2 + len(fl.VERSIONS))]
    fields = ["`1_no_cve_info`", "`3_vcnp.n` - `3_vcnp.a_stub_opened`", "`4_cnp_misses.cites_declaration` (numerator)",
              "`5_vcca_affected.n` - `c_constant_acknowledged`",
              "`7_transitive_m.n` - `m_opened`",
              "`6_hyphen.hyphen_found_false` - (hyphen runs - `false_cnp_hyphen` denominator), i.e. minus the CNP runs on hyphen seeds"]
    for i, r in enumerate(base):
        md.append(f"| {r[1]} ({fields[i]}) | {r[4]} | " + " | ".join(str(rows[v][i][3]) for v, _ in fl.VERSIONS) + " |")
    md += ["", "Not given by the nat-failures report (not in the figure): the number of runs in which the file tools "
           "rejected the given paths (the eval text's 1,141 of 3,971 calls is from the run logs, not from this report), "
           "and whether reverse dependencies were listed; the closest measured quantity, used in the figure, is item 7 "
           "(no agent opened M's code). Real-world runs are left out (released realworld.json covers 2 datasets, the "
           "fixed runs 4).",
           "Check: no current table shows these counts (the eval text, updated 2026-11-26 to rebuild-2026-11-25, cites the "
           "released ones: 293 of 366 no CVE info; 28 of 76 stubs opened -> 48 never opened; 9 of 10 CNP misses cite a "
           "declaration; 1 of 27 VCCA->affected acknowledges the constant -> 26; 152 hyphen runs found=False incl. 23 CNP "
           "-> 129; M opened 26 of 42 -> 16; on rebuild-2026-11-22 it was 303/378, 49, 10, 26, 129, 16): matches eval_v2.tex text: "
           + ("yes" if [r[3] for r in base] == [293, 48, 9, 26, 16, 129] else "NO")]
    return tex, "\n".join(md) + "\n"
