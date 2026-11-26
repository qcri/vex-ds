"""fig:rq3-causes: the causes of the generator's failures, runs affected per cause, released vs fixes, on the admitted synthetic samples and their variants.

Inputs:
  --released-failures / --fixes-failures (one per figlib.VERSIONS): synthetic.json of `vexds report nat-failures`
      (groups.pooled; default <dir>/nat-failures/synthetic.json, released: <dir>/../nat-failures/synthetic.json)
  --released / --fixes: directories of `vexds report rq3` JSON, for the number of CNP and VCCA runs
      (table6 rows of scopes canonical + held_out, synthetic-direct + transitive-merged).

python3 fig_rq3_causes.py --released DIR --fixes DIR --out Figures/eval-rq3-causes.tex \
    [--released-failures F --fixes-failures F] [--notes notes/rq3-causes.md]
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import figlib as fl  # noqa: E402

SYN = ["synthetic-direct", "transitive-merged"]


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


def main() -> None:
    ap = argparse.ArgumentParser()
    for v, _ in fl.VERSIONS:
        ap.add_argument(f"--{v}", required=True, type=Path)
        ap.add_argument(f"--{v}-failures", type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--notes", type=Path)
    a = ap.parse_args()

    rows, src = {}, {}
    for v, _ in fl.VERSIONS:
        d = getattr(a, v)
        ff = getattr(a, f"{v}_failures") or (d / "nat-failures" / "synthetic.json")
        if v == "released" and not ff.is_file():
            ff = d.parent / "nat-failures" / "synthetic.json"
        src[v] = ff
        nf = fl.load(ff)
        pop = {"CNP": runs_with_label(d, "component_not_present"),
               "VCCA": runs_with_label(d, "vulnerable_code_cannot_be_controlled_by_adversary"),
               "VCNP": runs_with_label(d, "vulnerable_code_not_present")}
        assert pop["VCNP"] == nf["groups"]["pooled"]["3_vcnp"]["n"], (v, pop, "VCNP runs differ between rq3 and nat-failures")
        assert nf["n_runs"] == sum(sum(fl.load(d / f"{p}.rq3.json")["scopes"][s]["n"] for s in ("canonical", "held_out"))
                                   for p in SYN), (v, "run counts differ")
        rows[v] = causes(nf["groups"]["pooled"], pop)
        rows[v + "_nruns"] = nf["n_runs"]
    base = rows["released"]
    for v, _ in fl.VERSIONS:                           # same populations across versions
        assert [r[4] for r in rows[v]] == [r[4] for r in base], (v, "populations differ")

    # ---- geometry (cm)
    x0, bw = 5.7, 7.6
    bh, vp, gp = 0.17, 0.2, 0.34
    L = [fl.header("fig_rq3_causes.py").rstrip("\n"),
         r"% Source: groups.pooled of " + ", ".join(f"{v}={src[v]}" for v, _ in fl.VERSIONS) + "; CNP/VCCA run counts from the rq3 JSON.",
         r"\begin{figure}[tbp]", r"  \centering", "  " + fl.COLORS,
         r"  \begin{tikzpicture}[" + fl.STYLES + "]"]
    T = L.append
    prev = None
    for j, (v, vname) in enumerate(fl.VERSIONS):
        at = f"({fl.f(x0)},0.5)" if prev is None else f"($({prev}.east)+(0.35,0)$)"
        T(f"    \\coordinate (lgc{j}) at {at};")
        T(f"    \\draw[{fl.BAR[v]}, line width=0.4pt] ($(lgc{j})+(0,-0.08)$) rectangle ($(lgc{j})+(0.3,0.08)$);")
        T(f"    \\node[anchor=west, inner xsep=2pt] (lgt{j}) at ($(lgc{j})+(0.3,0)$) {{{vname}}};")
        prev = f"lgt{j}"
    for t in (0, 0.25, 0.5, 0.75, 1):
        T(f"    \\draw[gridline] ({fl.f(x0 + t * bw)},0.3) -- ({fl.f(x0 + t * bw)},BOTTOM);")
    y = 0.15
    heads = {"reason": "how the generator reasons", "defect": "a defect in its package lookup"}
    seen = set()
    for i in range(len(base)):
        grp, cause, poptxt, _, n = base[i]
        if grp not in seen:
            seen.add(grp)
            y -= 0.05 if i else 0
            T(f"    \\node[anchor=west, inner xsep=0pt, font=\\sffamily\\scriptsize\\bfseries] at (0,{fl.f(y)}) {{{heads[grp]}}};")
            y -= 0.3
        ytop = y
        for j, (v, _) in enumerate(fl.VERSIONS):
            k = rows[v][i][3]
            w = bw * k / n
            yc = y - bh / 2
            if k:
                T(f"    \\draw[{fl.BAR[v]}, line width=0.4pt] ({fl.f(x0)},{fl.f(y)}) rectangle ({fl.f(x0 + w)},{fl.f(y - bh)});")
            T(f"    \\node[anchor=west, inner xsep=2pt, font=\\sffamily\\tiny] at ({fl.f(x0 + w)},{fl.f(yc)}) {{{k}}};")
            y -= vp
        ymid = (ytop + y + vp - bh) / 2
        T(f"    \\node[anchor=east, inner xsep=0pt, align=right] at ({fl.f(x0 - 0.15)},{fl.f(ymid)}) "
          f"{{{cause}\\\\[-1pt]{{\\color{{black!60}}of {poptxt}}}}};")
        y -= gp - vp + bh
    ybot = y + gp - vp + bh - 0.02 - (vp - bh)
    for t, s in ((0, "0"), (0.25, "25"), (0.5, "50"), (0.75, "75"), (1, r"100\,\%")):
        T(f"    \\node[black!60, anchor=north, inner sep=1.5pt] at ({fl.f(x0 + t * bw)},{fl.f(ybot)}) {{{s}}};")
    T(f"    \\node[black!60, anchor=north] at ({fl.f(x0 + bw / 2)},{fl.f(ybot - 0.25)}) {{share of the runs in which the cause can occur; bar labels: runs}};")
    T(r"  \end{tikzpicture}")
    T(r"  \caption{\jawed{Causes of the generator's failures, per generator version, in its"
      rf" {rows['released_nruns']} runs on the admitted synthetic samples and their variants. A bar is the share of the"
      r" runs in which the cause can occur (named under it), its label the number of runs. The"
      r" \emph{fixes} remove the failed package lookups and most runs that never open $M$, but few of the other causes.}}")
    T(r"  \label{fig:rq3-causes}")
    T(r"\end{figure}")
    tex = "\n".join(L).replace("BOTTOM", fl.f(ybot)) + "\n"

    md = ["## fig:rq3-causes (Figures/eval-rq3-causes.tex)", "",
          "Source: `groups.pooled` of `vexds report nat-failures` synthetic.json: " +
          ", ".join(f"{v} = `{src[v]}`" for v, _ in fl.VERSIONS) +
          f" ({rows['released_nruns']} runs each: admitted synthetic samples + variants). Population of CNP and VCCA runs: "
          "table6 rows (canonical + held_out) of synthetic-direct.rq3.json + transitive-merged.rq3.json (VCNP from the same "
          "rows asserted equal to item 3 n).", "",
          "| cause (report field) | population | " + " | ".join(n for _, n in fl.VERSIONS) + " |", fl.mdrule(2 + len(fl.VERSIONS))]
    fields = ["`1_no_cve_info`", "79 - `3_vcnp.a_stub_opened`", "`4_cnp_misses.cites_declaration` (numerator)",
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
    fl.write(a.out, tex, a.notes, "\n".join(md) + "\n")


if __name__ == "__main__":
    main()
