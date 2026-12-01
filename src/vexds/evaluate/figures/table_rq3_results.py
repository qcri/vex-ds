r"""Tables tab:rq3-results (compact, RQ3 text) and tab:rq3-results-full (appendix): the RQ3 results of both tools, both
versions, on the same samples, with a constant-answer baseline. New (2026-11-29, Jawed: RQ3 text states a finding with one or two numbers and points here; the tools'
accuracy was scattered over different sample sets). No temporary script: this module is the reference.

Samples: OWASP's subset (no CNP, no VCNP samples), canonical (admitted) scope: synthetic direct (41), synthetic
transitive (40), synthetic pooled (their sum, 81) and real-world (16). Every tool cell is k/n with its Wilson 95%
interval (figlib.wilson); the constant answers are fixed functions of the label counts, so they are k/n only.

Inputs (keys of the inputs file; each `vexds report rq3` folder holds synthetic-direct.rq3.json,
transitive-merged.rq3.json, realworld-merged.rq3.json, read at scopes.canonical):
  nat-subset-released, nat-subset-fixes   the blueprint on OWASP's subset, run 1 (rows of record)
  owasp-released, owasp-fixes             OWASP shipped (= released) / patched (= fixes), run 1
  replicate-run2-alone                    #163 run 1 and run 2 each scored alone: run2/<dir>/subset/<part>.rq3.json
                                          (dirs nat-released, nat-fixes, owasp-shipped, owasp-patched) gives the run-2
                                          rows; when present, run1/<dir>/subset/ (check: equals the rows of record),
                                          run2/<dir>/subset/synthetic-pooled.rq3.json (check: equals the sum of the two
                                          synthetic parts) and COMPARE-run1-run2.md (check: every run-1 and run-2 cell)
  owasp-compare                           (optional check) COMPARE.md of the OWASP run: every run-1 cell per part
The label counts (affected, VCNIEP, VCCA, per part) must be equal in all eight sources (FigureError otherwise): the
table claims the same samples for every column and derives the baseline from them.

Metric definitions are those of the JSON (`definitions`): strict FNR counts Off on an affected sample as a miss;
lenient FNR drops every Off from its denominator; RAWR's denominator is the truth-not_affected samples given the
correct not_affected status; Off share = n_off_out_of_vocab / n; Off is never credited as correct.

Layout (Jawed 11-29: the full table goes to the appendix, RQ3 gets a compact one), chosen by an option of the inputs
file, outside `paths`: `"options": {"table-rq3-results-layout": "compact" | "full"}` (default full; anything else is a
FigureError). Both have the same columns (blueprint released/fixes, OWASP released/fixes, three constant answers) and
the same cell format (k/n, Wilson interval in \scriptsize).
  full     label tab:rq3-results-full, tables/rq3-results-full.tex: four parts (direct, transitive, synthetic pooled,
           real-world), ten metrics, a run-2 row under each headline metric
  compact  label tab:rq3-results, tables/rq3-results.tex: synthetic pooled and real-world only; status accuracy,
           status+justification accuracy, strict FNR, FPR, RAWR, each with its run-2 row (RAWR: the text quotes its
           run 2, figtab review point 5)
Each layout has its own label, so the two can be input in the same paper.
"""
from __future__ import annotations

import re
from pathlib import Path

from vexds.evaluate.figures import figlib as fl
from vexds.evaluate.figures.inputs import FigureError, Inputs

NAME = "table-rq3-results"
PAPER_FILE = "tables/rq3-results.tex"                 # compact layout (full: tables/rq3-results-full.tex), informational
RUN1 = {("nat", v): f"nat-subset-{v}" for v, _ in fl.VERSIONS}
RUN1.update({("owasp", v): f"owasp-{v}" for v, _ in fl.VERSIONS})
REQUIRED = list(RUN1.values()) + ["replicate-run2-alone"]
OPTIONAL = ["owasp-compare"]

# folder of each tool and version in replicate-run2-alone/<run>/ (OWASP shipped = released, patched = fixes)
RUNDIR = {("nat", "released"): "nat-released", ("nat", "fixes"): "nat-fixes",
          ("owasp", "released"): "owasp-shipped", ("owasp", "fixes"): "owasp-patched"}
SYN = ["synthetic-direct", "transitive-merged"]
POOLED = "synthetic-pooled"
FILES = SYN + ["realworld-merged"]                    # the files read; the pooled part is their sum (SYN)
PARTS = [("synthetic-direct", "Synthetic, direct"), ("transitive-merged", "Synthetic, transitive"),
         (POOLED, "Synthetic, pooled (direct + transitive)"), ("realworld-merged", "Real-world")]
JUST = [("vulnerable_code_not_in_execute_path", "VCNIEP"),
        ("vulnerable_code_cannot_be_controlled_by_adversary", "VCCA")]
AFF = "affected"
# metrics, in row order: (key, row label, lower is better, shown for run 2 too)
METRICS = [("status", "status accuracy", False, True),
           ("statjust", "status+justification acc.", False, True),
           ("fnr", "FNR, strict", True, True),
           ("fnr_lenient", "FNR, lenient", True, False),
           ("fpr", "FPR", True, True),
           ("rawr", "RAWR", True, True),
           ("off", r"\textsf{Off} share", True, False),
           ("rec_affected", r"recall \textsf{affected}", False, False)] + \
          [(f"rec_{j}", rf"recall \textsf{{{s}}}", False, False) for j, s in JUST]
JSONKEY = {"status": "status_accuracy", "statjust": "status_justification_accuracy", "fnr": "fnr",
           "fnr_lenient": "fnr_lenient", "fpr": "fpr", "rawr": "rawr"}
HEADLINE = [m for m, _, _, r2 in METRICS if r2]
OPTION = "table-rq3-results-layout"
# layout -> (parts, metrics, label, file in the paper)
LAYOUTS = {"full": (PARTS, METRICS, "tab:rq3-results-full", "tables/rq3-results-full.tex"),
           "compact": ([pt for pt in PARTS if pt[0] in (POOLED, "realworld-merged")],
                       [mt for mt in METRICS if mt[0] in HEADLINE], "tab:rq3-results", "tables/rq3-results.tex")}
# constant answers (baseline columns): (key, header, notes name)
CONST = [("na_" + j, rf"\textsf{{N}}+\textsf{{{s}}}", f"always not_affected + {s}") for j, s in JUST] + \
        [("aff", r"\textsf{A}", "always affected")]
# COMPARE files: metric name -> key
CMP_METRICS = {"status": "status", "status+just": "statjust", "strict FNR": "fnr", "lenient FNR": "fnr_lenient",
               "FPR": "fpr", "RAWR": "rawr"}


def _scope(path: Path) -> dict:
    try:
        return fl.load(path)["scopes"]["canonical"]
    except (OSError, ValueError, KeyError) as e:
        raise FigureError(f"{path}: no scopes.canonical ({e})") from e


def labels(sc: dict) -> dict:
    """Truth label -> number of samples (row sums of table6), only labels with samples."""
    return {lab: sum(row.values()) for lab, row in sc["table6"]["cells"].items() if sum(row.values())}


def metrics(sc: dict) -> dict:
    """One scope of a rq3 JSON -> metric key -> (k, n, source key in the scope)."""
    out = {m: (*fl.raw(sc[jk]["raw"]), f"scopes.canonical.{jk}.raw") for m, jk in JSONKEY.items()}
    out["off"] = (sc["n_off_out_of_vocab"], sc["n"], "scopes.canonical.n_off_out_of_vocab / n")
    row = sc["table6"]["cells"][AFF]
    out["rec_affected"] = (row[AFF], sum(row.values()),
                           "scopes.canonical.table6.cells.affected.affected / row sum")
    lab = labels(sc)
    for j, _ in JUST:
        pj = sc.get("per_justification_accuracy", {}).get(j)
        if pj:
            out[f"rec_{j}"] = (*fl.raw(pj["raw"]), f"scopes.canonical.per_justification_accuracy.{j}.raw")
        else:                                         # no sample with this label in the part
            out[f"rec_{j}"] = (0, lab.get(j, 0), "no sample with this label")
    return out


def pool(parts: list[dict]) -> dict:
    """The synthetic pooled part: k and n summed over the (disjoint) parts."""
    return {m: (sum(p[m][0] for p in parts), sum(p[m][1] for p in parts),
                "sum over " + " + ".join(SYN) + " of " + parts[0][m][2]) for m in parts[0]}


def baseline(lab: dict) -> dict:
    """(constant answer, metric) -> (k, n) on samples with these label counts; n == 0 means undefined.

    A constant answer is never Off. 'not_affected + j' gives every sample status not_affected and justification j;
    'affected' gives every sample status affected.
    """
    a = lab.get(AFF, 0)
    na = sum(v for k, v in lab.items() if k != AFF)
    n = a + na
    out = {}
    for j, _ in JUST:
        c, nj = "na_" + j, lab.get(j, 0)
        out.update({(c, "status"): (na, n), (c, "statjust"): (nj, n), (c, "fnr"): (a, a),
                    (c, "fnr_lenient"): (a, a), (c, "fpr"): (0, na), (c, "rawr"): (na - nj, na),
                    (c, "off"): (0, n), (c, "rec_affected"): (0, a)})
        for j2, _ in JUST:
            out[(c, f"rec_{j2}")] = (lab.get(j2, 0) if j2 == j else 0, lab.get(j2, 0))
    out.update({("aff", "status"): (a, n), ("aff", "statjust"): (a, n), ("aff", "fnr"): (0, a),
                ("aff", "fnr_lenient"): (0, a), ("aff", "fpr"): (na, na), ("aff", "rawr"): (0, 0),
                ("aff", "off"): (0, n), ("aff", "rec_affected"): (a, a)})
    for j2, _ in JUST:
        out[("aff", f"rec_{j2}")] = (0, lab.get(j2, 0))
    return out


def ivl(k: int, n: int) -> str:
    lo, hi = fl.wilson(k, n)
    return f"[{max(0.0, lo):.2f},{hi:.2f}]"


def cell(k: int, n: int, interval: bool = True) -> str:
    if n == 0:
        return "--"
    return f"${k}/{n}$" + (r" {\scriptsize" + ivl(k, n) + "}" if interval else "")


def parse_compare_run(path: Path) -> dict:
    """COMPARE-run1-run2.md -> {(run, tool, version, part, metric): 'k/n'} from its subset tables (every cell) and
    its headline tables (synthetic pooled, real-world)."""
    out, sec, head = {}, None, None
    for line in path.read_text().splitlines():
        if line.startswith("### "):
            m = re.match(r"### (NAT|OWASP) (released|fixes|shipped|patched)\b.*, CNP/VCNP-free subset", line)
            sec = (m.group(1).lower(), {"shipped": "released", "patched": "fixes"}.get(m.group(2), m.group(2))) \
                if m else None
            head = {"### Synthetic pooled": POOLED, "### Real-world merged": "realworld-merged"}.get(
                next((h for h in ("### Synthetic pooled", "### Real-world merged") if line.startswith(h)), ""))
            continue
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if sec and len(c) == 9 and c[1] == "canonical":
            for name, v in zip(CMP_METRICS, c[3:]):
                r1, r2 = (x.strip() for x in v.split("->"))
                out[(1, *sec, c[0], CMP_METRICS[name])] = r1
                out[(2, *sec, c[0], CMP_METRICS[name])] = r2
        elif head and len(c) == 10 and c[1] in CMP_METRICS:
            t, m = c[0].lower(), CMP_METRICS[c[1]]
            for (run, v), x in zip([(1, "released"), (1, "fixes"), (2, "released"), (2, "fixes")],
                                   (c[2], c[3], c[5], c[6])):
                out[(run, t, v, head, m, "headline")] = x.split(" ")[0]
    return out


def parse_compare_owasp(path: Path) -> dict:
    """COMPARE.md of the OWASP run -> {(tool, version, part, metric): 'k/n' or count} for the canonical rows."""
    out, part = {}, None
    cols = ["n", "status", "statjust", "fnr", "fnr_lenient", "fpr", "off"]
    for line in path.read_text().splitlines():
        if line.startswith("### "):
            part = line[4:].strip()
            continue
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        m = re.match(r"(NAT|OWASP) (released|fixes|shipped|patched)$", c[0]) if len(c) >= 10 else None
        if part and m and c[1] == "canonical":
            t = m.group(1).lower()
            v = {"shipped": "released", "patched": "fixes"}.get(m.group(2), m.group(2))
            for k, x in zip(cols, c[2:9]):
                out[(t, v, part, k)] = x
    return out


def _kn(x: tuple) -> str:
    return f"{x[0]}/{x[1]}"


def layout(inputs: Inputs) -> str:
    """The layout named by the inputs file's options (default full)."""
    opts = fl.load(inputs.file).get("options", {})
    if not isinstance(opts, dict):
        raise FigureError(f"inputs file {inputs.file}: \"options\" must be an object")
    lay = opts.get(OPTION, "full")
    if lay not in LAYOUTS:
        raise FigureError(f"inputs file {inputs.file}: {OPTION} is {lay!r}; one of {', '.join(LAYOUTS)}")
    return lay


def build(inputs: Inputs) -> tuple[str, str]:
    lay = layout(inputs)
    parts, mets, label, paper_file = LAYOUTS[lay]
    src1 = {tv: inputs.get(key) for tv, key in RUN1.items()}
    r2root = inputs.get("replicate-run2-alone")
    owasp_compare = inputs.opt("owasp-compare")
    src2 = {tv: r2root / "run2" / RUNDIR[tv] / "subset" for tv in RUN1}
    tvs = list(RUN1)

    scopes = {}                                       # (run, tool, version, part) -> scope
    for run, src in ((1, src1), (2, src2)):
        for tv, d in src.items():
            for p in FILES:
                f = d / f"{p}.rq3.json"
                if not f.is_file():
                    raise FigureError(f"run {run} {tv[0]} {tv[1]}: missing {f}")
                scopes[(run, *tv, p)] = _scope(f)

    # same samples everywhere: label counts per part equal in all eight sources
    lab = {}
    for p in FILES:
        ref = labels(scopes[(1, "nat", "released", p)])
        for run in (1, 2):
            for t, v in tvs:
                got = labels(scopes[(run, t, v, p)])
                if got != ref:
                    raise FigureError(f"labels differ: {p} run {run} {t} {v}: {got}, blueprint released run 1: {ref}")
        lab[p] = ref
    lab[POOLED] = {k: sum(lab[p].get(k, 0) for p in SYN) for k in set(lab[SYN[0]]) | set(lab[SYN[1]])}

    val = {}                                          # (run, tool, version, part) -> metric -> (k, n, source)
    for run in (1, 2):
        for t, v in tvs:
            for p in FILES:
                val[(run, t, v, p)] = metrics(scopes[(run, t, v, p)])
            val[(run, t, v, POOLED)] = pool([val[(run, t, v, p)] for p in SYN])
    base = {p: baseline(lab[p]) for p, _ in PARTS}
    for p, _ in PARTS:                                # recall affected = 1 - strict FNR (same samples)
        for (run, t, v, pp), mm in val.items():
            if pp == p and mm["rec_affected"][0] + mm["fnr"][0] != mm["fnr"][1]:
                raise FigureError(f"run {run} {t} {v} {p}: recall affected {_kn(mm['rec_affected'])} and strict FNR "
                                  f"{_kn(mm['fnr'])} do not add up")

    # ---- checks (notes) ---------------------------------------------------------------------------------------
    checks = []
    bad = [f"{t} {v} {p} {m}" for (run, t, v, p), mm in val.items() if run == 1 and p in FILES
           for m, jk in JSONKEY.items() if list(fl.wilson(*mm[m][:2])) != scopes[(1, t, v, p)][jk]["wilson95"]]
    checks.append("Check (figlib.wilson equals the JSON's wilson95 on every run-1 cell read from a file): "
                  + ("yes" if not bad else "NO: " + "; ".join(bad)))
    r1alone = r2root / "run1"
    if r1alone.is_dir():
        bad = []
        for t, v in tvs:
            for p in FILES:
                f = r1alone / RUNDIR[(t, v)] / "subset" / f"{p}.rq3.json"
                if not f.is_file():
                    bad.append(f"missing {f}")
                    continue
                o = metrics(_scope(f))
                bad += [f"{t} {v} {p} {m}: {_kn(o[m])} vs {_kn(val[(1, t, v, p)][m])}"
                        for m in o if o[m][:2] != val[(1, t, v, p)][m][:2]]
        checks.append(f"Check (rows of record equal `{r1alone}/<tool>/subset/`, every metric and part): "
                      "matches run2-alone/run1: " + ("yes" if not bad else "NO: " + "; ".join(bad)))
    bad, seen = [], 0
    for run in (1, 2):
        for t, v in tvs:
            f = (r2root / f"run{run}" / RUNDIR[(t, v)] / "subset" / f"{POOLED}.rq3.json")
            if f.is_file():
                seen += 1
                o = metrics(_scope(f))
                bad += [f"run {run} {t} {v} {m}: file {_kn(o[m])}, sum {_kn(val[(run, t, v, POOLED)][m])}"
                        for m in o if o[m][:2] != val[(run, t, v, POOLED)][m][:2]]
    if seen:
        checks.append(f"Check (synthetic pooled = sum of the two synthetic parts, against {seen} "
                      f"`{POOLED}.rq3.json` file(s) of run2-alone): " + ("yes" if not bad else "NO: " + "; ".join(bad)))
    cmp_run = r2root / "COMPARE-run1-run2.md"
    if cmp_run.is_file():
        got, bad = parse_compare_run(cmp_run), []
        for key, x in got.items():
            run, t, v, p, m = key[:5]
            mine = _kn(val[(run, t, v, p)][m])
            if x != mine and not (x == "n/a" and mine.endswith("/0")):
                bad.append(f"run {run} {t} {v} {p} {m}{' (headline)' if len(key) == 6 else ''}: COMPARE {x}, here {mine}")
        checks.append(f"Check ({len(got)} cells of `{cmp_run}`, run 1 and run 2, subset tables and headline): "
                      "matches COMPARE-run1-run2.md: " + ("yes" if not bad and got else "NO: " + ("; ".join(bad) or "no cell parsed")))
    if owasp_compare:
        got, bad = parse_compare_owasp(owasp_compare), []
        for (t, v, p, k), x in got.items():
            if p not in FILES:
                continue
            mm = val[(1, t, v, p)]
            mine = str(mm["off"][1]) if k == "n" else str(mm["off"][0]) if k == "off" else _kn(mm[k])
            if x != mine:
                bad.append(f"{t} {v} {p} {k}: COMPARE {x}, here {mine}")
        checks.append(f"Check ({len(got)} run-1 cells of `{owasp_compare}`, canonical rows): matches COMPARE.md: "
                      + ("yes" if not bad and got else "NO: " + ("; ".join(bad) or "no cell parsed")))

    # ---- table ----------------------------------------------------------------------------------------------------
    ncol = 1 + len(tvs) + len(CONST)
    L = [fl.header(NAME, inputs.command()).rstrip("\n"),
         "% Source: scopes.canonical of " + ", ".join(f"{p}.rq3.json" for p in FILES) + " (synthetic pooled = sum of "
         "the two synthetic parts); run 1: " + ", ".join(f"{t}-{v}={d}" for (t, v), d in src1.items())
         + f"; run 2: {r2root}/run2/<tool>/subset; layout {lay}",
         r"\begin{table}[tbp]", r"  \centering", r"  \footnotesize", r"  \setlength{\tabcolsep}{3pt}",
         r"  \caption{" + CAPTION[lay] + "}", rf"  \label{{{label}}}",
         r"  \begin{tabular}{@{}l " + " ".join("c" * len(fl.VERSIONS) for _ in fl.TOOLS) + " " + "c" * len(CONST)
         + "@{}}", r"    \toprule"]
    T = L.append
    nv = len(fl.VERSIONS)
    T("     & " + " & ".join(rf"\multicolumn{{{nv}}}{{c}}{{\textbf{{{tn}}}}}" for _, tn in fl.TOOLS)
      + rf" & \multicolumn{{{len(CONST)}}}{{c}}{{\textbf{{constant answer}}}} \\")
    rules, c0 = [], 2
    for _ in fl.TOOLS:
        rules.append(rf"\cmidrule(lr){{{c0}-{c0 + nv - 1}}}")
        c0 += nv
    rules.append(rf"\cmidrule(l){{{c0}-{c0 + len(CONST) - 1}}}")
    T("    " + "".join(rules))
    vh = [rf"\textbf{{{fl.vtex(v)}}}" for v, _ in fl.VERSIONS]       # bold like every column header; fixes in italics
    T(r"    \textbf{Metric} & " + " & ".join(vh * len(fl.TOOLS)) + " & " + " & ".join(rf"\textbf{{{h}}}" for _, h, _ in CONST)
      + r" \\")
    for i, (p, ptex) in enumerate(parts):
        T(r"    \midrule" if i == 0 else r"    \addlinespace[2pt]\midrule")
        lp = lab[p]
        desc = ", ".join(f"{lp.get(j, 0)} {s}" for j, s in [(AFF, r"\textsf{affected}")]
                         + [(j, rf"\textsf{{{s}}}") for j, s in JUST])
        T(rf"    \multicolumn{{{ncol}}}{{@{{}}l}}{{\textit{{{ptex}}}: $n={sum(lp.values())}$ ({desc})}} \\")
        for m, mtex, low, r2 in mets:
            if m.startswith("rec_") and not lp.get(m[4:], 0):
                continue                              # no sample with this label in the part (real-world VCCA)
            arrow = r"$\downarrow$" if low else r"$\uparrow$"
            cells = [cell(*val[(1, t, v, p)][m][:2]) for t, v in tvs]
            cells += [cell(*base[p][(c, m)], interval=False) for c, _, _ in CONST]
            T(f"    {mtex} {arrow} & " + " & ".join(cells) + r" \\")
            if r2:
                cells = [cell(*val[(2, t, v, p)][m][:2]) for t, v in tvs] + [""] * len(CONST)
                T(r"    \quad\textit{run 2} & " + " & ".join(cells) + r" \\")
    T(r"    \bottomrule")
    T(r"  \end{tabular}")
    T(r"\end{table}")
    tex = "\n".join(L) + "\n"

    # ---- notes ----------------------------------------------------------------------------------------------------
    tname = dict(fl.TOOLS)
    vname = {("owasp", "released"): "released (shipped)", ("owasp", "fixes"): "fixes (patched)"}
    md = [f"## {label} ({paper_file}), layout {lay} (option `{OPTION}`)", "",
          "Samples: OWASP's subset (no CNP/VCNP samples), scope `canonical` (admitted samples). Run 1 = rows of "
          "record: " + ", ".join(f"{tname[t]} {v} = `{d}` (key `{RUN1[(t, v)]}`)" for (t, v), d in src1.items())
          + f". Run 2 (#163): `{r2root}/run2/<dir>/subset/` (key `replicate-run2-alone`; dirs "
          + ", ".join(f"{RUNDIR[tv]}" for tv in tvs) + "). Every part read from `<part>.rq3.json`; synthetic pooled = "
          "k and n summed over synthetic-direct + transitive-merged (disjoint samples). Wilson 95% = figlib.wilson.",
          "", "Metric definitions (JSON `definitions`): status accuracy = `status_accuracy`; status+justification = "
          "`status_justification_accuracy` (affected: status only; Off is wrong); strict FNR = `fnr` (Off on an "
          "affected sample is a miss); lenient FNR = `fnr_lenient` = pred not_affected / (truth affected - pred Off), "
          "every Off dropped from the denominator; FPR = `fpr`; RAWR = `rawr`, denominator = truth-not_affected "
          "samples with the correct not_affected status; Off share = `n_off_out_of_vocab` / `n`; recall affected = "
          "`table6.cells.affected.affected` / row sum (= 1 - strict FNR, same samples); recall VCNIEP/VCCA = "
          "`per_justification_accuracy.<justification>`.", "",
          "### Label counts (row sums of `scopes.canonical.table6.cells`, equal in all eight sources: checked)", "",
          "| part | n | affected | VCNIEP | VCCA |", fl.mdrule(5)]
    for p, ptex in parts:
        lp = lab[p]
        md.append(f"| {ptex} | {sum(lp.values())} | {lp.get(AFF, 0)} | "
                  + " | ".join(str(lp.get(j, 0)) for j, _ in JUST) + " |")
    md += ["", "A recall row whose label has no sample in a part is left out of the table (real-world VCCA)."
           if lay == "full" else "Compact layout: only these parts and the headline metrics (with run 2) are shown; "
           "the full layout (tab:rq3-results-full) has every metric and part.",
           "", "### Every tool cell shown", "",
           "| part | metric | tool | version | run | k/n | value | Wilson 95% | source (key: file: JSON field) |",
           fl.mdrule(9)]
    for p, ptex in parts:
        for m, mtex, _, r2 in mets:
            mname = re.sub(r"\\textsf\{([^}]*)\}", r"\1", mtex)
            for run in ((1, 2) if r2 else (1,)):
                for t, v in tvs:
                    k, n, s = val[(run, t, v, p)][m]
                    key = RUN1[(t, v)] if run == 1 else f"replicate-run2-alone: run2/{RUNDIR[(t, v)]}/subset"
                    fname = f"{p}.rq3.json" if p != POOLED else " + ".join(f"{q}.rq3.json" for q in SYN)
                    pct = f"{100 * k / n:.1f}%" if n else "n/a"
                    md.append(f"| {ptex} | {mname} | {tname[t]} | {vname.get((t, v), v)} | {run} | {k}/{n} | {pct} | "
                              f"{ivl(k, n) if n else '--'} | {key}: {fname}: {s} |")
    md += ["", "### Constant answers (computed from the label counts above; never Off)", "",
           "| part | metric | " + " | ".join(nm for _, _, nm in CONST) + " |", fl.mdrule(2 + len(CONST))]
    for p, ptex in parts:
        for m, mtex, _, _ in mets:
            mname = re.sub(r"\\textsf\{([^}]*)\}", r"\1", mtex)
            md.append(f"| {ptex} | {mname} | " + " | ".join(
                (_kn(base[p][(c, m)]) if base[p][(c, m)][1] else "undefined (n=0)") for c, _, _ in CONST) + " |")
    md += ["", "### Changes released -> fixes, run 1 and run 2 (headline cells; pp; lower is better for FNR/FPR)", "",
           "| part | tool | metric | run 1 | change run 1 | run 2 | change run 2 | direction |", fl.mdrule(8)]
    for p, ptex in parts:
        for t, tn in fl.TOOLS:
            for m in HEADLINE:
                mname = re.sub(r"\\textsf\{([^}]*)\}", r"\1", dict((a, b) for a, b, _, _ in METRICS)[m])
                d, txt = [], []
                for run in (1, 2):
                    a, b = val[(run, t, "released", p)][m], val[(run, t, "fixes", p)][m]
                    d.append(100 * (b[0] / b[1] - a[0] / a[1]) if a[1] and b[1] else None)  # RAWR: n may be 0
                    txt.append(f"{_kn(a)} -> {_kn(b)}")
                if None in d:
                    md.append(f"| {ptex} | {tn} | {mname} | {txt[0]} | {'n/a' if d[0] is None else f'{d[0]:+.1f}'} | "
                              f"{txt[1]} | {'n/a' if d[1] is None else f'{d[1]:+.1f}'} | n/a (empty denominator) |")
                    continue
                same = ("no change in either run" if abs(d[0]) < 1e-9 and abs(d[1]) < 1e-9 else
                        "same direction" if d[0] * d[1] > 0 else
                        "change in one run only" if abs(d[0]) < 1e-9 or abs(d[1]) < 1e-9 else "REVERSED")
                md.append(f"| {ptex} | {tn} | {mname} | {txt[0]} | {d[0]:+.1f} | {txt[1]} | {d[1]:+.1f} | {same} |")
    md += ["", "### Caption fragment (for the coordinator; the .tex carries a short version)", "", CAPTION_MD[lay], ""]
    md += checks
    return tex, "\n".join(md) + "\n"


# The .tex carries a short caption so the table fits one page; the full text is the notes' caption fragment, from
# which the coordinator writes the paper caption.
_FULL_TEX = (r"\jawed{RQ3 results on the same admitted samples (OWASP's subset, no \textsf{CNP} or \textsf{VCNP} samples):"
             r" $k/n$ and Wilson 95\% interval; unlabeled rows: run 1; \emph{run 2}: the headline cells of"
             r" the second run; \emph{fixes}: each tool's defects fixed. Constant answer: a tool that always"
             r" answers \textsf{not\_affected} with \textsf{VCNIEP} or \textsf{VCCA} (\textsf{N}+), or"
             r" \textsf{affected} (\textsf{A}); -- where the denominator is empty.}")
_COMPACT_TEX = (r"\jawed{RQ3 headline results on the same admitted samples (OWASP's subset, no \textsf{CNP} or"
                r" \textsf{VCNP} samples): $k/n$ and Wilson 95\% interval; unlabeled rows: run 1;"
                r" \emph{run 2}: the second run; \emph{fixes}: each tool's defects fixed. Constant answer: a"
                r" tool that always answers \textsf{not\_affected} with \textsf{VCNIEP} or \textsf{VCCA}"
                r" (\textsf{N}+), or \textsf{affected} (\textsf{A}); -- where the denominator is empty."
                r" Table~\ref{tab:rq3-results-full} gives every metric per part.}")
_FULL_MD = (
    "RQ3 results of both tools, released and *fixes* (OWASP's tool: shipped and patched), on the same admitted "
    "samples: OWASP's subset, without CNP and VCNP samples; *fixes* is each tool with its defects fixed. Each cell is "
    "k/n with its Wilson 95% interval; unlabeled rows are run 1, the rows of record; *run 2* repeats the "
    "headline cells on the second run of every tool. Strict FNR counts an Off output on an affected "
    "sample as a miss, lenient FNR leaves the Off outputs out of its denominator; RAWR is taken over the samples "
    "given the correct not_affected status; Off is never credited. Constant answer: the score of a tool that gives "
    "every sample the same answer, not_affected with VCNIEP (N+VCNIEP), with VCCA (N+VCCA), or affected (A); -- "
    "where the denominator is empty.")
_COMPACT_MD = (
    "RQ3 headline results of both tools, released and *fixes* (OWASP's tool: shipped and patched), on the same "
    "admitted samples: OWASP's subset, without CNP and VCNP samples; synthetic samples (direct and transitive builds "
    "pooled) and real-world samples; *fixes* is each tool with its defects fixed. Each cell is k/n with its Wilson "
    "95% interval; unlabeled rows are run 1, the rows of record; *run 2* is the second run of every "
    "tool. Strict FNR counts an Off output on an affected sample as a miss; Off is never credited. Constant answer: "
    "the score of a tool that gives every sample the same answer, not_affected with VCNIEP (N+VCNIEP), with VCCA "
    "(N+VCCA), or affected (A); -- where the denominator is empty. RAWR is taken over the samples given the "
    "correct not_affected status. Table tab:rq3-results-full (appendix) gives every metric, per build.")
CAPTION = {"full": _FULL_TEX, "compact": _COMPACT_TEX}
CAPTION_MD = {"full": _FULL_MD, "compact": _COMPACT_MD}
