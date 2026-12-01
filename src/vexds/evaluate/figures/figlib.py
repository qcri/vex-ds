"""Shared helpers for the Evaluation figures (port of paper-figs-tmp/figlib.py, see README.md).

Standard library only. Every figure is plain TikZ (libraries already loaded by
main.tex: patterns, shapes.geometric), written as one `figure` environment.
The constants and helpers are those of the temporary scripts, unchanged, so a ported figure's output is
byte-identical to theirs apart from the header lines (`header`).
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

# The generator versions compared, all on the same samples.
# Names as in the eval text: released; fixes = six defects fixed, no web search.
# The "fixes + search" run (tables/nat-pretriage3) is left out (Jawed, 2026-11-26): its self-hosted
# search backend returned mostly irrelevant results, so it measured junk search, not web search
# (.claude/WORKBOARD.md item 38). To add a version back after the corrected search run, append it here
# (key = the `<tool>-<key>` input of the inputs file) with a marker style `v<key>` in STYLES and a fill in BAR;
# the styles of "search" are kept below (unused) for that rerun.
VERSIONS = [("released", "released"), ("fixes", "fixes")]
VSHORT = dict(VERSIONS)

# Paper order of the labels. Keys as in the rq2/rq3 JSON (CISA justification names).
LABELS = [("affected", r"\textsf{affected}"),
          ("component_not_present", r"\textsf{CNP}"),
          ("vulnerable_code_not_present", r"\textsf{VCNP}"),
          ("vulnerable_code_not_in_execute_path", r"\textsf{VCNIEP}"),
          ("vulnerable_code_cannot_be_controlled_by_adversary", r"\textsf{VCCA}")]

# Parts of the rq3 reports: (file stem, row label).
PARTS = [("synthetic-direct", "synthetic, direct"),
         ("transitive-merged", "synthetic, transitive"),
         ("realworld-merged", "real-world")]

# Colours, the same in every figure and table: the paper's palette.tex, by role (2026-12-01 style pass). The figures
# name these colours; `with_palette` adds a \providecolor line for each name a figure uses, so its output compiles on
# its own while palette.tex (\input in main.tex) decides the colours in the paper. Keep PALETTE equal to palette.tex.
PALETTE = {
    # neutrals
    "vexInk": "000000", "vexInkSoft": "404040", "vexMuted": "666666", "vexRule": "A6A6A6",
    "vexGrid": "D9D9D9", "vexFill": "E0E0E0", "vexBand": "F2F2F2",
    # versions x tools: shade = version (dark released, light fixes), hue = tool
    "vexBpReleased": "000000", "vexBpFixes": "999999", "vexBpEdge": "000000",
    "vexAccent": "AA3377", "vexOwReleased": "AA3377", "vexOwFixes": "E1B8CF", "vexOwEdge": "661F47",
    # failure-cause groups (Fig. 11): hue = group, shade = version
    "vexReasonReleased": "00785C", "vexReasonFixes": "52B59A", "vexReasonEdge": "003D2F",
    "vexDefectReleased": "A07000", "vexDefectFixes": "CFA22E", "vexDefectEdge": "5A3F00",
    # verdict outcomes (Fig. 10)
    "vexOutCorrect": "333333", "vexOutRawr": "737373", "vexOutWrong": "D47A66", "vexOutOff": "8C8C8C",
    # bars of rejected candidates (Figs. 8, 9)
    "vexBar": "595959",
}
COLORS = "%PALETTE%"                                  # placeholder line, filled by with_palette


def with_palette(tex: str) -> str:
    """Replace the COLORS placeholder by one \\providecolor per palette colour the figure names (in PALETTE order)."""
    used = [n for n in PALETTE if re.search(n + r"(?![A-Za-z])", tex)]
    return tex.replace(COLORS, "".join(rf"\providecolor{{{n}}}{{HTML}}{{{PALETTE[n]}}}" for n in used), 1)


# Scale of every share axis (Figs. 10-14): "percent" (0, 25, ..., 100 %) or "fraction" (0, .25, ..., 1). Switch here.
SHARE_SCALE = "percent"


def share_tick(t: float, last: bool = False) -> str:
    """Tick label of a share t in [0, 1]; `last`: the axis' end tick, which carries the unit (percent)."""
    if SHARE_SCALE == "percent":
        return f"{round(t * 100)}" + (r"\,\%" if last else "")
    return "0" if t == 0 else "1" if t == 1 else f"{t:g}".lstrip("0")


# Text styles, the same in every data figure: body \sffamily\scriptsize (STYLES), panel titles TITLE, axis titles
# AXIS (muted, under the axis), tick labels TICK.
TITLE = r"font=\sffamily\footnotesize\bfseries"
AXIS = "vexMuted"
TICK = "vexMuted, anchor=north, inner sep=1.5pt"

STYLES = (r"font=\sffamily\scriptsize, "
          r"vreleased/.style={circle, fill=vexBpReleased, draw=vexBpEdge, line width=0.4pt, inner sep=0pt, minimum size=4.4pt}, "
          r"vfixes/.style={regular polygon, regular polygon sides=3, fill=vexBpFixes, draw=vexBpEdge, line width=0.4pt, inner sep=0pt, minimum size=6.2pt}, "
          r"vsearch/.style={rectangle, fill=white, draw=vexInk, line width=0.6pt, inner sep=0pt, minimum size=4.0pt}, "
          r"whisker/.style={line width=0.6pt}, "
          r"gridline/.style={vexGrid, line width=0.3pt}, "
          r"rowband/.style={fill=vexBand}")
# The two tools of RQ3 (2026-11-28): the blueprint (NAT) and OWASP's SBOM-VEX-Taint-Analysis. A marker's shape is the
# version (circle released, triangle fixes), its colour the tool (greys: blueprint, as vreleased/vfixes; accent: OWASP).
# OWASP "shipped" = released, "patched" = fixes. Every RQ3 figure that shows both tools adds TOOL_STYLES.
TOOLS = [("nat", "blueprint"), ("owasp", "OWASP's tool")]
TOOL_STYLES = (r"oreleased/.style={circle, fill=vexOwReleased, draw=vexOwEdge, line width=0.4pt, inner sep=0pt, minimum size=4.4pt}, "
               r"ofixes/.style={regular polygon, regular polygon sides=3, fill=vexOwFixes, draw=vexOwEdge, line width=0.4pt, inner sep=0pt, minimum size=6.2pt}")
MSTYLE = {("nat", "released"): "vreleased", ("nat", "fixes"): "vfixes",
          ("owasp", "released"): "oreleased", ("owasp", "fixes"): "ofixes"}
WHISKER = {"nat": "vexInk", "owasp": "vexOwEdge"}     # whisker colour per tool
# Bar fills per version (Figures with bars instead of markers): same shades.
BAR = {"released": "fill=vexBpReleased, draw=vexInk",
       "fixes": "fill=vexBpFixes, draw=vexInk",
       "search": "fill=white, draw=vexInk"}


def vtex(v: str) -> str:
    """A version's name as the paper sets it: released upright, *fixes* in italics (captions, rows, legends)."""
    name = VSHORT[v]
    return name if v == "released" else rf"\emph{{{name}}}"


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """Wilson 95% interval, as in `vexds report rq3` (`vexds.evaluate.stats.rate`; equal there, unit-tested)."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(c - h, 4), round(c + h, 4))


def raw(s: str) -> tuple[int, int]:
    """'k/n' (a report's `raw` field) -> (k, n)."""
    k, n = s.split("/")
    return int(k), int(n)


def load(path) -> dict:
    return json.loads(Path(path).read_text())


def header(name: str, command: str) -> str:
    """First lines of every generated file: the figure and the exact command (it names the inputs file).

    The temporary scripts wrote `% Generated by .../<script>.py ...` and `% Command: python3 <script> <args>` here;
    these two lines are the only ones a port changes.
    """
    return (f"% Generated by `vexds report figure {name}`; do not edit by hand.\n"
            f"% Command: {command}\n")


def body(tex: str) -> str:
    """The text after the leading `%` comment lines (header and source lines, which name local paths)."""
    lines = tex.split("\n")
    i = 0
    while i < len(lines) and lines[i].startswith("%"):
        i += 1
    return "\n".join(lines[i:])


def f(x: float) -> str:
    """A coordinate or rate: at most three decimals, no trailing zeros."""
    return f"{x:.3f}".rstrip("0").rstrip(".") if x != 0 else "0"


def offsets(step: float) -> list[float]:
    """Vertical offsets of the versions' markers within a row, centred on the row."""
    nv = len(VERSIONS)
    return [step * ((nv - 1) / 2 - j) for j in range(nv)]


def mdrule(ncols: int) -> str:
    """Markdown table rule for ncols columns."""
    return "|" + "---|" * ncols


def marker(version: str, x: float, y: float) -> str:
    return f"\\node[v{version}] at ({f(x)},{f(y)}) {{}};"
