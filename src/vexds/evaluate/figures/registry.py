"""Every planned figure and table of `vexds report figure`: name -> module, in paper order.

All names are listed here already, so adding a figure means adding its module file only (README.md); a name whose
module does not exist yet fails with "not ported yet".
"""
from __future__ import annotations

import importlib
import importlib.util
from types import ModuleType

from vexds.evaluate.figures.inputs import FigureError

PKG = "vexds.evaluate.figures"

# name -> (module in this package, what it is: paper label and the temporary script it ports)
FIGURES: dict[str, tuple[str, str]] = {
    "fig10-labels": ("fig10_labels", "fig:rq3-labels, verdict outcome per label, both tools (paper-figs-tmp/fig_rq3_labels.py)"),
    "fig11-causes": ("fig11_causes", "fig:rq3-causes, failure causes per version (paper-figs-tmp/fig_rq3_causes.py)"),
    "fig12-versions": ("fig12_versions", "fig:rq3-versions, metrics per part and version (paper-figs-tmp/fig_rq3_versions.py)"),
    "fig13-tradeoff": ("fig13_tradeoff", "fig:rq3-tradeoff, strict FNR over FPR (paper-figs-tmp/fig_rq3_tradeoff.py)"),
    "fig14-robustness": ("fig14_robustness", "fig:rq3-robustness, paired flip rates (paper-figs-tmp/fig_rq3_robustness.py)"),
    "table-rq3-results": ("table_rq3_results", "RQ3 results table per tool and version (new, no temporary script)"),
}


def ported(name: str) -> bool:
    return importlib.util.find_spec(f"{PKG}.{FIGURES[name][0]}") is not None


def load(name: str) -> ModuleType:
    """The module of a figure; FigureError for an unknown name or one not ported yet."""
    if name not in FIGURES:
        raise FigureError(f"unknown figure {name!r}; known: {', '.join(FIGURES)}")
    mod = f"{PKG}.{FIGURES[name][0]}"
    if not ported(name):
        raise FigureError(f"figure {name!r} is not ported yet (no module {mod}; "
                          f"see src/vexds/evaluate/figures/README.md)")
    m = importlib.import_module(mod)
    if not callable(getattr(m, "build", None)):
        raise FigureError(f"module {mod} has no build(inputs) function")
    return m


def listing() -> str:
    """One line per name: ported or not, and what it is (for --help and --list)."""
    return "\n".join(f"  {n:<18} {'ported' if ported(n) else 'not ported yet':<15} {d}"
                     for n, (_, d) in FIGURES.items())
