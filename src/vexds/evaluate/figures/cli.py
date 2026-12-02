"""`vexds report figure <name> --inputs F --out F.tex [--notes F.md]`: one paper figure (or table) as TikZ/LaTeX.

Reads only the files the inputs file names (JSON written by `vexds report rq3` and the other reports); writes the
.tex (its first lines name this command) and, with --notes, a Markdown fragment with every number shown, its source
and the check lines. No dataset, DB, Docker or model call.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vexds.evaluate.figures import registry
from vexds.evaluate.figures.inputs import FigureError, Inputs


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="figures:\n" + registry.listing())
    ap.add_argument("name", nargs="?", help="figure or table name (see the list below)")
    ap.add_argument("--inputs", type=Path, help="inputs file (JSON, see configs/paper-figures/)")
    ap.add_argument("--out", type=Path, help="the .tex file to write")
    ap.add_argument("--notes", type=Path, help="also write the numbers and checks as Markdown")
    ap.add_argument("--list", action="store_true", help="list the figures and whether each is ported")
    a = ap.parse_args(argv)
    if a.list:
        print(registry.listing())
        return 0
    if not (a.name and a.inputs and a.out):
        ap.error("needs NAME, --inputs and --out (or --list)")
    try:
        mod = registry.load(a.name)
        tex, notes = mod.build(Inputs.load(a.inputs, name=a.name, argv=argv))
    except FigureError as e:
        print(f"vexds report figure: {e}", file=sys.stderr)
        return 2
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(tex)
    if a.notes:
        a.notes.parent.mkdir(parents=True, exist_ok=True)
        a.notes.write_text(notes)
    print(f"wrote {a.out}" + (f" and {a.notes}" if a.notes else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
