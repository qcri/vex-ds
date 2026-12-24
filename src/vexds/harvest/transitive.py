"""`vexds seed transitive`: the transitive setting of a v2 direct seed (#37).

The folder `<seed_id>-transitive/` is the direct seed's four files with five edits and
nothing else (wiki/decisions/2026-11-11-seed-transitive-command.md):

  seed.yaml          seed_id; a header comment naming the direct seed and its commit
  mutation.yaml      seed_id; a header comment
  synth.yaml         seed_id; `transitive: true`; `reach_via: []`, written out
  verification.yaml  seed_id; `v_stat.engine: codeql`

The vulnerability facts stay the direct seed's, so both settings test one CVE
definition (#111). `reach_via` stays empty: the build has SYNTH name the wrapper M and
checks the name against PyPI before the app is generated (`build.synth.choose_wrapper_name`).
`v_stat.engine` is a label edit: `semgrep` and `codeql` both run CodeQL and Pysa since #78
(`verify.stat.REACH_ENGINES`). The files are edited as text, so comments and key order
stay; the result is loaded and compared with the direct seed before it is kept.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..spec.v2 import FILES, PROVENANCE_FILE, SeedBundle

SUFFIX = "-transitive"
#: An edited line's end: its inline comment, if any, is kept (`\g<1>`); trailing blanks are not.
END = r"([ \t]+#.*?)?[ \t]*$"

SEED_HEADER = """\
# The transitive setting of {sid}: the vulnerability facts below are the direct seed's
# ({origin}, copied by `vexds seed transitive`),
# so both settings test the same CVE definition.
"""
MUTATION_HEADER = "# The direct seed's choices.\n"
REACH_VIA = """\
# The wrapper M is SYNTH's: the build names it, checks the name is not on PyPI, and fills
# reach_via before the app is generated (#37).
reach_via: []
"""
ENGINE = """\
  # The transitive setting's: CodeQL and Pysa follow the app into the installed M (#103).
  engine: codeql
"""


class TransitiveError(ValueError):
    """A seed this command does not turn into a transitive one; the message says why."""


def _origin(direct: Path) -> str:
    """The direct seed's folder (repo-relative) and the commit it was copied at."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(direct), *args], capture_output=True,
                              text=True, check=True).stdout.strip()
    try:
        top = Path(git("rev-parse", "--show-toplevel"))
        sha = git("log", "-1", "--format=%h", "--", ".")
        dirty = bool(git("status", "--porcelain", "--", "."))
    except (subprocess.CalledProcessError, FileNotFoundError):
        return f"{direct.name}/, outside git"
    where = f"{direct.resolve().relative_to(top.resolve()).as_posix()}/"
    if not sha:
        return f"{where}, not committed"
    return f"{where} at {sha}" + (" with uncommitted changes" if dirty else "")


def _sub_once(pattern: str, repl: str, text: str, what: str) -> str:
    new, n = re.subn(pattern, repl, text, count=1, flags=re.M)
    if n != 1:
        raise TransitiveError(f"cannot find {what}")
    return new


def _engine(text: str) -> str:
    """`v_stat.engine: codeql` in verification.yaml's block layout. The comment lines
    right above the old engine line explained that engine, so they go with it."""
    lines = text.splitlines(keepends=True)
    start = next((i for i, ln in enumerate(lines) if re.match(r"v_stat:\s*$", ln)), None)
    if start is None:
        if any(re.match(r"v_stat:", ln) for ln in lines):
            raise TransitiveError("verification.yaml: v_stat is not a block mapping")
        # No v_stat block: the schema's default engine is codeql already.
        return text
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].strip() and not lines[i].startswith((" ", "\t"))), len(lines))
    at = next((i for i in range(start + 1, end) if re.match(r"  engine:", lines[i])), None)
    if at is None:
        return "".join(lines[:start + 1]) + ENGINE + "".join(lines[start + 1:])
    first = at
    while first > start + 1 and lines[first - 1].lstrip().startswith("#"):
        first -= 1
    return "".join(lines[:first]) + ENGINE + "".join(lines[at + 1:])


def _edited(texts: dict[str, str], sid: str, tid: str, origin: str) -> dict[str, str]:
    seed_line = rf"^seed_id:[ \t]*['\"]?{re.escape(sid)}['\"]?{END}"
    out = {name: _sub_once(seed_line, rf"seed_id: {tid}\g<1>", text, f"{name}.yaml: seed_id")
           for name, text in texts.items()}
    out["seed"] = SEED_HEADER.format(sid=sid, origin=origin) + out["seed"]
    out["mutation"] = MUTATION_HEADER + out["mutation"]
    synth = _sub_once(rf"^transitive:[ \t]*false{END}", r"transitive: true\g<1>", out["synth"],
                      "synth.yaml: `transitive: false`")
    if re.search(r"^reach_via:", synth, flags=re.M):
        synth = _sub_once(r"^reach_via:.*\n", REACH_VIA, synth, "synth.yaml: reach_via")
    else:
        synth = _sub_once(r"^(consumer:.*\n)", lambda m: m.group(1) + REACH_VIA, synth,
                          "synth.yaml: consumer")
    out["synth"] = synth
    out["verification"] = _engine(out["verification"])
    return out


def _same_facts(direct: SeedBundle, made: SeedBundle) -> None:
    """The made seed differs from the direct one by the five edits only."""
    def dump(b: SeedBundle, name: str, exclude: set[str] = frozenset()) -> dict:
        return getattr(b, name).model_dump(exclude={"seed_id", *exclude})
    diffs = [n for n in ("seed", "mutation") if dump(direct, n) != dump(made, n)]
    if dump(direct, "synth", {"transitive", "reach_via"}) != dump(made, "synth", {"transitive", "reach_via"}):
        diffs.append("synth")
    if not (made.synth.transitive and made.synth.reach_via == []):
        diffs.append("synth (transitive, reach_via)")
    vd, vm = dump(direct, "verification"), dump(made, "verification")
    vd["v_stat"].pop("engine")
    if vm["v_stat"].pop("engine") != "codeql" or vd != vm:
        diffs.append("verification")
    if diffs:
        raise TransitiveError(f"the copy differs from the direct seed beyond the five edits in: "
                              f"{', '.join(diffs)}")


def make_transitive(direct: Path, out_root: Path) -> Path:
    """Write `<out_root>/<seed_id>-transitive/` from the v2 direct seed `direct` and
    return it. Raises TransitiveError (or the loader's error) for a seed it refuses."""
    direct = Path(direct)
    if not (direct / "seed.yaml").is_file():
        raise TransitiveError(f"{direct}: not a schema v2 seed folder (no seed.yaml)")
    b = SeedBundle.load(direct)
    sid = b.seed.seed_id
    if b.synth.consumer == "provided":
        raise TransitiveError(f"{sid}: a provided app brings its own topology and reach_via")
    if b.synth.transitive or sid.endswith(SUFFIX):
        raise TransitiveError(f"{sid}: already transitive")
    tid = sid + SUFFIX
    dst = Path(out_root) / tid
    if dst.exists():
        raise TransitiveError(f"{dst} already exists; remove it to write it again")
    texts = {name: (direct / f"{name}.yaml").read_text() for name in FILES}
    made = _edited(texts, sid, tid, _origin(direct))
    prov = direct / PROVENANCE_FILE                  # a split seed's provenance goes with it, renamed
    prov_text = (_sub_once(rf"^seed_id:[ \t]*['\"]?{re.escape(sid)}['\"]?{END}", rf"seed_id: {tid}\g<1>",
                           prov.read_text(), f"{PROVENANCE_FILE}: seed_id") if prov.is_file() else None)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{tid}.", dir=dst.parent))
    try:
        for name, text in made.items():
            (tmp / f"{name}.yaml").write_text(text)
        if prov_text is not None:
            (tmp / PROVENANCE_FILE).write_text(prov_text)
        _same_facts(b, SeedBundle.load(tmp))
        tmp.rename(dst)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return dst


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds seed transitive",
        description="Write the transitive setting of v2 direct seeds: <out>/<seed_id>-transitive/, "
                    "the direct seed's files with seed_id, `transitive: true`, an empty reach_via "
                    "(the build has SYNTH name the wrapper) and `v_stat.engine: codeql`.")
    ap.add_argument("seeds", nargs="+", type=Path, help="v2 direct seed folders")
    ap.add_argument("--out", type=Path, required=True,
                    help="folder to write <seed_id>-transitive/ into")
    a = ap.parse_args(argv)
    bad = 0
    for d in a.seeds:
        try:
            print(f"wrote {make_transitive(d, a.out)}")
        except (TransitiveError, ValueError, FileNotFoundError) as e:
            bad += 1
            print(f"refused {d}: {e}", file=sys.stderr)
    return 1 if bad else 0
