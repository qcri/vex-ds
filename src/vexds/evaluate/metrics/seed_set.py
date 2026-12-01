#!/usr/bin/env python3
r"""The paper's two seed tables: the seed set by class (tab:seedset) and the list of its CVEs
(tab:seed-list, appendix).

Reads the seed of every seed dir in the given built datasets: the seed.json the build
stored, else the seed's spec (a seed a rebuild did not touch may have none), found as in
`vexds report paper` (--seeds, default every datasets/*/spec/seeds of the repo). The class
is the seed's mutation profile (`profile_for`), made one per CVE as `vexds report paper`
does. Builds of one CVE that disagree on the library, version, CWEs or api_c stop the
report, and so does a seed outside the two classes.

Writes, into --out:
  seed-set.tex   per class and kind of vulnerability: the kind with its CWEs, the number of
                 CVEs and the libraries (tab:seedset). The caption counts CVEs, packages and
                 seeds, and names the CVEs without a direct or a transitive seed.
  seed-list.tex  per class, one row per CVE: library and version, CVE, CWEs (ascending) and
                 api_c (`sink.fq_call`, stored as `cve.location.fq_call`) (tab:seed-list).

The kind of a CVE is named from its class and one of its CWEs (KIND_NAMES). Generic CWEs
(CWE-20, `generic` in mutation_profiles.yaml) and CWEs that map to the other class decide
none, as they decide no class: the PyYAML advisory lists CWE-20 and CWE-502, and only
CWE-502 counts. A CVE whose CWEs name no kind, or two, stops the report.

Each dataset is BUILD=DATASET, BUILD being `direct` or `transitive`; a BUILD may take
several datasets. Seed ids are not printed (only libraries, CVEs and calls), so no app
name reaches the tables. The caption names a library as its seed's purl writes it.

    vexds report seed-set --out paper/tables \
        --part direct=datasets/rebuild/synthetic-direct \
        --part transitive=datasets/rebuild/synthetic-transitive \
        --part transitive=datasets/rebuild/transitive10
"""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from vexds.build.mutate import profile_for
from vexds.evaluate.metrics.paper import _kv, _seed, one_profile_per_cve, spec_seeds
from vexds.paths import REPO_ROOT
from vexds.spec import profiles as profiles_mod
from vexds.store import progstore

PROG = "vexds report seed-set"
BUILDS = ["direct", "transitive"]
# (profile, how the tables name it), in table order
GROUPS = [("sanitizable_input", r"sanitizable\vbu input"), ("unsafe_parser", r"unsafe\vbu parser")]
# class -> CWE -> the kind of vulnerability it names in that class
KIND_NAMES = {
    "sanitizable_input": {"CWE-78": "OS command injection", "CWE-94": "code injection",
                          "CWE-22": "path traversal", "CWE-918": "server-side request forgery"},
    "unsafe_parser": {"CWE-502": "deserialization", "CWE-94": "template injection",
                      "CWE-1336": "template injection"},
}
SAME = ["library", "version", "profile", "cwe", "api"]
FILES = ("seed-set.tex", "seed-list.tex")


def _cwe_num(c: str) -> int:
    return int(c.replace("CWE-", ""))


def seed_row(seed_dir: Path, build: str, specs: dict[str, Path]) -> dict:
    """What the tables need from one seed: the stored seed, else its spec."""
    seed = _seed(seed_dir, specs)
    name = seed.library.purl.split("/")[-1]
    cwes = sorted(seed.cve.cwe, key=_cwe_num)
    return dict(seed_id=seed.seed_id, build=build, cve=seed.cve.id, name=name,
                library=name.lower(), version=seed.library.version,
                profile=profile_for(seed), profile_set=seed.mutation_profile is not None,
                cwes=cwes, cwe=", ".join(c.replace("CWE-", "") for c in cwes),
                api=seed.cve.location.fq_call)


def load_seeds(parts: list[tuple[str, Path]], specs: dict[str, Path]) -> list[dict]:
    """One row per seed dir that a build wrote (metrics.json or seed.json), in part order."""
    rows = []
    for build, ds in parts:
        for d in sorted(p for p in ds.iterdir() if p.is_dir()):
            if (d / "metrics.json").is_file() or (d / progstore.SEED_FILE).is_file():
                rows.append(seed_row(d, build, specs))
    return rows


def kind_of(cve: str, profile: str, cwes: list[str]) -> tuple[str, list[str]]:
    """The kind of vulnerability and the CWEs that name it. Generic CWEs and CWEs that map
    to another class are left out, as `profile_of` leaves them out of the class."""
    table = profiles_mod.load()
    deciding = [c for c in cwes
                if c not in table.generic and table.cwe.get(c, profile) in (profile, profiles_mod.PER_SEED)]
    names = KIND_NAMES.get(profile, {})
    unnamed = [c for c in deciding if c not in names]
    kinds = {names[c] for c in deciding if c in names}
    if unnamed or len(kinds) != 1:
        raise SystemExit(f"{cve}: CWEs {cwes} in class {profile} name no single kind "
                         f"(deciding {deciding}; add to {PROG}'s KIND_NAMES: {unnamed or deciding})")
    return kinds.pop(), deciding


def by_cve(rows: list[dict]) -> dict[str, dict]:
    """CVE -> its row: the fields its builds share, the builds it has, its kind."""
    out: dict[str, dict] = {}
    for s in rows:
        r = out.setdefault(s["cve"], {"builds": set(), "name": s["name"], "cwes": s["cwes"]})
        for k in SAME:
            if k in r and r[k] != s[k]:
                raise SystemExit(f"{s['cve']}: {k} differs between builds: {r[k]} / {s[k]}")
            r[k] = s[k]
        if s["build"] in r["builds"]:
            raise SystemExit(f"{s['cve']}: two {s['build']} seeds")
        r["builds"].add(s["build"])
    left = sorted(c for c, r in out.items() if r["profile"] not in dict(GROUPS))
    if left:
        raise SystemExit(f"seeds outside the two classes: {left}")
    for c, r in out.items():
        r["kind"], r["kind_cwes"] = kind_of(c, r["profile"], r["cwes"])
    return out


def _tt(x: str) -> str:
    return r"\texttt{" + x.replace("_", r"\_") + "}"


def _and(xs: list[str]) -> str:
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def _ordered(rows: dict[str, dict], key: str) -> list[tuple[str, dict]]:
    """The CVEs of one class, by library then CVE."""
    return sorted(((c, r) for c, r in rows.items() if r["profile"] == key),
                  key=lambda cr: (cr[1]["library"], cr[0]))


def _header(rows: dict[str, dict], sources: str) -> list[str]:
    n_seeds = sum(len(r["builds"]) for r in rows.values())
    return [f"% Generated by `{PROG}` from the seeds of {sources}",
            f"% ({len(rows)} CVEs, {n_seeds} seeds). Do not edit by hand."]


def _without(rows: dict[str, dict], build: str) -> list[str]:
    """The CVEs without a seed of this build, in table order, named by library (and CVE when
    the set has another CVE of that library)."""
    per_lib = Counter(r["library"] for r in rows.values())
    out = []
    for key, _ in GROUPS:
        for c, r in _ordered(rows, key):
            if build not in r["builds"]:
                out.append(_tt(r["name"]) + (f" {c}" if per_lib[r["library"]] > 1 else ""))
    return out


def seed_set_table(rows: dict[str, dict], sources: str) -> str:
    n_seeds = sum(len(r["builds"]) for r in rows.values())
    n_libs = len({r["library"] for r in rows.values()})
    no_direct, no_trans = _without(rows, "direct"), _without(rows, "transitive")
    direct = "a direct seed per CVE" if not no_direct else "a direct seed for all but " + _and(no_direct)
    trans = ("a transitive one per CVE" if not no_trans else
             "no transitive one" if len(no_trans) == len(rows) else "a transitive one for all but " + _and(no_trans))
    out = _header(rows, sources) + [
        r"\begin{table}[tbp]", r"  \centering", r"  \footnotesize", r"  \setlength{\tabcolsep}{4pt}",
        r"  \renewcommand{\arraystretch}{1.1}",
        r"  \caption{Seed set by vulnerability class: " +
        f"{len(rows)} CVEs in {n_libs} Python packages, {n_seeds} seeds ({direct},",
        f"  and {trans}).",
        r"  Table~\ref{tab:seed-list} (Appendix~\ref{app:vuln-levels}) lists each CVE with its version and "
        r"vulnerable API.}",
        r"  \label{tab:seedset}",
        r"  \begin{tabular}{@{}l l r >{\RaggedRight\arraybackslash}p{0.42\linewidth}@{}}", r"    \toprule",
        r"    \textbf{Class} & \textbf{Kind (CWE)} & \textbf{CVEs} & \textbf{Libraries} \\"]
    for key, name in GROUPS:
        g = _ordered(rows, key)
        kinds: dict[str, list[tuple[str, dict]]] = {}
        for c, r in g:
            kinds.setdefault(r["kind"], []).append((c, r))
        cwes = {k: sorted({x for _, r in cs for x in r["kind_cwes"]}, key=_cwe_num) for k, cs in kinds.items()}
        order = sorted(kinds, key=lambda k: (-len(kinds[k]), _cwe_num(cwes[k][0])))
        out.append(r"    \midrule")
        for i, k in enumerate(order):
            libs = Counter(r["library"] for _, r in kinds[k])
            cell = ", ".join(_tt(lib) + (f" ({n} CVEs)" if n > 1 else "") for lib, n in sorted(libs.items()))
            head = r"\textsf{" + name + "}" if i == 0 else ""
            kind = f"{k} ({', '.join(c.replace('CWE-', '') for c in cwes[k])})"
            out.append(f"    {head} & {kind} & {len(kinds[k])} & {cell} \\\\")
    out += [r"    \bottomrule", r"  \end{tabular}", r"\end{table}"]
    return "\n".join(out) + "\n"


def seed_list_table(rows: dict[str, dict], sources: str) -> str:
    out = _header(rows, sources) + [
        r"\begin{table}[H]", r"  \centering", r"  \footnotesize", r"  \setlength{\tabcolsep}{3pt}",
        r"  \renewcommand{\arraystretch}{1.0}",
        r"  \caption{Every CVE of the seed set, by class: library and version, CWE, and the vulnerable API "
        r"$\capi$ as",
        r"  the seed stores it (\texttt{sink.fq\_call}).}",
        r"  \label{tab:seed-list}", r"  \begin{tabular}{@{}l l l l@{}}", r"    \toprule",
        r"    \textbf{Library \& version} & \textbf{CVE} & \textbf{CWE} & \textbf{$\capi$} \\"]
    for key, name in GROUPS:
        g = _ordered(rows, key)
        out += [r"    \midrule",
                r"    \multicolumn{4}{@{}l}{\emph{\textsf{" + name + "}} (" + f"{len(g)} CVEs)" + r"}\\"]
        for c, r in g:
            out.append(f"    {_tt(r['library'])} {r['version']} & {c} & {r['cwe']} & {_tt(r['api'])} \\\\")
    out += [r"    \bottomrule", r"  \end{tabular}", r"\end{table}"]
    return "\n".join(out) + "\n"


def _where(d: Path) -> str:
    """A dataset dir as `parent/name`: enough to tell the run, no full local path."""
    return f"{d.parent.name}/{d.name}" if d.parent.name else d.name


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", type=_kv, action="append", default=[], metavar="BUILD=DATASET",
                    help=f"a built dataset dir; BUILD is one of {', '.join(BUILDS)}")
    ap.add_argument("--seeds", type=Path, action="append", default=[], metavar="DIR",
                    help="seed spec dir(s) for seeds whose build stored no seed.json "
                         "(default: every datasets/*/spec/seeds of the repo)")
    ap.add_argument("--out", type=Path, required=True, help=f"directory for {' and '.join(FILES)}")
    args = ap.parse_args(argv)
    parts = [(b, Path(d)) for b, d in args.part]
    bad = [b for b, _ in parts if b not in BUILDS]
    if bad or not parts:
        ap.error(f"BUILD must be one of {', '.join(BUILDS)} (got {bad or 'no --part'})")
    if args.out.suffix == ".tex":
        ap.error(f"--out is a directory (it gets {' and '.join(FILES)}), not a .tex file")
    specs = spec_seeds(args.seeds or sorted((REPO_ROOT / "datasets").glob("*/spec/seeds")))
    seeds = load_seeds(parts, specs)
    for line in one_profile_per_cve(seeds):
        print(f"CHECK: {line}")
    rows = by_cve(seeds)
    sources = ", ".join(f"{b}={_where(d)}" for b, d in parts)
    args.out.mkdir(parents=True, exist_ok=True)
    for f, text in zip(FILES, (seed_set_table(rows, sources), seed_list_table(rows, sources))):
        (args.out / f).write_text(text)
    print(f"wrote {', '.join(FILES)} to {args.out} ({len(rows)} CVEs, {len(seeds)} seeds)")


if __name__ == "__main__":
    main()
