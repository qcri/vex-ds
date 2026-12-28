#!/usr/bin/env python3
r"""Why SYNTH attempts were rejected, and why mutation forms were refused or skipped.

Reads only what a build stored -- each seed's metrics.json and seed.json and
the verdict.json of each rejected attempt, D_rej/synth.attempt-*/ in the store layout
(wiki/decisions/2026-11-25-separate-stores.md) or rejected/attempt-*/ before it -- and
calls no LLM, analyzer or Docker (#90). An attempt `vexds migrate-stores --attempts-from`
copied in (its origin.json) is read with the metrics.json of the build that made it.

    vexds report rejections --out results/rejections \
        --part synthetic-direct=datasets/freeze-2026-11/synthetic-direct \
        --part synthetic-transitive=datasets/freeze-2026-11/synthetic-transitive \
        --separate synthetic-transitive=../freeze-test/transitive10/run1 \
        --part realworld-direct=datasets/freeze-2026-11/realworld-direct \
        --part realworld-transitive=datasets/freeze-2026-11/realworld-transitive

Writes, into --out:
  synth-attempts.csv   one row per rejected attempt: every failed check that gates SYNTH,
                       the pattern, the evidence behind it, the feedback the next attempt got
  synth-patterns.tex   rejected attempts per pattern and kind (tab:synth-patterns)
  mut-forms.tex        outcome of each mutation form, synthetic vs real-world (tab:mut-forms)
  mut-refusals.tex/csv why a transformation refused a program (tab:mut-refused)
  mut-skips.tex/csv    why a seed rules a form out (tab:mut-skip)
  rejections.json      every number in the tables

A rejected attempt gets the first pattern whose rule holds, in PATTERNS order. Only
the checks that gate SYNTH count: V_spec, V_stat when the seed's v_stat.mode is
hard, and the failed predicates of the affected row of Table 2 V_dyn stored
(`<run>:<predicate>`, wiki/decisions/2026-12-21-vdyn-chain-observations.md). A
predicate that was not measured, or V_stat on a seed whose mode is unknown, is listed
with a `?`. A build made before V_dyn's chain trace (probe readings) is not read: it
is rebuilt, or reported from a checkout of #188's head.
Refusal and skip reasons are grouped by the text rules in REFUSALS and SKIPS;
a reason no rule matches is `other`, its text kept in the CSV.

A live app is hidden as in `report paper`: a seed marked `app.disclosure: pending`
is shown as its `app.alias` with no flag (read from the repo's spec, else the seed
the build stored), and an `--anonymize` label wins over the alias.
`--synth-from DATASET` takes a seed's SYNTH attempts (metrics.json's attempts and
the rejected/attempt-* records) from the earlier build a `vexds build --reuse-app`
reused its app and PoC from; its mutation forms stay the part's own.

The .tex files need booktabs, tabularx and ragged2e. Hidden seeds appear in them
only by their alias or label; the CSV and JSON files carry it as well, but the raw
reason and feedback texts are copied as stored, so keep those files local.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import shutil
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from types import SimpleNamespace

from vexds.evaluate.metrics.paper import (FORMS, KINDS, _in_d_rej, _kv, app_name, form_outcome, spec_seeds,
                                          synth_sources,
                                          undisclosed_alias)
from vexds.paths import REPO_ROOT
from vexds.store import progstore
from vexds.store.rejection import seed_cause
from vexds.verify.dyn import OldVerdict, is_old_v_dyn

GROUPS = [("Synthetic", ("synthetic-direct", "synthetic-transitive")),
          ("Real-world", ("realworld-direct", "realworld-transitive"))]
OUTCOMES = [("yes", "admitted"), ("rejected", "rejected"), ("refused", "refused"), ("skip", "skipped")]
IMAE = ("inline_mitigations_already_exist", "IMAE")
FORM_KEY = dict(FORMS + [IMAE])

# (key, text for the CSV, text for the .tex table), in the order the rules are tried.
PATTERNS = [
    ("v_spec", "V_spec refused the app", r"$V_{\text{spec}}$ refused the app"),
    ("chain_incomplete", "the seed's chain cannot be checked", "the seed's chain cannot be checked"),
    ("not_in_lib", "a chain point the seed names cannot be located in the library (absent, or no Python code)",
     "a chain point the seed names cannot be located in the library (absent, or no Python code)"),
    ("wrapper_not_traceable", "the app's wrapper is no Python function that can be traced",
     "the app's wrapper is no Python function that can be traced"),
    ("app_not_started", "app did not start", "app did not start"),
    ("benign_crash", "app crashes on the harmless input", "app crashes on the harmless input"),
    ("poc_attacks", "PoC carried out the attack itself", "PoC carried out the attack itself"),
    ("poc_not_delivered", "PoC never delivered its input to the app",
     "PoC never delivered its input to the app"),
    ("poc_client_other", "PoC client failed (other)", "PoC client failed (other)"),
    ("benign_effect", "the harmless input caused the effect", "the harmless input caused the effect"),
    ("not_reached", "vulnerable function not reached", "vulnerable function not reached"),
    ("no_effect", "payload had no effect", "payload had no effect"),
    ("benign_not_delivered", "the harmless input never reached the app",
     "the harmless input never reached the app"),
    ("benign_not_reached", "the harmless input did not reach the library call",
     "the harmless input did not reach the library call"),
    ("not_measured", "a check could not be read", "a check could not be read"),
    ("no_path", "V_stat found no path in the app (hard mode)",
     r"$V_{\text{stat}}$ found no path in the app (\textsf{hard} mode)"),
    ("other", "other", "other"),
]
PATTERN_TEXT = {k: t for k, t, _ in PATTERNS}
#: The attack's chain stopped inside P (c_P, api_c, the root cause or a sink line not reached
#: in order), or the effect came with no sink hit before it: `not_reached`.
_NOT_REACHED = frozenset({f"x_a:Pass_{s}{o}" for s in ("c_P", "api_c", "F_c", "H_c")
                          for o in ("", "_order")} | {"x_a:Pass_eps_order"})
#: M.f, which SYNTH writes with the app, has no Python code to trace (the consumer's).
_WRAPPER_NOT_TRACEABLE = frozenset({"x_a:Pass_c_P_unlocated", "x_h:Pass_c_P_unlocated"})
#: The harmless input did not reach the library call (the consumer's).
_BENIGN_NOT_REACHED = frozenset({f"x_h:Pass_{s}{o}" for s in ("c_P", "api_c") for o in ("", "_order")})

# Refusal reasons (`skipped` of a mutant with applied: false), first match wins.
REFUSALS = [
    ("module_level", r"at module level",
     "The library is used at module level, so the disabled path would stop the app at startup"),
    ("pip_check", r"pip check: .* requires",
     "Another installed package requires the library, so an image without it does not install"),
    ("import_no_sink", r"without calling .*guarding such imports is not built",
     "The app imports the library in modules that do not call the sink; guarding such imports is not built"),
    ("not_literal", r"not a plain literal",
     "The harmless input reaches the call as an object (e.g. an uploaded file), not a literal"),
    ("no_file", r"file path .*no file to ship",
     "The sink takes a file path and the harmless run left no file to ship with the mutant"),
    ("no_value", r"recorded no value", "The harmless run recorded no value for the argument"),
]
# Seed skip reasons (`skipped` of a `skip_*` mutant).
SKIPS = [
    ("setting", r"flaw is a setting", "The flaw is a setting, and removing it is the fix"),
    ("compiled", r"vulnerable code is compiled",
     "The vulnerable code is compiled, so no Python stub can replace it"),
    ("other_route", r"also reached by",
     r"Another route of the app reaches the same library code, so guarding one call site leaves the app "
     r"\textsf{affected}"),
    ("no_filter", r"no sound input filter exists",
     "Not built: no sound input filter exists for an unsafe parser"),
    ("imae_open", r"IMAE is open", r"Not built yet: open until a sound check is decided (\#68)"),
    ("attacker_constant", r"No constant path is out of the attacker's reach",
     "A constant the attacker still controls: the attack itself writes the file the constant names"),
]
OTHER = ("other", "", "other")

_HTTP = re.compile(r'"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^"]*" (\d{3})')


def tex(s: str) -> str:
    """Escape LaTeX's special characters in plain text."""
    return re.sub(r"([\\&%$#_{}~^])", lambda m: {"\\": r"\textbackslash{}", "~": r"\textasciitilde{}",
                                                  "^": r"\textasciicircum{}"}.get(m.group(1), "\\" + m.group(1)),
                  s)


def _num(p: Path) -> int:
    m = re.search(r"(\d+)$", p.name)
    return int(m.group(1)) if m else -1


# ---- one rejected attempt ---------------------------------------------------------

def _evidence(verdict: dict) -> dict:
    ev = (verdict.get("verdict") or {}).get("evidence") or {}
    return json.loads(ev) if isinstance(ev, str) else ev


def v_dyn_record(verdict: dict) -> dict:
    """V_dyn's stored record of a verdict.json; raises OldVerdict for one stored before the
    chain trace (probe readings)."""
    dyn = _evidence(verdict).get("v_dyn") or {}
    if is_old_v_dyn(dyn):
        raise OldVerdict("a rejected attempt's verdict.json")
    return dyn


def _run(dyn: dict, name: str) -> dict:
    return next((r for r in dyn.get("runs") or () if r.get("run") == name), {})


def classify(verdict: dict, v_stat_mode: str | None = None) -> tuple[str, list[str]]:
    """(pattern, every failed check that gates SYNTH) of one rejected attempt.

    V_stat gates only when the seed's v_stat.mode is `hard` (`v_stat?` if the mode is
    unknown); V_dyn by the failed predicates of its row, `?` when not measured."""
    vd = verdict.get("verdict") or {}
    dyn = v_dyn_record(verdict)
    failed = [(f"{run}:{name}", why) for run, name, why in dyn.get("failed") or ()]
    stat = vd.get("v_stat_ok") is False and v_stat_mode != "advisory"
    checks = (["v_spec"] if vd.get("v_spec_ok") is False and not dyn.get("refused") else []) + \
             ([dyn["refused"]] if dyn.get("refused") else []) + \
             (["v_stat" if v_stat_mode == "hard" else "v_stat?"] if stat else []) + \
             [c + ("?" if why.startswith("not measured") else "") for c, why in failed]
    causes = {c for c, _ in failed}
    measured = {c for c, why in failed if not why.startswith("not measured")}
    attack = _run(dyn, "x_a")
    acted = attack.get("client") is False and any("event" in a for a in attack.get("poc_actions") or ())
    if dyn.get("refused"):
        pattern = "chain_incomplete"
    elif seed_cause(causes):
        pattern = "not_in_lib"
    elif vd.get("v_spec_ok") is False:
        pattern = "v_spec"
    elif (attack.get("driver") or {}).get("started") is False:
        # the app never started (an import error): not "crashes on the harmless input",
        # though its harmless run fails too
        pattern = "app_not_started"
    elif "x_h:Ok" in causes:
        pattern = "benign_crash"
    elif acted:
        pattern = "poc_attacks"
    elif "x_a:Pass_recv" in causes:
        pattern = "poc_not_delivered"
    elif "x_h:notEff" in causes:
        pattern = "benign_effect"
    elif attack.get("client") is False:
        pattern = "poc_client_other"
    elif causes & _WRAPPER_NOT_TRACEABLE:
        pattern = "wrapper_not_traceable"
    elif causes & _NOT_REACHED:
        pattern = "not_reached"
    elif "x_a:Pass_eps" in measured:
        pattern = "no_effect"
    elif "x_h:Pass_recv" in measured:
        pattern = "benign_not_delivered"
    elif causes & _BENIGN_NOT_REACHED:
        pattern = "benign_not_reached"
    elif causes - measured:
        pattern = "not_measured"
    elif stat:
        # V_dyn saw the attack work, only V_stat failed (e.g. snorkel-T: neither engine follows
        # the input through M): Table blame's row 2, "no path (hard mode)".
        pattern = "no_path"
    else:
        pattern = "other"
    return pattern, checks


def evidence_summary(verdict: dict) -> dict:
    """The facts behind a pattern, one CSV cell each."""
    vd = verdict.get("verdict") or {}
    ev = _evidence(verdict)
    dyn = v_dyn_record(verdict)
    detail = dyn.get("detail") or ""
    attack, harmless = _run(dyn, "x_a"), _run(dyn, "x_h")
    stderr = detail[detail.find("stderr:"):] if "stderr:" in detail else ""
    ex = attack.get("exec_request")
    out = {
        "app_http_statuses": " ".join(_HTTP.findall(stderr)),
        "benign_statuses": " ".join(str(s) for s in (harmless.get("driver") or {}).get("statuses") or []),
        "poc_violations": "; ".join(f'{a.get("event")}:{a.get("target")}'
                                    for a in attack.get("poc_actions") or [] if "event" in a),
        "vuln_function_reached": "" if ex is None else ("yes" if ex.get("root_cause") else "no"),
        "sink_reached": "" if ex is None else ("yes" if ex.get("sink") else "no"),
        "effect_events": "" if attack.get("eff") is None else str(len(attack["eff"])),
    }
    if vd.get("v_spec_ok") is False:
        detail = (ev.get("v_spec") or {}).get("detail") or ""
    # A record written without a verify run ({"verdict": null, "error": ...}) has only its error.
    out["detail"] = detail or verdict.get("error") or ""
    return out


# ---- loading ------------------------------------------------------------------------

def _stored_seed(seed_dir: Path) -> dict:
    try:
        sj = json.loads((seed_dir / "seed.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return sj if isinstance(sj, dict) else {}


def _library(seed: dict, seed_id: str) -> str:
    """The library's name: from the stored seed, else from a synthetic seed id (`numexpr-cve-...`)."""
    try:
        return seed["library"]["purl"].split("/")[-1].lower()
    except (KeyError, TypeError, AttributeError):
        return re.split(r"-(?:cve|ghsa)-", seed_id, maxsplit=1)[0]


def _v_stat_mode(seed: dict) -> str | None:
    """`hard` or `advisory` (the model's default is hard); None without a stored v_stat spec."""
    vs = (seed.get("verification") or {}).get("v_stat")
    return vs.get("mode", "hard") if isinstance(vs, dict) else None


def _alias(seed_dir: Path, seed: dict, specs: dict[str, Path]) -> str | None:
    """`report paper`'s undisclosed_alias, over the seed.json this report reads as a dict."""
    app = seed.get("app")
    return undisclosed_alias(seed_dir, SimpleNamespace(app=SimpleNamespace(**app) if isinstance(app, dict) else None),
                             specs)


def _metrics(seed_dir: Path) -> dict | None:
    mj = seed_dir / "metrics.json"
    try:
        return json.loads(mj.read_text()) if mj.is_file() else None
    except (OSError, json.JSONDecodeError) as e:
        raise SystemExit(f"{mj}: unreadable ({e})") from e


def _feedback(a: dict | None) -> str:
    fb = (a or {}).get("feedback") or {}
    text = " | ".join(t for k in ("app", "poc") for t in fb.get(k) or [] if t)
    return " ".join(text.split())[:200]


def _attempt_dirs(base: Path) -> list[Path]:
    """A seed's rejected-attempt folders: D_rej/synth.attempt-<n>/ (store layout) and
    rejected/attempt-<n>/ (before it)."""
    return sorted([*(base / progstore.STORE_REJ).glob("synth.attempt-*"),
                   *(base / progstore.REJECTED_DIR).glob("attempt-*")], key=_num)


def _copied_from(dirs: list[Path]) -> Path | None:
    """The seed folder of the build every one of `dirs` was copied from (`origin.json`,
    written by `vexds migrate-stores --attempts-from`), or None."""
    seeds = set()
    for d in dirs:
        o = d / "origin.json"
        if not o.is_file():
            return None
        src = Path(json.loads(o.read_text())["copied_from"])
        if not src.is_absolute():   # relative to the attempt's own folder (since 2026-12-03)
            src = Path(os.path.normpath(d.absolute() / src))
        seeds.add(src.parent.parent if src.parent.name in (*progstore.STORES, progstore.REJECTED_DIR)
                  else src.parent)
    (seed,) = seeds if len(seeds) == 1 else (None,)
    return seed if seed is not None and seed.is_dir() else None


def load_seed(seed_dir: Path, kind: str, separate: bool, anonymize: dict[str, str],
              specs: dict[str, Path] | None = None, sources: dict[str, Path] | None = None) -> dict:
    """One seed's rejected attempts and mutants. With a dir in `sources` (--synth-from), the
    attempts come from that dir: the build the app was reused from; the mutants and the
    outcome stay this dir's."""
    m = _metrics(seed_dir)
    seed_id = (m or {}).get("seed_id") or seed_dir.name
    src = (sources or {}).get(seed_id)
    dirs = _attempt_dirs(src or seed_dir)
    src = src or _copied_from(dirs)
    ms = _metrics(src) if src else m
    synth = (ms or {}).get("synth") or {}
    own = (m or {}).get("synth") or {}
    attempts = {a.get("attempt"): a for a in synth.get("attempts") or []}
    seed = _stored_seed(seed_dir)
    alias = _alias(seed_dir, seed, specs or {})
    label = anonymize.get(seed_id) or alias or seed_id
    real = kind.startswith("realworld")
    mode = _v_stat_mode((_stored_seed(src) if src else {}) or seed)
    name = anonymize.get(seed_id) or alias or (app_name(seed_id) if real else _library(seed, seed_id))

    stores = any(d.parent.name == progstore.STORE_REJ for d in dirs)
    rows = []
    for ad in dirs:
        n = _num(ad)
        vj = ad / "verdict.json"
        try:
            verdict = json.loads(vj.read_text())
        except (OSError, json.JSONDecodeError) as e:
            verdict, err = {}, f"no readable verdict.json ({type(e).__name__})"
        else:
            err = ""
        pattern, checks = classify(verdict, mode) if verdict else ("other", [])
        a = attempts.get(n) or {}
        # An attempt SYNTH admitted and the fixed-release run then rejected has no blame.
        blame = a.get("blame") or (synth.get("rejected_by") if a.get("admitted") else "") or ""
        ev = evidence_summary(verdict) if verdict else {}
        if err:
            ev["detail"] = err
        elif a.get("admitted") and synth.get("rejected_by") and synth.get("error"):
            # A comment-strip refusal archives the admitted verdict; why is in synth.error.
            ev["detail"] = synth["error"]
        rows.append(dict(kind=kind, separate=separate, seed=label, attempt=n,
                         app_try=a.get("app_try", ""), poc_try=a.get("poc_try", ""), blame=blame,
                         failed_checks=" ".join(checks), pattern=pattern, **ev,
                         next_feedback=_feedback(attempts.get(n + 1))))
    return dict(kind=kind, separate=separate, seed_id=seed_id, label=label, name=name, alias=alias,
                synth_from=str(src.parent) if src else "part", has_metrics=ms is not None,
                admitted=bool(own.get("admitted")) and not own.get("rejected_by"),
                rejected_by=own.get("rejected_by"),
                # In the store layout D_rej holds only the attempts that made a program (an
                # infra error or a failed model call stays in metrics.json, rule 3 of 2026-11-26).
                failed_attempts=sum(1 for a in attempts.values()
                                    if (_in_d_rej(a) if stores else not a.get("admitted")))
                + (1 if synth.get("rejected_by") else 0),
                mutants=(m or {}).get("mutants") or [], attempts=rows)


def load(parts: list[tuple[str, Path, bool]], anonymize: dict[str, str], specs: dict[str, Path] | None = None,
         sources: dict[str, Path] | None = None) -> list[dict]:
    seeds = []
    for kind, ds, separate in parts:
        for d in sorted(p for p in ds.iterdir() if p.is_dir()):
            if (d / "metrics.json").is_file() or (d / "rejected").is_dir() or (d / "seed.json").is_file() \
                    or any((d / progstore.STORE_REJ).glob("synth.attempt-*")):
                seeds.append(load_seed(d, kind, separate, anonymize, specs, sources))
    return seeds


# ---- SYNTH patterns -------------------------------------------------------------------

def _example(name: str, separate: bool) -> str:
    # Plain text, not \texttt: a long app name may then break at its hyphens.
    return tex(name) + (r"$^\dagger$" if separate else "")


def _kind_header(kinds: list[str], first: str, last: str) -> list[str]:
    """Two header rows: Synthetic / Real-world over direct / transitive."""
    top, rules, col = [first], [], 2
    for g, ks in GROUPS:
        n = sum(k in kinds for k in ks)
        if n:
            top.append(r"\multicolumn{%d}{c}{%s}" % (n, g))
            rules.append(r"\cmidrule(lr){%d-%d}" % (col, col + n - 1))
            col += n
    sub = [r"\textbf{Pattern}"] + ["dir." if k.endswith("direct") else "trans." for k in kinds]
    return ["    " + " & ".join(top) + " & " + last + r" \\", "    " + "".join(rules),
            "    " + " & ".join(sub) + r" & Total & \textbf{Examples} \\"]


def patterns_table(seeds: list[dict], kinds: list[str]) -> tuple[str, dict]:
    tally = {p: Counter() for p, _, _ in PATTERNS}
    blame = {p: Counter() for p, _, _ in PATTERNS}
    examples = {p: Counter() for p, _, _ in PATTERNS}
    for s in seeds:
        for a in s["attempts"]:
            tally[a["pattern"]][s["kind"]] += 1
            blame[a["pattern"]][a["blame"] or "-"] += 1
            examples[a["pattern"]][_example(s["name"], s["separate"])] += 1
    total = sum(sum(c.values()) for c in tally.values())
    dagger = any(s["separate"] and s["attempts"] for s in seeds)
    L = [r"% Generated by `vexds report rejections` from each seed's rejected/attempt-*/verdict.json.",
         r"% Needs booktabs, tabularx, ragged2e.",
         r"\begin{table}[tbp]", r"  \centering", r"  \small", r"  \setlength{\tabcolsep}{3pt}",
         r"  \caption{Why \textsc{synth} attempts were rejected, by pattern. Each rejected attempt (one app "
         r"and one PoC) gets the first pattern that holds, in the order listed, from the checks of $V$ stored "
         r"with it. \emph{PoC carried out the attack itself}: the PoC script wrote or opened the payload's "
         r"files instead of sending it to the app. "
         + (r"\emph{PoC never delivered its input to the app}: no connection reached the app while the PoC "
            r"ran (http), or the PoC printed no payload (CLI). " if tally["poc_not_delivered"] else "")
         + r"Examples: library (synthetic) or app (real-world), with "
         r"the number of attempts." + (r" $^\dagger$\,a separate run." if dagger else "")
         + (r" The attempts of a seed whose app was reused come from the earlier build it was reused from."
            if any(s["synth_from"] != "part" for s in seeds) else "") + "}",
         r"  \label{tab:synth-patterns}",
         r"  \begin{tabularx}{\linewidth}{@{}>{\RaggedRight\arraybackslash}p{3.6cm} " + "r" * (len(kinds) + 1)
         + r" >{\RaggedRight\arraybackslash}X@{}}", r"    \toprule",
         *_kind_header(kinds, "", "&"), r"    \midrule"]
    for key, _, text in PATTERNS:
        counts = [tally[key][k] for k in kinds]
        if not sum(tally[key].values()):
            continue
        ex = sorted(examples[key].items(), key=lambda kv: (-kv[1], kv[0]))
        cell = ", ".join(f"{n} ({c})" for n, c in ex[:3]) + (f", +{len(ex) - 3} more" if len(ex) > 3 else "")
        L.append(f"    {text} & " + " & ".join(map(str, counts)) + f" & {sum(tally[key].values())} & {cell}"
                 + r" \\")
    L.append(r"    \midrule")
    tot = [sum(tally[p][k] for p in tally) for k in kinds]
    L.append(r"    \textbf{Rejected attempts} & " + " & ".join(map(str, tot)) + f" & {total} &" + r" \\")
    L += [r"    \bottomrule", r"  \end{tabularx}", r"\end{table}", ""]
    numbers = {"by_pattern": {p: dict(c) for p, c in tally.items()},
               "totals": {p: sum(c.values()) for p, c in tally.items()},
               "blame_by_pattern": {p: dict(c) for p, c in blame.items() if c},
               "rejected_attempts": total, "by_kind": dict(zip(kinds, tot))}
    return "\n".join(L), numbers


# ---- mutation forms ---------------------------------------------------------------------

def _group(kind: str) -> str:
    return next(g for g, ks in GROUPS if kind in ks)


def forms_table(seeds: list[dict]) -> tuple[str, dict]:
    adm = [s for s in seeds if s["admitted"]]
    nseeds = Counter(_group(s["kind"]) for s in adm)
    cnt = {g: {k: Counter() for _, k in FORMS} for g, _ in GROUPS}
    for s in adm:
        for j, k in FORMS:
            cnt[_group(s["kind"])][k][form_outcome(s["mutants"], j)] += 1
    L = [r"% Generated by `vexds report rejections`: seeds with an admitted affected sample.",
         r"\begin{table}[tbp]", r"  \centering", r"  \small", r"  \setlength{\tabcolsep}{3.5pt}",
         r"  \caption{Outcome of each mutation form on the seeds with an admitted \textsf{affected} sample. "
         r"Admitted: built and admitted by $V$. Rejected: built, $V$ disagreed (kept as "
         r"\textsf{under\_investigation}). Refused: the transformation could not rewrite the program soundly "
         r"(Table~\ref{tab:mut-refused}). Skipped: the seed rules the form out (Table~\ref{tab:mut-skip}). "
         r"\textsf{IMAE} is not built (no sound input filter yet).}",
         r"  \label{tab:mut-forms}",
         r"  \begin{tabular}{@{}l cccc cccc@{}}", r"    \toprule",
         "    & " + " & ".join(r"\multicolumn{4}{c}{%s ($%d$ seeds)}" % (g, nseeds[g]) for g, _ in GROUPS)
         + r" \\",
         r"    \cmidrule(lr){2-5}\cmidrule(lr){6-9}",
         "    Form & " + " & ".join(["Adm.", "Rej.", "Ref.", "Skip"] * len(GROUPS)) + r" \\",
         r"    \midrule"]
    for _, k in FORMS:
        L.append(r"    \textsf{%s} & " % k + " & ".join(str(cnt[g][k][o]) for g, _ in GROUPS for o, _ in OUTCOMES)
                 + r" \\")
    L += [r"    \bottomrule", r"  \end{tabular}", r"\end{table}", ""]
    numbers = {g: {"seeds": nseeds[g], "forms": {k: {name: cnt[g][k][o] for o, name in OUTCOMES}
                                                 for _, k in FORMS}} for g, _ in GROUPS}
    return "\n".join(L), numbers


def categorize(reason: str, rules) -> tuple[str, str]:
    for key, rx, text in rules:
        if re.search(rx, reason or ""):
            return key, text
    return OTHER[0], OTHER[2]


def reasons(seeds: list[dict], outcome: str, rules) -> list[dict]:
    """One row per mutant with this outcome (refused / skip), on admitted seeds."""
    rows = []
    for s in seeds:
        if not s["admitted"]:
            continue
        forms = FORMS + ([IMAE] if outcome == "skip" else [])
        for j, k in forms:
            xs = [x for x in s["mutants"] if x.get("justification") == j]
            if form_outcome(s["mutants"], j) != outcome or (outcome == "skip" and not xs):
                continue
            raw = (xs[0].get("skipped") or "") if xs else ""
            key, text = categorize(raw, rules)
            rows.append(dict(group=_group(s["kind"]), kind=s["kind"], seed=s["label"], form=k,
                             category=key, reason=raw, text=text))
    return rows


def reasons_table(rows: list[dict], rules, label: str, caption: str, merge: bool) -> tuple[str, dict]:
    order = [k for _, k in FORMS] + [IMAE[1]]
    cats = [r[0] for r in rules] + [OTHER[0]]
    text = {r[0]: r[2] for r in rules} | {OTHER[0]: OTHER[2]}
    cnt = Counter((r["form"], r["category"], r["group"]) for r in rows)
    lines = []      # (forms, category, syn, real)
    for c in cats:
        per = [(f, cnt[(f, c, "Synthetic")], cnt[(f, c, "Real-world")]) for f in order
               if cnt[(f, c, "Synthetic")] or cnt[(f, c, "Real-world")]]
        # The same reason on several forms with the same counts: one row.
        if merge and per and len({(a, b) for _, a, b in per}) == 1:
            lines.append(([f for f, _, _ in per], c, per[0][1], per[0][2]))
        else:
            lines += [([f], c, a, b) for f, a, b in per]
    lines.sort(key=lambda x: (order.index(x[0][0]), cats.index(x[1])))
    L = [r"% Generated by `vexds report rejections` (raw reasons in the CSV of the same name).",
         r"% Needs booktabs, tabularx, ragged2e.",
         r"\begin{table}[tbp]", r"  \centering", r"  \small", r"  \caption{" + caption + "}",
         r"  \label{" + label + "}",
         r"  \begin{tabularx}{\linewidth}{@{}l >{\RaggedRight\arraybackslash}X c c@{}}", r"    \toprule",
         r"    \textbf{Form} & \textbf{Reason} & \textbf{Syn.} & \textbf{Real} \\", r"    \midrule"]
    for forms, c, a, b in lines:
        L.append("    " + ", ".join(r"\textsf{%s}" % f for f in forms) + f" & {text[c]} & {a} & {b}" + r" \\")
    if not lines:
        L.append(r"    \multicolumn{4}{c}{\emph{none}} \\")
    L += [r"    \bottomrule", r"  \end{tabularx}", r"\end{table}", ""]
    numbers = {f"{f}|{c}": {"Synthetic": cnt[(f, c, "Synthetic")], "Real-world": cnt[(f, c, "Real-world")]}
               for f in order for c in cats if cnt[(f, c, "Synthetic")] or cnt[(f, c, "Real-world")]}
    return "\n".join(L), numbers


# ---- checks and output ---------------------------------------------------------------------

def consistency(seeds: list[dict]) -> list[str]:
    out = []
    for s in seeds:
        if not s["has_metrics"]:
            if s["attempts"]:
                out.append(f"{s['label']}: {len(s['attempts'])} rejected/attempt-* records and no metrics.json")
            continue
        if len(s["attempts"]) != s["failed_attempts"]:
            out.append(f"{s['label']}: {s['failed_attempts']} failed attempts in metrics.json, "
                       f"{len(s['attempts'])} rejected/attempt-* records")
    return out


def _csv(rows: list[dict], cols: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


ATTEMPT_COLS = ["kind", "seed", "attempt", "app_try", "poc_try", "blame", "failed_checks", "pattern",
                "app_http_statuses", "benign_statuses", "poc_violations",
                "vuln_function_reached", "sink_reached", "effect_events", "detail", "next_feedback"]
REASON_COLS = ["group", "kind", "seed", "form", "category", "reason"]


def build(seeds: list[dict], kinds: list[str], parts, synth_from: list[Path] = ()) -> dict[str, str]:
    """Every output file's text, by name."""
    attempts = [a for s in seeds for a in s["attempts"]]
    # Detail only where no evidence column explains the pattern.
    csv_rows = [dict(a, kind=a["kind"] + (" (separate)" if a["separate"] else ""),
                     pattern=PATTERN_TEXT[a["pattern"]],
                     detail=a.get("detail", "") if a["pattern"] in ("v_spec", "other") else "") for a in attempts]
    files = {"synth-attempts.csv": _csv(csv_rows, ATTEMPT_COLS)}
    numbers: dict = {"parts": [[k, str(d), s] for k, d, s in parts]}
    if synth_from:
        numbers["synth_from"] = [str(d) for d in synth_from]
        numbers["synth_from_seeds"] = {s["label"]: s["synth_from"] for s in seeds if s["synth_from"] != "part"}

    files["synth-patterns.tex"], numbers["synth_patterns"] = patterns_table(seeds, kinds)
    blame = defaultdict(Counter)
    for a in attempts:
        blame[a["kind"]][a["blame"] or "-"] += 1
    numbers["synth_blame"] = {k: dict(v) for k, v in blame.items()}
    files["mut-forms.tex"], numbers["mut_forms"] = forms_table(seeds)

    refused = reasons(seeds, "refused", REFUSALS)
    files["mut-refusals.tex"], numbers["mut_refusals"] = reasons_table(
        refused, REFUSALS, "tab:mut-refused",
        r"Why a mutation transformation refused a program, per form (seeds with an admitted "
        r"\textsf{affected} sample).", merge=False)
    files["mut-refusals.csv"] = _csv(refused, REASON_COLS)
    skipped = reasons(seeds, "skip", SKIPS)
    files["mut-skips.tex"], numbers["mut_skips"] = reasons_table(
        skipped, SKIPS, "tab:mut-skip",
        r"Why a seed rules a mutation form out, as recorded by the seed (seeds with an admitted "
        r"\textsf{affected} sample).", merge=True)
    files["mut-skips.csv"] = _csv(skipped, REASON_COLS)

    numbers["attempts"] = attempts
    numbers["consistency"] = consistency(seeds)
    files["rejections.json"] = json.dumps(numbers, indent=1, default=str) + "\n"
    return files


def write(files: dict[str, str], out: Path) -> None:
    """All files or none: written to a temp dir beside --out, then moved in; if a move
    fails, the files already moved in are taken out and the old ones put back."""
    if out.exists() and not out.is_dir():
        raise SystemExit(f"{out}: not a directory")
    bad = [name for name in files if (out / name).exists() and not (out / name).is_file()]
    if bad:
        raise SystemExit(f"{out}: not a file, nothing written: {', '.join(bad)}")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-", dir=out.parent))
    try:
        for name, text in files.items():
            (tmp / name).write_text(text)
        out.mkdir(exist_ok=True)
        backup, moved = tmp / "backup", []
        backup.mkdir()
        try:
            for name in files:
                # lexists: a dangling symlink is still an old output to keep.
                if os.path.lexists(out / name):
                    os.replace(out / name, backup / name)
                moved.append(name)
                os.replace(tmp / name, out / name)
        except BaseException:
            for name in moved:
                (out / name).unlink(missing_ok=True)
                if os.path.lexists(backup / name):
                    os.replace(backup / name, out / name)
            raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", type=_kv, action="append", default=[], metavar="KIND=DATASET",
                    help=f"a built dataset dir; KIND is one of {', '.join(KINDS)}")
    ap.add_argument("--separate", type=_kv, action="append", default=[], metavar="KIND=DATASET",
                    help="like --part, from a separate run: its examples are marked with a dagger")
    ap.add_argument("--anonymize", type=_kv, action="append", default=[], metavar="SEED_ID=LABEL",
                    help="name a seed by LABEL instead of its seed id or app name. A seed marked "
                         "`app.disclosure: pending` is shown as its `app.alias` without this flag; "
                         "the flag wins over the alias")
    ap.add_argument("--synth-from", type=Path, action="append", default=[], metavar="DATASET",
                    help="take the SYNTH attempts (metrics.json's attempts, rejected/attempt-*) of every seed "
                         "with a dir in DATASET from that dir: the build a `vexds build --reuse-app` reused "
                         "the app from")
    ap.add_argument("--seeds", type=Path, action="append", default=[], metavar="DIR",
                    help="seed spec dir(s) where `app.disclosure` is read (default: every "
                         "datasets/*/spec/seeds of the repo)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    parts = [(k, Path(d), False) for k, d in args.part] + [(k, Path(d), True) for k, d in args.separate]
    bad = [k for k, _, _ in parts if k not in KINDS]
    if bad or not parts:
        ap.error(f"KIND must be one of {', '.join(KINDS)} (got {bad or 'no --part'})")
    missing = [str(d) for _, d, _ in parts if not d.is_dir()]
    if missing:
        ap.error(f"not a directory: {', '.join(missing)}")
    kinds = [k for k in KINDS if any(k == kk for kk, _, _ in parts)]
    specs = spec_seeds(args.seeds or sorted((REPO_ROOT / "datasets").glob("*/spec/seeds")))
    sources = synth_sources(args.synth_from) if args.synth_from else {}
    seeds = load(parts, dict(args.anonymize), specs, sources)
    files = build(seeds, kinds, parts, args.synth_from)
    write(files, args.out)
    numbers = json.loads(files["rejections.json"])
    print(f"wrote {', '.join(sorted(files))} to {args.out}")
    print(f"{numbers['synth_patterns']['rejected_attempts']} rejected attempts: " +
          ", ".join(f"{PATTERN_TEXT[p]} {n}" for p, n in numbers["synth_patterns"]["totals"].items() if n))
    for line in numbers["consistency"]:
        print(f"CHECK: {line}")


if __name__ == "__main__":
    main()
