#!/usr/bin/env python3
r"""OWASP failure causes: why OWASP's SBOM-VEX-Taint-Analysis gets a sample wrong, counted from its run logs.

The OWASP counterpart of `vexds report nat-failures`, and a port of the first-pass script of the 2026-11-26 run
(owasp-run-2026-11-26/tables/logread/logread.py): the same log parser, the same re-implemented JSON check and code
search, the same per-run and per-attempt rows. Pure read: each vexds.db is opened read-only and the run folders are
only read. No LLM, analyzer, network or Docker call.

Inputs (both versions in one call: a library's place in the OSV lookup is read from the fallback runs of both)
------------------------------------------------------------------------------------------------------------------
  --released-runs R, --fixes-runs F   a version's run root: <root>/<part>/agent_runs/<generator dir>/<sample>/
                   (owasp.log, io/out.vex.json, io/sbom.json, work/) and <root>/<part>/<seed>/seed.json.
                   released = OWASP's tool as shipped (983933e6), fixes = + vexds patches P1-P5 and a library-only
                   SBOM. The two differ in rules this command re-implements: the code search terms (P2 adds the
                   PyPI name with '_' and without a 'py' prefix), the code cap (900 vs 4000 chars), the JSON check
                   (first fenced block vs every block, last first) and the first-five rule (released only).
  --released-db, --fixes-db           a version's scoring DBs: <db root>/<part>/vexds.db (generator_verdicts after
                   `vexds tools remap`, i.e. the rows `vexds report rq3` scores).
  --part P         (repeatable) the dataset parts, e.g. synthetic-direct, synthetic-transitive, transitive10,
                   realworld-direct, or one `vexds dataset merge` folder. Build of a run, as nat-failures: real-world
                   when its seed.json says app.consumer: provided, else transitive or direct by its
                   cve.location.transitive; without those fields, by the part's name ("realworld"/"real-world",
                   "transitive", else direct).
  --generator G    the generator_verdicts.generator value (default owasp_sbomvex).
  --released-nat-version, --fixes-nat-version, --released-generator-dir, --fixes-generator-dir
                   default: the only nat_version of G in each DB, the only folder under agent_runs/ (else an error).
  --skip-form GLOB (repeatable; default cnp_* and vcnp_*) the forms `vexds report rq3 --skip-form` leaves out.
  --aliases X.json an OSV alias snapshot ({id: [aliases]}); default the runner's cache --alias-cache
                   (~/.cache/vexds/osv-aliases/*.json). The entries used are written to the JSON (`aliases_used`).
  --seeds DIR      (repeatable) seed spec dir(s) where `app.disclosure` is read (default: every
                   datasets/*/spec/seeds of the repo), as `vexds report paper` and `report rejections`.
  --out-released X.json, --out-fixes Y.json   the JSON written, one per version.

Which runs are scored
---------------------
The rows of generator_verdicts for G and the version's nat_version, minus the skipped forms, minus unadmitted
samples (truth neither affected nor not_affected), as `vexds report rq3 --skip-form 'cnp_*' --skip-form 'vcnp_*'`.
Scope: canonical = samples.held_out 0, twins = held_out 1 (the obfuscated variants).

Groups (as nat-failures)
------------------------
Every count is "k/n" per group: pooled (every run given), each build (direct, transitive, real-world), synthetic
(direct + transitive), each scope (canonical, twins) and each build or synthetic x scope ("direct/canonical", ...).

Per run (rows in `runs`) and per attempt (rows in `attempts`)
------------------------------------------------------------
The columns of logread's runs.csv and attempts.csv, with the same rules (DEFINITIONS below). A real app marked
`app.disclosure: pending` appears under its `app.alias` (seed, seed_public) and without its VEX detail text
(entry_detail empty), so no hidden app name is written. The mark is read as `report paper` reads it
(paper.undisclosed_alias): from the seed's spec in the repo when there is one, since a build made before
2026-11-23 stored no `app.disclosure`; else from the seed.json the build stored.

Causes (`groups.<g>.causes`, the rows of Fig. 11's OWASP panel; each k/n, n the runs in which the cause can occur)
-----------------------------------------------------------------------------------------------------------------
reasoning (how the tool decides):
  name_found_called_affected   truth not_affected, predicted affected, the tool's search finds the library's name
                               (n: not_affected runs)
  no_agent_names_target        no statement for the target CVE and no agent names it, the target not removed by a
                               defect (first-five rule, char cut, OSV failure, joined id) (n: all runs)
  named_then_dropped           no statement although an agent names the target in some attempt (n: all runs)
defects (in its code; the fixes version repairs most, and exposes the check's):
  name_defect                  the search misses the imported library: no hit for the SBOM name, hits for the
                               module (n: runs whose library's PyPI name differs from its top-level module)
  prompt_cut_before_library    the prompt is cut at its char budget and the library is never in the briefing
                               (n: all runs)
  first_five                   the target dropped by the first-five rule (n: runs whose target is past the fifth of
                               its library's vulnerabilities in the OSV lookup, the place read from fallback runs)
  writer_json_cut              an attempt fails on the VEX writer's JSON cut off (output cap) (n: all runs)
  check_took_other_text        an attempt fails because the check takes an earlier agent's JSON (n: all runs)
  joined_id                    the target is stated under a VEX id that joins several ids (n: all runs)
  fallback                     the rule-based fallback writes the answer (n: all runs)

Usage:
    vexds report owasp-failures \
        --released-runs O/shipped --released-db O/tables/mirror-owasp-shipped \
        --fixes-runs O/patched --fixes-db O/tables/mirror-owasp-patched \
        --part synthetic-direct --part synthetic-transitive --part transitive10 \
        --aliases O/tables/logread/osv_aliases_used.json \
        --out-released O/tables/owasp-failures/shipped/synthetic.json \
        --out-fixes O/tables/owasp-failures/patched/synthetic.json
"""
from __future__ import annotations

import argparse
import collections
import fnmatch
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

from vexds.evaluate.metrics.nat_failures import seed_build
from vexds.evaluate.metrics.paper import spec_seeds
from vexds.evaluate.metrics.rejections import _alias
from vexds.paths import REPO_ROOT

VERSIONS = ("released", "fixes")
BUILDS = ("direct", "transitive", "real-world")
SCOPES = ("canonical", "twins")
SKIP_FORMS_DEFAULT = ["cnp_*", "vcnp_*"]
JUST = {"vulnerable_code_not_in_execute_path": "VCNIEP",
        "vulnerable_code_cannot_be_controlled_by_adversary": "VCCA",
        "vulnerable_code_not_present": "VCNP", "component_not_present": "CNP",
        "inline_mitigations_already_exist": "IMAE", "vulnerable_code_in_execute_path": "VCIEP(tool's own)"}
FALLBACK_MARKER = "Synthesizing CycloneDX 1.6 VEX verdicts from collected"   # = the runner's FALLBACK_MARKERS
VALID_STATES = {"affected", "not_affected", "fixed", "under_investigation"}
ALLOWED_EXT = {".java", ".gradle", ".xml", ".py", ".json", ".js", ".ts", ".properties", ".kt", ".cs", ".csproj"}
SKIP_DIRS = {"bin", "obj", "node_modules", "SbomVexAgent", "vex_agent", "examples", "human-vex"}
MAX_CODE_CHARS = {"released": 900, "fixes": 4000}
SEARCH_MAX_HITS = 20
AGENTS = ("CVE_Analyst", "Exploit_Reasoner", "VEX_Writer")

DEFINITIONS = {
    "scored": "generator_verdicts rows of the generator and version, minus --skip-form forms, admitted truth only",
    "in_briefing / in_reasoner / in_writer": "the target id or an OSV alias in that agent's streamed text, any attempt",
    "in_final_vex": "a VEX entry id equals the target id or an alias",
    "in_lookup": "yes when the log shows the target (ALERT list, NVD/EPSS warning, agents' text or final VEX); "
                 "'no (OSV lookup failed)' on 'No vulnerabilities found' or an OSV warning for the library",
    "target_lost_at": "first stage without the target: lookup, prompt (char cut / first five), briefing, reasoner, "
                      "writer, check; logread's rules",
    "name_defect": "library in the SBOM, the re-run code search finds no line for its terms, a search for the "
                   "top-level module finds some",
    "code_cap_cut": "re-run search's code block longer than 900 (released) / 4000 (fixes) chars",
    "writer_cut_any": "an attempt whose VEX writer text, checked alone, is invalid JSON with more '{' than '}'",
    "wrong_block_any": "an attempt whose writer text alone is valid but the tool's check on all agents' text fails",
    "fallback_log": f"owasp.log contains {FALLBACK_MARKER!r}",
    "status_right": "mapped status equals truth status",
    "no_statement": "not_found runs by logread's reading of the log (table A2)",
    "causes": "see the module docstring (Fig. 11's OWASP rows)",
}


def form(repo_path):  # = vexds.evaluate.generators.nat3.run.sample_form
    last = (repo_path or "").rstrip("/").rsplit("/", 1)[-1].split(".obf-", 1)[0]
    return last[len("mut-"):] if last.startswith("mut-") else last


def label_of(status, just):
    if status == "affected":
        return "affected"
    return JUST.get(just or "", just or "?")


def build_of(seed: dict, part: str) -> str:
    """direct, transitive or real-world: `report nat-failures`' seed_build (the seed.json, else the part's name)."""
    build, real = seed_build(seed, Path(part).name)
    return "real-world" if real else build


# ---------------------------------------------------------------- OSV aliases (stored data only, no network)
class Aliases:
    def __init__(self, snapshot: Path | None = None, cache: Path | None = None):
        self.db: dict[str, list[str]] = {}
        if snapshot:
            self.db = json.loads(Path(snapshot).read_text())
        elif cache and Path(cache).is_dir():
            for f in sorted(Path(cache).glob("*.json")):
                try:
                    self.db[f.stem] = json.loads(f.read_text())
                except ValueError:
                    pass
        self.rev = collections.defaultdict(set)
        for k, v in self.db.items():
            for a in v:
                self.rev[a].add(k)
        self.used: dict[str, list[str]] = {}

    def get(self, i):
        if i in self.db:
            self.used[i] = self.db[i]
            return self.db[i]
        return []

    def target_ids(self, cve, matched_ids):
        """runner.target_ids without the network: the CVE, its aliases, every record that lists the CVE as an alias
        (and that record's aliases), plus the ids the runner stored (raw_output.matched_ids)."""
        ids = {cve, *self.get(cve), *(matched_ids or [])}
        for vid in sorted(self.rev.get(cve, ())):
            ids |= {vid, *self.get(vid)}
        for vid in list(ids):
            self.get(vid)
        return ids


def id_regex(ids):
    alts = "|".join(sorted((re.escape(i) for i in ids), key=len, reverse=True))
    return re.compile(r"(?<![A-Za-z0-9])(?:" + alts + r")(?![0-9A-Za-z])", re.I)


# ---------------------------------------------------------------- log parsing
RE_STREAM = re.compile(r"^\[(CVE_Analyst|Exploit_Reasoner|VEX_Writer) stream\] ?(.*)$")
RE_END = re.compile(r"^\[\d\d:\d\d:\d\d UTC\] (<<<|!!!) \[(\w+)\] (COMPLETED in ([\d.]+)s|TIMED OUT.*)")
RE_GUARD = re.compile(r"\[Zone 2 Guardrail \| LLM10\] Agent '(\w+)' consumed (\d+) tokens \(pipeline total: (\d+)/(\d+)\)\.")
RE_ATTEMPT = re.compile(r"^\[Zone 3\] Running Microsoft Agent Framework multi-agent pipeline \(Attempt (\d)/(\d)\)")
RE_PROMPT = re.compile(r"Constructed bounded prompt context \((\d+) chars / ~\d+ est\. tokens, budget <= (\d+) chars\)")
RE_ALERT_CVSS = re.compile(r"^  \* (\S+) on (.+) has CVSS ([\d.]+) >= 7\.0")
RE_ALERT_AFF = re.compile(r"^  \* (\S+) is ruled 'affected'")


def parse_log(text: str) -> dict:
    """owasp.log -> attempts (each agent's streamed text, done/timeout, tokens), validator lines, warnings, caps."""
    L = {"components": None, "token_budget": None, "agent_timeout": None, "prompt_chars": None,
         "prompt_budget": None, "no_vulns": "No vulnerabilities found across SBOM components." in text,
         "fallback": FALLBACK_MARKER in text, "attempts": [], "alert_cvss": [], "alert_affected": [],
         "nvd_warn": [], "osv_warn": [], "epss_warn": [], "timeouts": 0, "endpoint_notices": [],
         "max_msg_term": text.count("MaxMessageTermination"), "injection_block": text.count("Blocked prompt injection"),
         "budget_exceeded": text.count("Token budget exceeded"), "max_pipeline_tokens": 0}
    m = re.search(r"\[Zone 1\] Format: .*\| Components: (\d+)", text)
    L["components"] = int(m.group(1)) if m else None
    m = re.search(r"TokenBudget=(\d+)", text)
    L["token_budget"] = int(m.group(1)) if m else None
    m = re.search(r"Per-Agent Timeout: (\d+)s", text)
    L["agent_timeout"] = int(m.group(1)) if m else None
    m = RE_PROMPT.search(text)
    if m:
        L["prompt_chars"], L["prompt_budget"] = int(m.group(1)), int(m.group(2))
    cur_att, cur_agent, buf = None, None, []
    in_alert = False
    for line in text.splitlines():
        if cur_agent:
            e = RE_END.match(line)
            if e and e.group(2) == cur_agent:
                txt = "\n".join(buf)
                g = [(int(a), int(b), int(c)) for (_, a, b, c) in RE_GUARD.findall(txt)]
                txt = RE_GUARD.sub("", txt).strip()
                cur_att["agents"][cur_agent] = {"text": txt, "done": e.group(1) == "<<<",
                                                "secs": float(e.group(4)) if e.group(4) else None,
                                                "tokens": g[0][0] if g else None,
                                                "pipeline_total": g[0][1] if g else None}
                if e.group(1) == "!!!":
                    L["timeouts"] += 1
                cur_agent, buf = None, []
                continue
            buf.append(line)
            continue
        a = RE_ATTEMPT.match(line)
        if a:
            cur_att = {"n": int(a.group(1)), "agents": {}, "validator": None}
            L["attempts"].append(cur_att)
            continue
        s = RE_STREAM.match(line)
        if s and cur_att is not None:
            cur_agent, buf = s.group(1), [s.group(2)]
            continue
        if "[Zone 3 | LLM05 Validator]" in line and cur_att is not None:
            cur_att["validator"] = "ok" if "validated successfully" in line else "fail"
        elif "LLM Endpoint Notice" in line:
            L["endpoint_notices"].append(line.strip())
        elif "NVD Tool Warning" in line:
            m = re.search(r"failed for (\S+?):", line)
            L["nvd_warn"].append(m.group(1) if m else line)
        elif "OSV Tool Warning" in line:
            m = re.search(r"for '([^']+)'", line)
            L["osv_warn"].append(m.group(1) if m else line)
        elif "EPSS Tool Warning" in line:
            m = re.search(r"failed for (\S+?):", line)
            L["epss_warn"].append(m.group(1) if m else line)
        elif line.startswith("[ALERT | OWASP LLM06]"):
            in_alert = True
        elif in_alert:
            c = RE_ALERT_CVSS.match(line)
            f = RE_ALERT_AFF.match(line)
            if c:
                L["alert_cvss"].append((c.group(1), c.group(2), float(c.group(3))))
            elif f:
                L["alert_affected"].append(f.group(1))
            else:
                in_alert = False
    for att in L["attempts"]:
        for ag in att["agents"].values():
            if ag["pipeline_total"]:
                L["max_pipeline_tokens"] = max(L["max_pipeline_tokens"], ag["pipeline_total"])
    return L


# ---------------------------------------------------------------- the tool's JSON check, re-implemented
FENCE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.I)


def one_vex(cand):
    """TryParseAndValidateVexJson on one candidate: (ok, reason)."""
    try:
        d = json.loads(cand)
    except ValueError:
        return False, "json"
    if not isinstance(d, dict) or d.get("bomFormat") != "CycloneDX":
        return False, "not_cyclonedx"
    vulns = d.get("vulnerabilities")
    if not isinstance(vulns, list):
        return False, "no_vulns_list"
    for v in vulns:
        if not isinstance(v, dict) or not (v.get("id") or "").strip():
            return False, "no_id"
        st = (v.get("analysis") or {}).get("state") if isinstance(v.get("analysis"), dict) else None
        if st not in VALID_STATES:
            return False, f"state:{st}"
    if not vulns:
        return False, "empty"
    return True, "ok"


def check_released(raw):
    """As shipped: the first fenced block of the whole workflow text, else its outermost braces."""
    t = raw.strip()
    m = FENCE.search(t)
    if m:
        cand = m.group(1).strip()
    else:
        a, b = t.find("{"), t.rfind("}")
        cand = t[a:b + 1] if a >= 0 and b > a else t
    return one_vex(cand)


def check_fixes(raw):
    """Fixes: every fenced block, last first, then the outermost braces; the first valid one wins."""
    t = raw.strip()
    cands = [m.group(1).strip() for m in FENCE.finditer(t)][::-1]
    a, b = t.find("{"), t.rfind("}")
    if a >= 0 and b > a:
        cands.append(t[a:b + 1])
    last = (False, "no_candidate")
    for c in cands:
        last = one_vex(c)
        if last[0]:
            return last
    return last


CHECK = {"released": check_released, "fixes": check_fixes}


def writer_alone(w):
    """The VEX writer's own text, checked alone: (ok, reason, truncated)."""
    t = w.strip()
    m = FENCE.search(t)
    if m:
        t = m.group(1).strip()
    elif t.startswith("```"):          # opening fence never closed: cut off
        t = re.sub(r"^```(?:json)?", "", t).strip()
    a, b = t.find("{"), t.rfind("}")
    cand = t[a:b + 1] if a >= 0 and b > a else t
    ok, why = one_vex(cand)
    truncated = (not ok and why == "json" and t.count("{") > t.count("}"))
    return ok, why, truncated


# ---------------------------------------------------------------- the tool's code search, re-implemented
def source_files(root: Path):
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if not (d.startswith(".") or d in SKIP_DIRS))
        out += [Path(dp) / f for f in sorted(fns) if Path(f).suffix.lower() in ALLOWED_EXT]
    return out


def search(files, root, term):
    hits = []
    tl = term.lower()
    for f in files:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if tl in line.lower():
                        s = line.strip()
                        hits.append(f"{f.relative_to(root)}:{n}: {s[:140] + ('...' if len(s) > 140 else '')}")
                        if len(hits) >= SEARCH_MAX_HITS:
                            return hits
        except OSError:
            pass
    return hits


def search_terms(version, purl, name):
    if version == "released":
        wp = purl.replace("pkg:maven/", "").replace("pkg:npm/", "").split("@")[0]
    else:
        wp = re.sub(r"^pkg:[A-Za-z0-9.+-]+/", "", purl).split("@")[0]
    parts = [p for p in wp.split("/") if p]
    terms = []
    if len(parts) >= 2:
        terms += [parts[0], parts[1]]
        if "-xml" in parts[1].lower():
            terms.append(f"{parts[0]}.{parts[1].replace('-xml', '')}")
    if name and name not in terms:
        terms.append(name)
    if version == "fixes" and purl.lower().startswith("pkg:pypi/") and name:
        n = name.lower()
        for t in (n.replace("-", "_").replace(".", "_"), n[2:].replace("-", "_") if n.startswith("py") and len(n) > 4 else ""):
            if len(t) > 2 and t not in terms:
                terms.append(t)
    return list(dict.fromkeys(terms))


NO_REF = re.compile(r"(no|zero|0) (occurrences?|imports?|references?|traces?|usages?|matches)|not found in the "
                    r"(current )?(workspace|codebase)|no (codebase |code )?(references|evidence)|"
                    r"(absent|not present|missing) (from|in) the (codebase|workspace)", re.I)
FILE_LINE = re.compile(r"[\w./-]+\.(py|json|js|ts):\d+")


def lib_mentions(text, name):
    pat = re.compile(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", re.I)
    return [m.start() for m in pat.finditer(text)]


# ---------------------------------------------------------------- per run
def public_name(seed_dir: Path, seed: dict, specs: dict[str, Path]) -> str:
    """The app's alias when its spec (else its stored seed) marks it live and undisclosed (`app.disclosure: pending`),
    else the seed id."""
    return _alias(seed_dir, seed, specs) or seed_dir.name


def read_run(version: str, run_root: Path, gen_dir: str, part: str, row, aliases: Aliases,
             specs: dict[str, Path] | None = None):
    """One scored run -> (run row, attempt rows): logread.read_run."""
    sid = row["sample_id"]
    rdir = run_root / part / "agent_runs" / gen_dir / sid
    blob = json.loads(row["raw_output"] or "{}")
    seed_id = row["seed_id"] or row["repo_path"].split("/")[0]
    seed_dir = run_root / part / seed_id
    seed = json.loads((seed_dir / "seed.json").read_text())
    cve = row["cve_id"] or seed["cve"]["id"]
    lib = re.sub(r"[-_.]+", "-", seed["library"]["purl"].split("/")[-1].split("@")[0]).lower()
    module = (seed["cve"].get("location") or {}).get("module") or ""
    top_module = module.split(".")[0]
    pub = public_name(seed_dir, seed, specs or {})
    R = {"version": version, "part": part, "group": build_of(seed, part), "sample_id": sid, "seed": pub,
         "seed_public": pub, "form": form(row["repo_path"]),
         "variant": "variant" if row["held_out"] else "canonical",
         "obfuscator": row["repo_path"].split(".obf-", 1)[1] if ".obf-" in row["repo_path"] else "",
         "truth_status": row["truth_status"], "truth_justification": row["truth_justification"] or "",
         "label": label_of(row["truth_status"], row["truth_justification"]), "cve": cve, "library": lib,
         "module": top_module}
    hidden = pub != seed_id
    log_path = rdir / "owasp.log"
    R["log_present"] = log_path.is_file()
    text = log_path.read_text(errors="replace") if R["log_present"] else ""
    L = parse_log(text)
    vex_path = rdir / "io" / "out.vex.json"
    vex = json.loads(vex_path.read_text()) if vex_path.is_file() else {"vulnerabilities": []}
    sbom_path = rdir / "io" / "sbom.json"
    sbom = json.loads(sbom_path.read_text()) if sbom_path.is_file() else {"components": []}
    comps = sbom.get("components") or []
    names = [re.sub(r"[-_.]+", "-", c["name"]).lower() for c in comps]
    lib_comp = next((c for c, n in zip(comps, names) if n == lib), None)
    R["sbom_components"] = len(comps)
    R["lib_in_sbom"] = lib_comp is not None
    R["lib_sbom_index"] = names.index(lib) + 1 if lib in names else ""
    R["lib_version"] = (lib_comp or {}).get("version", "")
    ids = aliases.target_ids(cve, blob.get("matched_ids"))
    R["target_ids"] = " ".join(sorted(ids))
    rx = id_regex(ids)

    # ---- stage by stage: where does the target id occur?
    agent_txt = {a: "\n".join(att["agents"].get(a, {}).get("text", "") for att in L["attempts"]) for a in AGENTS}
    R["in_briefing"] = bool(rx.search(agent_txt["CVE_Analyst"]))
    R["in_reasoner"] = bool(rx.search(agent_txt["Exploit_Reasoner"]))
    R["in_writer"] = bool(rx.search(agent_txt["VEX_Writer"]))
    R["in_agents_text"] = R["in_briefing"] or R["in_reasoner"] or R["in_writer"]
    vulns = vex.get("vulnerabilities") or []
    vex_ids = [v.get("id") for v in vulns]
    R["vex_entries"] = len(vex_ids)
    lib_ref = (lib_comp or {}).get("purl", "~none~").lower()
    R["vex_entries_lib"] = sum(1 for v in vulns if any((a.get("ref") or "").lower() == lib_ref for a in v.get("affects") or []))
    R["in_final_vex"] = any(rx.fullmatch(i or "") for i in vex_ids)
    # the fallback VEX lists every looked-up vulnerability in lookup order: the target's place among the library's
    lib_ids = [v.get("id") for v in vulns if any((a.get("ref") or "").lower() == lib_ref for a in v.get("affects") or [])]
    pos = [i + 1 for i, x in enumerate(lib_ids) if rx.fullmatch(x or "")]
    R["lookup_lib_vulns"] = len(lib_ids) if L["fallback"] else ""
    R["target_lookup_pos"] = pos[0] if (L["fallback"] and pos) else ""
    R["target_in_joined_id"] = (not R["in_final_vex"]) and any(rx.search(i or "") for i in vex_ids)
    alert_ids = [a for (a, _, _) in L["alert_cvss"]]
    R["target_cvss_alert"] = next((c for (a, _, c) in L["alert_cvss"] if rx.fullmatch(a)), "")
    lookup_seen = (any(rx.fullmatch(a) for a in alert_ids) or any(rx.fullmatch(c) for c in L["nvd_warn"] + L["epss_warn"])
                   or (L["fallback"] and R["in_final_vex"]) or R["in_agents_text"] or R["in_final_vex"])
    lookup_failed = L["no_vulns"] or (lib_comp is not None and lib_comp["purl"] in L["osv_warn"])
    if lookup_seen:
        R["in_lookup"] = "yes"
    elif lookup_failed:
        R["in_lookup"] = "no (OSV lookup failed)"
    elif L["fallback"]:
        R["in_lookup"] = "no (fallback VEX lists the whole lookup)"
    else:
        R["in_lookup"] = "not shown"
    R["notes_def_in_log"] = bool(rx.search(text))          # an id anywhere in owasp.log
    fin = L["attempts"][-1]["agents"] if L["attempts"] else {}
    fin_txt = {a: fin.get(a, {}).get("text", "") for a in AGENTS}
    R["final_in_briefing"] = bool(rx.search(fin_txt["CVE_Analyst"]))
    R["final_in_reasoner"] = bool(rx.search(fin_txt["Exploit_Reasoner"]))
    R["final_in_writer"] = bool(rx.search(fin_txt["VEX_Writer"]))
    R["dropped_between_attempts"] = R["in_agents_text"] and not any(rx.search(t) for t in fin_txt.values())
    lib_name = (lib_comp or {}).get("name", lib)
    if R["in_final_vex"]:
        R["target_lost_at"] = ""
    elif R["target_in_joined_id"]:
        R["target_lost_at"] = "VEX id joins several ids (no exact id: scored not_found)"
    elif R["in_lookup"].startswith("no ("):
        R["target_lost_at"] = "lookup"
    elif L["fallback"]:
        R["target_lost_at"] = "lookup"           # the fallback writes every looked-up vulnerability
    elif (L["prompt_chars"] and L["prompt_chars"] > L["prompt_budget"]
          and not lib_mentions(agent_txt["CVE_Analyst"], lib_name)):
        R["target_lost_at"] = "prompt (cut at the char budget before the library)"
    elif version == "released" and not R["in_agents_text"] and R["vex_entries_lib"] == 5:
        R["target_lost_at"] = "prompt (first five per component, inferred: 5 entries for the library)"
    elif not R["final_in_briefing"]:
        R["target_lost_at"] = ("briefing (lookup shown)" if R["in_lookup"] == "yes"
                               else "lookup, prompt or briefing (log does not say which)")
    elif not R["final_in_reasoner"]:
        R["target_lost_at"] = "reasoner"
    elif not R["final_in_writer"]:
        R["target_lost_at"] = "writer"
    else:
        R["target_lost_at"] = "check"
    R["lib_in_briefing"] = bool(lib_mentions(agent_txt["CVE_Analyst"], lib_name))
    R["briefing_purls"] = len(set(re.findall(r"pkg:pypi/[A-Za-z0-9._-]+", agent_txt["CVE_Analyst"], re.I)))
    R["alert_components"] = len({c for (_, c, _) in L["alert_cvss"]})
    R["prompt_chars"] = L["prompt_chars"] or ""
    R["prompt_budget"] = L["prompt_budget"] or ""
    R["prompt_cut"] = bool(L["prompt_chars"] and L["prompt_chars"] > L["prompt_budget"])

    # ---- the program's code: the tool's search re-run on the workspace, and what the agents say about it
    work = rdir / "work"
    files = source_files(work) if work.is_dir() else []
    hits = []
    if lib_comp:
        terms = search_terms(version, lib_comp["purl"], lib_comp["name"])
        for t in terms:
            hits += search(files, work, t)
        R["search_terms"] = " | ".join(terms)
    else:
        R["search_terms"] = ""
    mod_hits = search(files, work, top_module) if top_module else []
    R["sim_search_hits"] = len(hits)
    R["module_hits"] = len(mod_hits)
    R["name_defect"] = bool(lib_comp) and not hits and bool(mod_hits)
    R["hits_import_lines_only"] = bool(hits) and all(
        re.match(r"(#\s*)?(from|import)\s", h.split(": ", 1)[1]) for h in hits)
    codeblock = "\n".join(hits)
    R["sim_code_chars"] = len(codeblock)
    R["code_cap_cut"] = len(codeblock) > MAX_CODE_CHARS[version]
    alltxt = "\n".join(agent_txt.values())
    locs = {h.split(": ", 1)[0] for h in hits}
    snippets = {h.split(": ", 1)[1] for h in hits if len(h.split(": ", 1)[1]) >= 12}
    R["agents_cite_hit"] = any(loc in alltxt for loc in locs) or any(s in alltxt for s in snippets)
    near = [alltxt[max(0, p - 80):p + 400] for p in lib_mentions(alltxt, lib_name)]
    if len(comps) <= 1:
        near.append(alltxt)
    R["agents_say_no_refs"] = any(NO_REF.search(w) for w in near)
    R["agents_cite_any_file_line"] = bool(FILE_LINE.search(alltxt))
    hit_files = {loc.rsplit(":", 1)[0] for loc in locs}
    R["agents_name_hit_file"] = any(f in alltxt or os.path.basename(f) in alltxt for f in hit_files)
    if R["agents_cite_hit"]:
        R["code_evidence"] = "cites a search hit for the library"
    elif R["agents_name_hit_file"]:
        R["code_evidence"] = "names a file the search hit, no exact line"
    elif R["agents_say_no_refs"]:
        R["code_evidence"] = "says no references to the library"
    elif not R["lib_in_briefing"] and not R["in_agents_text"] and len(comps) > 1:
        R["code_evidence"] = "library not discussed"
    else:
        R["code_evidence"] = "no code claim found"

    # ---- fallback, errors, caps
    R["fallback_log"] = L["fallback"]
    R["fallback_db"] = "fallback" in blob
    R["attempts"] = len(L["attempts"])
    R["validator"] = "/".join(a["validator"] or "none" for a in L["attempts"])
    R["no_vulns_found"] = L["no_vulns"]
    R["osv_warn"] = " ".join(L["osv_warn"])
    R["osv_warn_lib"] = bool(lib_comp) and lib_comp["purl"] in L["osv_warn"]
    R["nvd_warn"] = len(L["nvd_warn"])
    R["timeouts"] = L["timeouts"]
    R["endpoint_notices"] = len(L["endpoint_notices"])
    R["guard_other"] = L["max_msg_term"] + L["injection_block"] + L["budget_exceeded"]
    R["token_budget"] = L["token_budget"] or ""
    R["max_pipeline_tokens"] = L["max_pipeline_tokens"]
    R["agent_timeout_s"] = L["agent_timeout"] or ""
    R["max_agent_secs"] = max([ag["secs"] or 0 for at in L["attempts"] for ag in at["agents"].values()] or [0])
    causes, att_rows = [], []
    check = CHECK[version]
    for at in L["attempts"]:
        a, r, w = (at["agents"].get(x, {}).get("text", "") for x in AGENTS)
        w_ok, w_why, w_trunc = writer_alone(w)
        c_ok, c_why = check("\n".join([a, r, w]))
        hazard = ("{" in a or "{" in r or "```" in a or "```" in r)
        if at["validator"] == "ok":
            cause = ""
        elif w_ok and not c_ok:
            cause = "check took another agent's text"
        elif w_trunc:
            cause = "writer JSON cut off"
        elif w_why.startswith("state:"):
            cause = "writer used a state outside the four (" + w_why[6:] + ")"
        elif w_why == "empty":
            cause = "writer wrote no entry"
        else:
            cause = "writer JSON invalid (" + w_why + ")"
        if cause:
            causes.append(cause)
        att_rows.append({"version": version, "part": part, "sample_id": sid, "attempt": at["n"],
                         "validator_logged": at["validator"] or "none", "check_reimpl": "ok" if c_ok else "fail",
                         "check_reimpl_reason": c_why, "writer_alone": "ok" if w_ok else "fail",
                         "writer_alone_reason": w_why, "writer_truncated": w_trunc, "fail_cause": cause,
                         "earlier_text_has_brace_or_fence": hazard, "writer_fenced": w.lstrip().startswith("```"),
                         "writer_chars": len(w), "writer_tokens_total": at["agents"].get("VEX_Writer", {}).get("tokens"),
                         "agents_done": sum(1 for x in at["agents"].values() if x["done"])})
    R["fail_causes"] = "; ".join(causes)
    R["writer_cut_any"] = any(x["writer_truncated"] for x in att_rows)
    R["wrong_block_any"] = any(x["fail_cause"] == "check took another agent's text" for x in att_rows)

    # ---- verdict
    R["rc"] = blob.get("rc", "")
    R["elapsed_s"] = blob.get("elapsed_s", "")
    R["raw_label"] = row["nat_status_raw"]
    entry = blob.get("entry") or {}
    R["entry_id"] = entry.get("id", "")
    R["entry_detail"] = "" if hidden else ((entry.get("analysis") or {}).get("detail") or "")[:300]
    R["mapped_status"] = row["mapped_status"]
    R["mapped_justification"] = row["mapped_justification"] or ""
    R["pred"] = "Off" if row["mapped_status"] == "Off" else label_of(row["mapped_status"], row["mapped_justification"])
    R["status_right"] = row["mapped_status"] == row["truth_status"]
    R["status_just_right"] = R["status_right"] and (row["truth_status"] == "affected"
                                                     or row["mapped_justification"] == row["truth_justification"])
    if L["fallback"] and R["in_final_vex"]:
        R["fallback_rule_consistent"] = (R["raw_label"] == "affected") == (len(hits) > 0)
    else:
        R["fallback_rule_consistent"] = ""
    return R, att_rows


# ---------------------------------------------------------------- scored rows
def _connect_ro(db: Path) -> sqlite3.Connection:
    """Read-only, through an escaped file URI and immutable=1 (no -wal/-shm beside the DB)."""
    c = sqlite3.connect(f"file:{quote(str(db.resolve()))}?mode=ro&immutable=1", uri=True)
    c.row_factory = sqlite3.Row
    return c


def nat_version_of(db: Path, generator: str) -> str:
    c = _connect_ro(db)
    vs = [r[0] for r in c.execute("SELECT DISTINCT nat_version FROM generator_verdicts WHERE generator = ?",
                                  (generator,))]
    c.close()
    if len(vs) != 1:
        raise SystemExit(f"{db}: {len(vs)} nat_version values for generator {generator!r} ({vs}); "
                         "pass --released-nat-version / --fixes-nat-version")
    return vs[0]


def generator_dir_of(run_root: Path, part: str) -> str:
    d = run_root / part / "agent_runs"
    subs = sorted(p.name for p in d.iterdir() if p.is_dir()) if d.is_dir() else []
    if len(subs) != 1:
        raise SystemExit(f"{d}: {len(subs)} generator folders ({subs}); pass --released-generator-dir / "
                         "--fixes-generator-dir")
    return subs[0]


def scored_rows(db: Path, generator: str, nat_version: str, skip_forms: list[str], run_dir: Path):
    c = _connect_ro(db)
    q = ("SELECT g.*, p.repo_path, s.held_out, ru.seed_id, se.cve_id FROM generator_verdicts g "
         "JOIN programs p ON p.program_id = g.program_id JOIN samples s ON s.sample_id = g.sample_id "
         "LEFT JOIN runs ru ON ru.run_id = p.run_id LEFT JOIN seeds se ON se.seed_id = ru.seed_id "
         "WHERE g.generator = ? AND g.nat_version = ? ORDER BY g.sample_id")
    rows = c.execute(q, (generator, nat_version)).fetchall()
    c.close()
    keep, skipped, unadmitted = [], 0, 0
    for r in rows:
        if any(fnmatch.fnmatch(form(r["repo_path"]), g) for g in skip_forms):
            skipped += 1
        elif r["truth_status"] not in ("affected", "not_affected"):
            unadmitted += 1
        else:
            keep.append(r)
    dirs = sorted(p.name for p in run_dir.iterdir() if p.is_dir()) if run_dir.is_dir() else []
    return keep, {"db_rows": len(rows), "skipped_form": skipped, "unadmitted": unadmitted, "run_dirs": len(dirs),
                  "dup_rows": len(rows) - len({r["sample_id"] for r in rows}),
                  "scored_without_dir": len({r["sample_id"] for r in keep} - set(dirs))}


def finish(runs: list[dict]) -> None:
    """Cross-run fields (logread.main): the target's place in the OSV answer for the library version, read from any
    fallback run of either version (the OSV query is the same; the fixes change what is kept, not the order)."""
    seen = {(r["version"], r["seed"]) for r in runs if r["in_lookup"] == "yes"}
    place = collections.defaultdict(set)
    for r in runs:
        if r["target_lookup_pos"] != "":
            place[(r["library"], r["lib_version"])].add(r["target_lookup_pos"])
    for r in runs:
        r["seed_target_in_lookup"] = (r["version"], r["seed"]) in seen
        p = place.get((r["library"], r["lib_version"]))
        r["target_place_in_lookup"] = min(p) if p else ""
        if (r["version"] == "released" and not r["in_final_vex"] and not r["target_in_joined_id"]
                and not r["in_agents_text"] and not r["fallback_log"] and r["lib_in_briefing"] and p and min(p) > 5):
            r["target_lost_at"] = f"prompt (first five per component: target is #{min(p)} in the lookup)"
        elif r["target_lost_at"].startswith("prompt (first five per component, inferred") and p and min(p) <= 5:
            r["target_lost_at"] = f"briefing (target is #{min(p)} in the lookup, within the first five)"
        r["no_statement"] = no_statement(r)
        r["no_statement_reading"] = no_statement_reading(r)


# ---------------------------------------------------------------- why a run has no statement (logread table A2)
def no_statement(r: dict) -> str:
    """Coarse key of the reading of a not_found run's log ('' for an answered run)."""
    if r["raw_label"] != "not_found":
        return ""
    if r["no_vulns_found"] or r["osv_warn_lib"]:
        return "osv_lookup_failed"
    if r["target_in_joined_id"]:
        return "joined_id"
    if r["prompt_cut"] and not r["lib_in_briefing"]:
        return "prompt_cut_before_library"
    if r["target_lost_at"].startswith("prompt (first five"):
        return "first_five"
    if not r["in_agents_text"] and r["version"] == "released" and r["vex_entries_lib"] == 5:
        return "five_entries_place_unknown"
    if not r["in_agents_text"]:
        return "no_agent_names_target"
    if r["dropped_between_attempts"]:
        return "dropped_between_attempts"
    return "named_then_dropped"


def no_statement_reading(r: dict) -> str:
    """logread's table A2 text for a not_found run ('' for an answered run)."""
    k = no_statement(r)
    if k == "":
        return ""
    return {
        "osv_lookup_failed": "OSV lookup failed (no vulnerability for the library)",
        "joined_id": "target stated, but its VEX id joins several ids (no exact id)",
        "prompt_cut_before_library": "prompt cut at the char budget before the library: library never in the briefing",
        "first_five": f"library briefed, target #{r['target_place_in_lookup']} in the lookup (fallback runs): "
                      "cut by the first-five rule",
        "five_entries_place_unknown": "library briefed with 5 entries, target never named (place in lookup not shown)",
        "no_agent_names_target": "no agent names the target; target in lookup: " + (
            "shown in this run" if r["in_lookup"] == "yes" else "shown in another run of the seed"
            if r["seed_target_in_lookup"] else "not shown"),
        "dropped_between_attempts": "named in attempt 1, not in the attempt that was kept",
        "named_then_dropped": f"named by an agent, dropped at the {r['target_lost_at']}",
    }[k]


# ---------------------------------------------------------------- counting
def frac(k: int, n: int) -> str:
    return f"{k}/{n}"


def _yes(rs, pred) -> str:
    return frac(sum(1 for r in rs if pred(r)), len(rs))


def imported_under_other_name(r: dict) -> bool:
    """The library's PyPI name (normalized with '-') differs from its top-level module: the population in which the
    search can miss an imported library."""
    return bool(r["module"]) and r["library"] != r["module"]


def target_past_fifth(r: dict) -> bool:
    return r["target_place_in_lookup"] != "" and int(r["target_place_in_lookup"]) > 5


CAUSES = [  # (key, group, predicate on a run, population predicate, population text)
    ("name_found_called_affected", "reason",
     lambda r: r["truth_status"] == "not_affected" and r["pred"] == "affected" and r["sim_search_hits"] > 0,
     lambda r: r["truth_status"] == "not_affected", "not_affected runs"),
    ("no_agent_names_target", "reason", lambda r: r["no_statement"] == "no_agent_names_target",
     lambda r: True, "all runs"),
    ("named_then_dropped", "reason",
     lambda r: r["no_statement"] in ("named_then_dropped", "dropped_between_attempts"), lambda r: True, "all runs"),
    ("name_defect", "defect", lambda r: r["name_defect"], imported_under_other_name,
     "runs whose library is imported under another name"),
    ("prompt_cut_before_library", "defect", lambda r: r["prompt_cut"] and not r["lib_in_briefing"],
     lambda r: True, "all runs"),
    ("first_five", "defect", lambda r: r["no_statement"] == "first_five", target_past_fifth,
     "runs whose target is past the fifth vulnerability of its library"),
    ("writer_json_cut", "defect", lambda r: r["writer_cut_any"], lambda r: True, "all runs"),
    ("check_took_other_text", "defect", lambda r: r["wrong_block_any"], lambda r: True, "all runs"),
    ("joined_id", "defect", lambda r: r["no_statement"] == "joined_id", lambda r: True, "all runs"),
    ("fallback", "defect", lambda r: r["fallback_log"], lambda r: True, "all runs"),
]


def cause_counts(rs: list[dict]) -> dict:
    out = {}
    for key, _grp, pred, popf, _txt in CAUSES:
        pop = [r for r in rs if popf(r)]
        out[key] = frac(sum(1 for r in pop if pred(r)), len(pop))
        outside = sum(1 for r in rs if pred(r) and not popf(r))
        if outside:                     # a cause outside its population would mean a wrong population rule
            out[key + "_outside_population"] = outside
    return out


def item_counts(rs: list[dict]) -> dict:
    """Every count of logread's generated tables over one group of runs."""
    nf = [r for r in rs if r["raw_label"] == "not_found"]
    fb = [r for r in rs if r["fallback_log"]]
    hit = [r for r in rs if r["sim_search_hits"] > 0]
    return {
        "n_runs": len(rs),
        "causes": cause_counts(rs),
        "2_stages": {
            "in_lookup": _yes(rs, lambda r: r["in_lookup"] == "yes"),
            "in_briefing": _yes(rs, lambda r: r["in_briefing"]),
            "in_reasoner": _yes(rs, lambda r: r["in_reasoner"]),
            "in_writer": _yes(rs, lambda r: r["in_writer"]),
            "in_final_vex": _yes(rs, lambda r: r["in_final_vex"]),
            "in_agents_text": _yes(rs, lambda r: r["in_agents_text"]),
            "lib_in_briefing": _yes(rs, lambda r: r["lib_in_briefing"]),
            "target_id_in_log": _yes(rs, lambda r: r["notes_def_in_log"]),
            "lost_at": dict(sorted(collections.Counter(r["target_lost_at"] or "(not lost)" for r in rs).items())),
        },
        "3_code": {
            "search_hits_library": _yes(rs, lambda r: r["sim_search_hits"] > 0),
            "module_hits": _yes(rs, lambda r: r["module_hits"] > 0),
            "name_defect": _yes(rs, lambda r: r["name_defect"]),
            "agents_cite_hit": _yes(rs, lambda r: r["code_evidence"].startswith("cites")),
            "agents_name_hit_file_only": _yes(rs, lambda r: r["code_evidence"].startswith("names")),
            "agents_say_no_refs": _yes(rs, lambda r: r["code_evidence"].startswith("says no")),
            "library_not_discussed": _yes(rs, lambda r: r["code_evidence"] == "library not discussed"),
            "code_cap_cut": _yes(rs, lambda r: r["code_cap_cut"]),
            "hits_import_lines_only": _yes(hit, lambda r: r["hits_import_lines_only"]),
        },
        "4_caps": {
            "fallback": _yes(rs, lambda r: r["fallback_log"]),
            "fallback_log_db_disagree": sum(r["fallback_log"] != r["fallback_db"] for r in rs),
            "fallback_says_affected": _yes(fb, lambda r: r["pred"] == "affected"),
            "fallback_rule_consistent": frac(sum(r["fallback_rule_consistent"] is True for r in fb),
                                             sum(r["fallback_rule_consistent"] != "" for r in fb)),
            "second_attempt": _yes(rs, lambda r: r["attempts"] >= 2),
            "writer_json_cut_any": _yes(rs, lambda r: r["writer_cut_any"]),
            "check_took_other_text_any": _yes(rs, lambda r: r["wrong_block_any"]),
            "prompt_cut": _yes(rs, lambda r: r["prompt_cut"]),
            "prompt_cut_library_not_briefed": _yes(rs, lambda r: r["prompt_cut"] and not r["lib_in_briefing"]),
            "timeouts": _yes(rs, lambda r: r["timeouts"] > 0),
            "endpoint_errors": _yes(rs, lambda r: r["endpoint_notices"] > 0),
            "osv_lookup_failed_library": _yes(rs, lambda r: r["osv_warn_lib"]),
            "no_vulnerabilities_at_all": _yes(rs, lambda r: r["no_vulns_found"]),
            "five_entry_vex_not_found": _yes(nf, lambda r: r["vex_entries"] == 5),
            "max_pipeline_tokens": max((r["max_pipeline_tokens"] for r in rs), default=0),
            "max_agent_secs": max((r["max_agent_secs"] for r in rs), default=0),
            "guard_other": sum(r["guard_other"] for r in rs),
        },
        "5_verdict": {
            "not_found": _yes(rs, lambda r: r["raw_label"] == "not_found"),
            "pred_affected": _yes(rs, lambda r: r["pred"] == "affected"),
            "pred_VCNIEP": _yes(rs, lambda r: r["pred"] == "VCNIEP"),
            "pred_other_or_off": _yes(rs, lambda r: r["pred"] not in ("affected", "VCNIEP")),
            "status_right": _yes(rs, lambda r: r["status_right"]),
            "status_just_right": _yes(rs, lambda r: r["status_just_right"]),
            "by_label": {lab: {"n": sum(r["label"] == lab for r in rs),
                               "status_right": _yes([r for r in rs if r["label"] == lab], lambda r: r["status_right"]),
                               "predicted": dict(sorted(collections.Counter(
                                   r["pred"] for r in rs if r["label"] == lab).items()))}
                         for lab in sorted({r["label"] for r in rs})},
            "by_search": {("search_finds" if h else "search_misses"): dict(sorted(collections.Counter(
                r["pred"] for r in rs if (r["sim_search_hits"] > 0) == h).items())) for h in (True, False)},
        },
        "no_statement": dict(sorted(collections.Counter(r["no_statement"] for r in nf).items())),
        "no_statement_reading": dict(sorted(collections.Counter(r["no_statement_reading"] for r in nf).items())),
    }


def groups_of(runs: list[dict]) -> dict[str, list[dict]]:
    """pooled, per build, synthetic, per scope and per build (or synthetic) x scope."""
    scope = {"canonical": "canonical", "variant": "twins"}
    g: dict[str, list[dict]] = {"pooled": list(runs)}
    for b in BUILDS:
        g[b] = [r for r in runs if r["group"] == b]
    g["synthetic"] = [r for r in runs if r["group"] != "real-world"]
    for s in SCOPES:
        g[s] = [r for r in runs if scope[r["variant"]] == s]
    for b in (*BUILDS, "synthetic"):
        for s in SCOPES:
            g[f"{b}/{s}"] = [r for r in g[b] if scope[r["variant"]] == s]
    return g


def attempt_counts(atts: list[dict]) -> dict:
    failed = [a for a in atts if a["validator_logged"] != "ok"]
    return {"n_attempts": len(atts),
            "failed_by_cause": dict(sorted(collections.Counter(a["fail_cause"] or "(none)" for a in failed).items())),
            "earlier_text_has_brace_or_fence": sum(a["earlier_text_has_brace_or_fence"] for a in atts),
            "of_those_check_failed": sum(a["earlier_text_has_brace_or_fence"] and a["validator_logged"] != "ok"
                                         for a in atts),
            "check_reimpl_agrees_with_validator": frac(sum(a["validator_logged"] == a["check_reimpl"] for a in atts),
                                                       len(atts))}


def lookup_places(runs: list[dict]) -> list[dict]:
    """logread table A3: the target's place in the full OSV lookup, per seed with fallback runs (public names)."""
    out = []
    for sd in sorted({r["seed"] for r in runs if r["target_lookup_pos"] != ""}):
        rs = [r for r in runs if r["seed"] == sd]
        fb = [r for r in rs if r["target_lookup_pos"] != ""]
        out.append({"seed": sd, "fallback_runs": len(fb),
                    "library_vulns": sorted({r["lookup_lib_vulns"] for r in fb}),
                    "target_place": sorted({r["target_lookup_pos"] for r in fb}),
                    "not_found": _yes(rs, lambda r: r["raw_label"] == "not_found"),
                    "in_briefing": _yes(rs, lambda r: r["in_briefing"])})
    return out


def build_doc(version: str, runs: list[dict], atts: list[dict], meta: dict) -> dict:
    return {
        "report": "owasp-failures",
        "version": version,
        **meta,
        "n_runs": len(runs),
        "n_real_world_runs": sum(r["group"] == "real-world" for r in runs),
        "definitions": DEFINITIONS,
        "causes": [{"key": k, "group": g, "population": t} for k, g, _p, _q, t in CAUSES],
        "groups": {name: item_counts(rs) for name, rs in groups_of(runs).items()},
        "attempts_summary": attempt_counts(atts),
        "lookup_places": lookup_places(runs),
        "runs": runs,
        "attempts": atts,
    }


# ---------------------------------------------------------------- CLI
def _summary(doc: dict) -> None:
    p = doc["groups"]["pooled"]
    print(f"OWASP failure causes, {doc['version']}: {doc['n_runs']} runs ({doc['n_real_world_runs']} real-world; "
          f"{doc['n_skipped_form']} skipped by form, {doc['n_unadmitted']} unadmitted)")
    for k, g, _p, _q, t in CAUSES:
        print(f"  {g:6} {k:28} {p['causes'][k]:>9}  of {t}")
    print(f"  no statement for the target: {p['5_verdict']['not_found']}  {p['no_statement']}")
    print(f"  status right {p['5_verdict']['status_right']}; check re-implemented vs validator "
          f"{doc['attempts_summary']['check_reimpl_agrees_with_validator']} attempts")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for v in VERSIONS:
        ap.add_argument(f"--{v}-runs", type=Path, required=True, help=f"{v}: run root (<root>/<part>/agent_runs/...)")
        ap.add_argument(f"--{v}-db", type=Path, required=True, help=f"{v}: DB root (<root>/<part>/vexds.db)")
        ap.add_argument(f"--{v}-nat-version", help=f"{v}: generator_verdicts.nat_version (default: the only one)")
        ap.add_argument(f"--{v}-generator-dir", help=f"{v}: folder under agent_runs/ (default: the only one)")
        ap.add_argument(f"--out-{v}", type=Path, required=True, help=f"{v}: the JSON written")
    ap.add_argument("--part", action="append", required=True, help="a dataset part (repeatable)")
    ap.add_argument("--generator", default="owasp_sbomvex", help="generator_verdicts.generator (default owasp_sbomvex)")
    ap.add_argument("--skip-form", action="append", help="form glob left out (repeatable; default cnp_*, vcnp_*)")
    ap.add_argument("--aliases", type=Path, help="OSV alias snapshot JSON ({id: [aliases]})")
    ap.add_argument("--alias-cache", type=Path, default=Path.home() / ".cache" / "vexds" / "osv-aliases",
                    help="the runner's alias cache, used without --aliases")
    ap.add_argument("--seeds", type=Path, action="append", default=[], metavar="DIR",
                    help="seed spec dir(s) where `app.disclosure` is read (default: every "
                         "datasets/*/spec/seeds of the repo)")
    args = ap.parse_args(argv)
    skip = args.skip_form or SKIP_FORMS_DEFAULT
    specs = spec_seeds(args.seeds or sorted((REPO_ROOT / "datasets").glob("*/spec/seeds")))
    aliases = Aliases(args.aliases, None if args.aliases else args.alias_cache)
    per_v: dict[str, tuple[list, list, dict]] = {}
    for v in VERSIONS:
        run_root, db_root = getattr(args, f"{v}_runs"), getattr(args, f"{v}_db")
        runs, atts, inv = [], [], {}
        natv, gdirs = getattr(args, f"{v}_nat_version"), {}
        for part in args.part:
            db = db_root / part / "vexds.db"
            if not db.is_file():
                raise SystemExit(f"{v}: no {db}")
            nv = natv or nat_version_of(db, args.generator)
            gd = getattr(args, f"{v}_generator_dir") or generator_dir_of(run_root, part)
            gdirs[part] = gd
            rows, inv[part] = scored_rows(db, args.generator, nv, skip, run_root / part / "agent_runs" / gd)
            inv[part]["nat_version"] = nv
            for row in rows:
                r, a = read_run(v, run_root, gd, part, row, aliases, specs)
                runs.append(r)
                atts += a
        per_v[v] = (runs, atts, {"run_root": str(run_root), "db_root": str(db_root), "parts": args.part,
                                 "generator": args.generator, "generator_dirs": gdirs, "skip_forms": skip,
                                 "inventory": inv,
                                 "n_skipped_form": sum(i["skipped_form"] for i in inv.values()),
                                 "n_unadmitted": sum(i["unadmitted"] for i in inv.values())})
    finish([r for v in VERSIONS for r in per_v[v][0]])
    used = dict(sorted(aliases.used.items()))
    for v in VERSIONS:
        runs, atts, meta = per_v[v]
        runs.sort(key=lambda r: (r["part"], r["seed"], r["form"], r["obfuscator"], r["sample_id"]))
        meta["aliases"] = str(args.aliases) if args.aliases else str(args.alias_cache)
        meta["aliases_used"] = used
        doc = build_doc(v, runs, atts, meta)
        out = getattr(args, f"out_{v}")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc, indent=1) + "\n")
        _summary(doc)
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
