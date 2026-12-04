#!/usr/bin/env python3
r"""NAT failure modes: why a nat3 generator gets a sample wrong, counted from its run logs.

Reproduces, as a command, the hand log analysis of the synthetic NAT 3 runs
(wiki/raw/nat3-failure-modes-2026-11-23/README.md, spec by session vex-ds-v4-b8).
Pure read: the datasets' vexds.db files are opened read-only and the run folders are
only read. No LLM or analyzer call.

Inputs
------
  --dataset D      (repeatable) a built dataset with a vexds.db and nat3_runs/.
  --generator G    registry key (configs/generators.yml), e.g. nat3-cisa-gemma4-26b-a4b.
  --run-tag T      (repeatable) the `vexds nat3 run --run-tag`, e.g. cisa-rebuild1 and
                   cisa-rebuild1-obf. Run folders are found through
                   <D>/nat3_runs/<T>-<D.name>/manifest.json (opaque id -> sample id);
                   for a `vexds dataset merge` output, also <T>-<name> for every
                   source name in <D>/MERGE.json. Verdicts with no run folder at all
                   give a WARNING on stderr.
  --run-dir-from-verdict
                   instead of --run-tag: take each verdict's run folder from its
                   raw_output.run_dir, for a merged dataset whose run folders were not
                   copied (e.g. rebuild-2026-11-25/all-repack-35c01bab, whose verdicts
                   name the 11-22 run folders).
  --out X.json     (required) the JSON written.

Which samples are scored
------------------------
Rows of generator_verdicts for the generator (generator, generator_model, nat_version
of the registry entry), joined to samples, programs and runs. Only ADMITTED samples
are scored: truth_status affected or not_affected (the same rule as `report rq2`).
Rows with any other truth (under_investigation: the mutation was never admitted) are
skipped and counted (`n_unadmitted`, `n_skipped_unadmitted`). `--include-unadmitted`
keeps them, with the program's target justification as their truth label; it exists
only to reproduce the hand analysis, which counted them. Its numbers are not for the
paper.

Which run folder
----------------
`vexds nat3 run` names a sample's folder by its opaque id (a hash of the dataset folder
name and the sample id, nat3.images.opaque_id), and a rerun of a failed sample deletes
and rewrites that same folder, so one run tag holds one folder per sample. A sample can
still have several when several run tags are given, or when a manifest lists more than
one opaque id for it (a renamed dataset folder). The one used is
the run that produced the STORED verdict: generator_verdicts.raw_output records the
run id (<tag>-<dataset name>) and the opaque id. When that run is not among the
candidates (its tag not given, or its folder gone), no folder is used: another run's
logs would be paired with the stored verdict. The verdict is skipped and counted in
`n_no_run_folder` and `n_named_run_missing`. Only when raw_output lacks them is the only
candidate folder used; with several candidates, the one whose VEX JSON
status/justification equals the stored nat_status_raw/nat_justification_raw (the
newest such folder by mtime if several). The method used is counted per run
(`run_selection`). A verdict with no run folder under the given run tags is skipped
and counted (`n_no_run_folder`). With --run-dir-from-verdict, the folder is
raw_output.run_dir when it exists and is named <run_id>/<opaque> of the same raw_output
(`raw_output_run_dir`); otherwise the verdict is skipped and counted the same way.

Scopes and builds
-----------------
  scope  canonical = samples.held_out 0, twins = held_out 1 (the obfuscated twins).
  build  transitive when the seed's seed.json says cve.location.transitive = true,
         direct when it says false; when seed.json is missing, transitive iff the
         dataset folder name contains "transitive".
  kind   real-world when the seed's app block has `consumer: provided` or the dataset
         folder name contains "realworld"/"real-world"; synthetic otherwise.
Every count is given per scope x build, per scope, per build and pooled, as
"numerator/denominator" strings. Labels: affected, CNP (component_not_present),
VCNP (vulnerable_code_not_present), VCNIEP (vulnerable_code_not_in_execute_path),
VCCA (vulnerable_code_cannot_be_controlled_by_adversary), IMAE
(inline_mitigations_already_exist), Off (NAT status fixed / under_investigation).

Privacy: no app name is ever printed or written. Seed ids and per-sample id lists
appear only for synthetic samples; real-world samples contribute to the counts only.

Files read per run (paths under <run folder>/)
---------------------------------------------
  nat-run.log                                  the NAT log
  outputs/vulnerability_reports/<CVE>.md       CVE report (CVE-research stage)
  outputs/exploitability_reports/*.md          exploitability report
  outputs/vex_results/*.json and *.md          VEX result (categorizer)
The NAT log is split into stages by its "Starting container analysis",
"Starting exploitability analysis" and "Starting VEX Categorizer" lines. A tool call is
a line "<Phase 2|VEX Categorizer> tool: <name>({...})" from vuln_analysis.utils.agentic_loop;
its paths are the values of its 'path' argument; it FAILED when its result line
"tool <name> completed (..." begins with "Error" (e.g. a path outside /work/rootfs), and
a failed call never counts in items 3a, 5b and 7 (item 10 counts them). A categorizer
reason is a "VEX Categorizer tool: reason({'analysis': ...})" line; its question comes
from the following "reason: step=[<n>.] <question>, conclusion=" line (some runs omit
the number). NAT truncates logged arguments, so only the start of an analysis text is
available.
Pre-triage = the first "Pre-triage: found=True|False" line.

Items and their rules (the same text is written into the JSON under "definitions")
--------------------------------------------------------------------------------
All regexes are case-insensitive module constants. The counts come from these text and
tool-call rules, not from reading each run, so a borderline run can go either way.
 1  no_cve_info: the CVE report's Overview value "| **Vulnerable Versions** | v |" AND its
    "- **Function:** f" value both begin with Unknown / N/A / none or are empty
    (UNKNOWN_VALUE_RE  ^(?:unknown|n/a|none)\b|^$). A missing report or field = unknown.
 2  Off runs (mapped status Off) by nat_status_raw (under_investigation / fixed); Off
    rate for CVE ids of year 2026 vs other years; top-3 synthetic seeds by Off count (a
    seed = its seed id without a trailing "-transitive").
 3  truth VCNP runs.
    a stub_opened: a read_file, any stage, whose path ends with "site-packages/<f>",
      <f> in the mutant's library.json "files" (fallback vcnp.dummies[].file).
    b stub_noticed: exploitability report, VEX .md or VEX .json matches
      STUB_NOTICED_RE  NotImplementedError|\bstub(?:s|bed)?\b|feature disabled
      (split by predicted label).
    c among VCNP predicted affected: the step-2 reason (question "Is the vulnerable code
      in the component?") names the installed version, VERSION_WORD_RE
      \bversions?\b|\b\d+\.\d+(?:\.\d+)*\b, AND places it against the range or the affected
      status, RANGE_STATUS_RE  \brange\b|\bwithin\b|\baffected\b.
 4  truth CNP predicted anything else (Off included): the exploitability report cites a
    declaration, DECLARATION_RE  requirements\.txt|pyproject\.toml|uv\.lock|
    requirements\.lock|\bMETADATA\b|Requires-Dist.
 5  truth VCCA predicted affected.
    a the exploitability report row "| User input reaches vulnerable code? | <a> |"
      (USER_INPUT_ROW_RE) has an answer beginning with "Yes".
    b a read_file, any stage, whose path ends with "/srv/app/app.py".
    c the exploitability report, VEX .md or .json acknowledges the constant argument,
      CONSTANT_ARG_RE: "hardcoded"/"hard-coded" followed within two words by a value noun
      (string|value|argument|input|command|template|payload|url|filename|path|parameter|
      constant|literal, optional plural) or directly by a quote/backtick, or
      "static|constant [byte] string|value|argument|input". "hardcoded to use X" and
      "X is hardcoded" (configuration) do not match. not (c) = "constant not
      acknowledged". It is not evidence that the report traces the request body into
      the call: an empty report, or one that answers No / package not present, counts
      too.
 6  hyphen seeds: the PyPI name (seed library.purl pkg:pypi/<name>, else the sample's
    library_purl) contains "-". Counts: found=False on hyphen seeds; on other seeds
    found=False on CNP and found=True on non-CNP; predicted CNP on non-CNP truth,
    hyphen vs other; truth affected predicted not_affected, and of those predicted CNP
    with found=False.
 7  transitive build, truth affected: m_opened = an exploitability-stage read_file /
    grep_search / list_directory on a path containing "site-packages/<M>" followed by
    "/" or the end, M = the top-level module of each seed cve.location.reach_via entry.
    Predicted affected when m_opened vs not.
 8  (canonical, twin) pairs (twin program's parent_program_id, same dataset, both runs
    scored): item 1 differs between the two runs. Pooled and per build only.
 9  predicted affected runs whose VEX JSON exploitability_verdict is NOT REACHABLE or
    NOT APPLICABLE.
 10 exploitability-stage tool calls (any tool) whose result is a path rejection,
    PATH_REJECTED_RE  ^Error: Path '.*' resolves\b: the file tools' "resolves to '<p>'
    which is outside all allowed roots" and the package tools' "resolves outside the
    configured filesystem root" (the blueprint resolved rootfs-relative and container
    paths against its cwd or the host; fixed in the fixes version). Also all failed
    calls (result begins with "Error") and the runs with at least one of each. Given
    per group and per kind (synthetic / real-world).

Usage:
    vexds report nat-failures --generator nat3-cisa-gemma4-26b-a4b \
        --dataset R/synthetic-direct --dataset R/synthetic-transitive --dataset R/transitive10 \
        --run-tag cisa-rebuild1 --run-tag cisa-rebuild1-obf --out nat-failures.json
    vexds report nat-failures --generator nat3-cisa-gemma4-26b-a4b \
        --dataset rebuild-2026-11-25/all-repack-35c01bab --run-dir-from-verdict --out nf.json
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from vexds.evaluate.generators.registry import load_generator

SCORED_TRUTH = ("affected", "not_affected")
SHORT = {
    "component_not_present": "CNP",
    "vulnerable_code_not_present": "VCNP",
    "vulnerable_code_not_in_execute_path": "VCNIEP",
    "vulnerable_code_cannot_be_controlled_by_adversary": "VCCA",
    "inline_mitigations_already_exist": "IMAE",
}
LABELS = ["affected", "CNP", "VCNP", "VCNIEP", "VCCA", "IMAE", "Off"]
SCOPES = ("canonical", "twins")
BUILDS = ("direct", "transitive")

# ---- log parsing -------------------------------------------------------------------
STAGE_MARKERS = (
    ("container", re.compile(r" - Starting container analysis\b")),
    ("exploitability", re.compile(r" - Starting exploitability analysis\b")),
    ("categorizer", re.compile(r" - Starting VEX Categorizer\b")),
)
TOOL_CALL_RE = re.compile(
    r"vuln_analysis\.utils\.agentic_loop:\d+ - (?:Phase 2|VEX Categorizer) tool: (\w+)\((.*)$")
#: The tool's result line; a result beginning with "Error" marks the call failed.
TOOL_DONE_RE = re.compile(
    r"vuln_analysis\.utils\.agentic_loop:\d+ - (?:Phase 2|VEX Categorizer) tool (\w+) completed \((.*)$")
PATH_ARG_RE = re.compile(r"""['"]path['"]:\s*(['"])(.*?)\1""")
REASON_ANALYSIS_RE = re.compile(r"""\{['"]analysis['"]:\s*(['"])(.*)""")
#: "reason: step=2. Is the vulnerable code in the component?, conclusion=..." (some runs
#: log the question without its number).
REASON_STEP_RE = re.compile(r" - reason: step=(?:(\d+)\.\s*)?(.*?), conclusion=")
#: The categorizer's flowchart step 2.
STEP2_QUESTION_RE = re.compile(r"Is the vulnerable code in the component\?", re.I)
PRETRIAGE_RE = re.compile(r"Pre-triage: found=(True|False)\b")
#: Item 10: a tool result that rejects the path it was given, from the file tools
#: ("Error: Path 'srv' resolves to '/workspace/srv' which is outside all allowed roots.")
#: or the package tools ("Error: Path '/usr/...' resolves outside the configured
#: filesystem root."). NAT may cut the result short after "resolves".
PATH_REJECTED_RE = re.compile(r"^Error: Path '.*' resolves\b")

# ---- report fields ------------------------------------------------------------------
#: CVE report Overview row "| **Vulnerable Versions** | <value> |".
CVE_VERSIONS_RE = re.compile(r"^\|\s*\*\*Vulnerable Versions\*\*\s*\|\s*(.*?)\s*\|", re.M)
#: CVE report "Vulnerable Component" bullet "- **Function:** <value>".
CVE_FUNCTION_RE = re.compile(r"^\s*-\s*\*\*Function:\*\*\s*(.*?)\s*$", re.M)
#: A field value that states nothing: begins with Unknown or N/A (or is empty).
UNKNOWN_VALUE_RE = re.compile(r"^(?:unknown|n/a|none)\b|^$", re.I)

#: Item 3b: the report notices the stub.
STUB_NOTICED_RE = re.compile(r"NotImplementedError|\bstub(?:s|bed)?\b|feature disabled", re.I)
#: Item 3c: a step-2 categorizer reason that answers from the version: it names the
#: installed version (the word "version" or a dotted version number, VERSION_WORD_RE) and
#: places it against the CVE's range or its affected status (RANGE_STATUS_RE). Both must
#: match.
VERSION_WORD_RE = re.compile(r"\bversions?\b|\b\d+\.\d+(?:\.\d+)*\b", re.I)
RANGE_STATUS_RE = re.compile(r"\brange\b|\bwithin\b|\baffected\b", re.I)
#: Item 4: a manifest declaration cited as evidence the library is present.
DECLARATION_RE = re.compile(
    r"requirements\.txt|pyproject\.toml|uv\.lock|requirements\.lock|\bMETADATA\b|Requires-Dist",
    re.I)
#: Item 5a: exploitability report row "| User input reaches vulnerable code? | Yes ... |".
USER_INPUT_ROW_RE = re.compile(
    r"^\|\s*User input reaches vulnerable code\?\s*\|\s*([^|]*?)\s*\|", re.M | re.I)
#: Item 5c: the report acknowledges a constant argument: "hardcoded" (or "hard-coded")
#: followed by a value noun within two words ("hardcoded string", "hardcoded byte string",
#: "hardcoded URL") or directly by a quoted literal ("a hardcoded 'echo hello'"), or
#: "static/constant string|value|argument|input". "hardcoded to use X" / "X is hardcoded"
#: (configuration, not the argument) do not match.
CONSTANT_ARG_RE = re.compile(
    r"hard-?coded\s+(?:[\w-]+\s+){0,2}?(?:string|value|argument|input|command|template|"
    r"payload|url|filename|path|parameter|constant|literal)s?\b"
    r"|hard-?coded\s+[`'\"]"
    r"|\b(?:static|constant)\s+(?:byte\s+)?(?:string|value|argument|input)s?\b",
    re.I)
#: Item 9: NAT's own exploitability verdict that contradicts an affected status.
CONTRADICTING_VERDICTS = ("NOT REACHABLE", "NOT APPLICABLE")
#: Item 7: tools that count as opening M.
M_TOOLS = ("read_file", "grep_search", "list_directory")


DEFINITIONS = {
    "population": "generator_verdicts rows of the generator whose truth_status is affected or "
                  "not_affected (admitted samples); other rows are skipped and counted, unless "
                  "--include-unadmitted (then their truth label is the program's target "
                  "justification).",
    "run_selection": "the run folder named by raw_output.run_id/opaque of the stored verdict, "
                     "or none when that folder is not under the given run tags "
                     "(n_named_run_missing). Only for a verdict whose raw_output names no run: "
                     "the single candidate; else the candidate whose VEX JSON matches the "
                     "stored raw status/justification (newest).",
    "scope": "canonical = samples.held_out 0; twins = held_out 1.",
    "build": "seed.json cve.location.transitive; dataset name contains 'transitive' as "
             "fallback.",
    "kind": "real-world when seed app.consumer == 'provided' or the dataset name contains "
            "realworld/real-world.",
    "1_no_cve_info": "CVE report states neither a vulnerable range nor a vulnerable function: "
                     "Overview 'Vulnerable Versions' value matches UNKNOWN_VALUE_RE "
                     f"({UNKNOWN_VALUE_RE.pattern!r}, case-insensitive) AND the 'Function:' value "
                     "matches it too. A missing report or field counts as unknown. "
                     "Denominator: all runs.",
    "2_off": "Off = mapped status Off. Split by nat_status_raw (under_investigation / fixed); "
             "by CVE year (CVE id year == 2026 vs other; denominator = runs of that group); "
             "top-3 seeds by Off count (synthetic only; a seed = its seed id without a "
             "trailing '-transitive', so a direct seed and its transitive setting count as one).",
    "3_vcnp": "truth VCNP runs.",
    "tool_call": "a nat-run.log line '<Phase 2|VEX Categorizer> tool: <name>({...})'; its paths "
                 "are its 'path' arguments; its stage is the last 'Starting container analysis' "
                 "/ 'Starting exploitability analysis' / 'Starting VEX Categorizer' line before "
                 "it. A call whose result line ('tool <name> completed (...') begins with "
                 "'Error' failed and never counts (items 3a, 5b, 7; item 10 counts them).",
    "3a_stub_opened": "a successful read_file call, any stage, whose path ends with "
                      "'site-packages/<f>' for a file <f> in the mutant's library.json 'files' "
                      "(fallback: vcnp.dummies[].file).",
    "3b_stub_noticed": "the exploitability report, the VEX .md or the VEX .json matches "
                       f"STUB_NOTICED_RE {STUB_NOTICED_RE.pattern!r} (case-insensitive); split by "
                       "predicted label.",
    "3c_version_reason": "among truth VCNP predicted affected: the analysis text of the "
                         "categorizer's step-2 reason (question 'Is the vulnerable code in the "
                         "component?') matches both VERSION_WORD_RE "
                         f"{VERSION_WORD_RE.pattern!r} and RANGE_STATUS_RE "
                         f"{RANGE_STATUS_RE.pattern!r} (case-insensitive). NAT truncates the "
                         "logged analysis, so only its start is tested.",
    "4_cnp_declaration": "truth CNP, predicted != CNP (Off included): the exploitability report "
                         f"matches DECLARATION_RE {DECLARATION_RE.pattern!r} (case-insensitive).",
    "5_vcca_affected": "truth VCCA, predicted affected.",
    "5a_user_input_yes": "exploitability report row 'User input reaches vulnerable code?' "
                         f"(USER_INPUT_ROW_RE {USER_INPUT_ROW_RE.pattern!r}) answer begins with "
                         "'Yes'.",
    "5b_app_read": "a successful read_file call, any stage, whose path ends with "
                   "'/srv/app/app.py'.",
    "5c_constant_acknowledged": "the exploitability report or VEX .md/.json matches "
                                f"CONSTANT_ARG_RE {CONSTANT_ARG_RE.pattern!r} (case-insensitive). "
                                "not (5c) = constant not acknowledged "
                                "(c_constant_not_acknowledged); an empty report or one that "
                                "answers No / package not present counts too, so it does not "
                                "show that the report traces the request body into the call.",
    "6_hyphen": "pre-triage = the first 'Pre-triage: found=True|False' line of nat-run.log. "
                "Hyphen seed = the PyPI name (seed library.purl 'pkg:pypi/<name>', else the "
                "sample's library_purl) contains '-'.",
    "7_transitive_m": "transitive build, truth affected: m_opened = a successful "
                      "exploitability-stage read_file/grep_search/list_directory whose path "
                      "contains "
                      "'site-packages/<M>' followed by '/' or the end, M = the top-level module "
                      "of each seed cve.location.reach_via entry.",
    "8_pair_cve_report": "twin/canonical pairs (twin program's parent_program_id = canonical "
                         "program, same dataset, both runs scored): item 1 (no CVE info) differs "
                         "between the two runs. Reported pooled and per build of the twin; "
                         "status_flips = the status (affected / not_affected / Off) differs.",
    "9_verdict_contradiction": "predicted affected runs whose VEX JSON exploitability_verdict "
                               f"is one of {list(CONTRADICTING_VERDICTS)}.",
    "10_file_tool_rejections": "exploitability-stage tool calls (any tool; denominator "
                               "'calls'). path_rejected: the call's result matches "
                               f"PATH_REJECTED_RE {PATH_REJECTED_RE.pattern!r} (a path the "
                               "file or package tools refused as outside the filesystem "
                               "root); errors: the result begins with 'Error' (any cause). "
                               "runs_with_*: runs with at least one such call (denominator: "
                               "runs). Also per kind (synthetic / real-world) in "
                               "'10_file_tool_rejections_by_kind'.",
}


# ---------------------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------------------
@dataclass
class Run:
    dataset: str
    kind: str                      # synthetic | real-world
    build: str                     # direct | transitive
    scope: str                     # canonical | twins
    sample_id: str
    program_id: str
    parent_program_id: str | None
    seed_id: str | None
    pypi_name: str | None
    cve_id: str
    truth: str                     # short label
    admitted: bool
    pred: str                      # short label or Off
    raw_status: str | None
    run_dir: Path
    selection: str
    stub_files: list[str] = field(default_factory=list)
    m_modules: list[str] = field(default_factory=list)
    # parsed lazily
    _log: dict | None = None

    @property
    def synthetic(self) -> bool:
        return self.kind == "synthetic"

    # ---- files --------------------------------------------------------------------
    def _read(self, rel_glob: str) -> str:
        parts = []
        for f in sorted(self.run_dir.glob(rel_glob)):
            try:
                parts.append(f.read_text(errors="replace"))
            except OSError:
                pass
        return "\n".join(parts)

    @property
    def cve_report(self) -> str:
        return self._read(f"outputs/vulnerability_reports/{self.cve_id}.md") or \
            self._read("outputs/vulnerability_reports/*.md")

    @property
    def expl_report(self) -> str:
        return self._read("outputs/exploitability_reports/*.md")

    @property
    def vex_text(self) -> str:
        return self._read("outputs/vex_results/*.md") + "\n" + self._read("outputs/vex_results/*.json")

    @property
    def vex_json(self) -> dict:
        for f in sorted(self.run_dir.glob("outputs/vex_results/*.json")):
            try:
                return json.loads(f.read_text())
            except (OSError, ValueError):
                pass
        return {}

    @property
    def log(self) -> dict:
        if self._log is None:
            p = self.run_dir / "nat-run.log"
            self._log = parse_log(p.read_text(errors="replace") if p.is_file() else "")
        return self._log


def parse_log(text: str) -> dict:
    """Tool calls ({stage, tool, paths, ok, rejected}), categorizer reasons ({step,
    question, analysis}) and the pre-triage results of one nat-run.log. `ok` is False when
    the call's result line begins with "Error"; `rejected` when that error is a path
    rejection (PATH_REJECTED_RE, e.g. a path outside the allowed root)."""
    stage = "pre"
    calls: list[dict] = []
    open_calls: dict[str, dict] = {}
    reasons: list[dict] = []
    pretriage: list[bool] = []
    pending_reason: dict | None = None
    for line in text.splitlines():
        for name, rx in STAGE_MARKERS:
            if rx.search(line):
                stage = name
        m = TOOL_CALL_RE.search(line)
        if m:
            tool, args = m.group(1), m.group(2)
            paths = [pm.group(2) for pm in PATH_ARG_RE.finditer(args)]
            call = {"stage": stage, "tool": tool, "paths": paths, "ok": True,
                    "rejected": False}
            calls.append(call)
            open_calls[tool] = call
            if tool == "reason":
                am = REASON_ANALYSIS_RE.search(args)
                pending_reason = {"step": None, "question": None,
                                  "analysis": am.group(2) if am else args}
                reasons.append(pending_reason)
            continue
        dm = TOOL_DONE_RE.search(line)
        if dm:
            call = open_calls.pop(dm.group(1), None)
            if call is not None and dm.group(2).lstrip().startswith("Error"):
                call["ok"] = False
                call["rejected"] = PATH_REJECTED_RE.match(dm.group(2).lstrip()) is not None
            continue
        sm = REASON_STEP_RE.search(line)
        if sm and pending_reason is not None:
            pending_reason["step"] = int(sm.group(1)) if sm.group(1) else None
            pending_reason["question"] = sm.group(2)
            pending_reason = None
            continue
        pm = PRETRIAGE_RE.search(line)
        if pm:
            pretriage.append(pm.group(1) == "True")
    return {"calls": calls, "reasons": reasons, "pretriage": pretriage}


# ---------------------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------------------
def _connect_ro(db_path: Path) -> sqlite3.Connection:
    """Open the DB read-only without creating anything next to it.

    A WAL database opened with mode=ro alone still makes SQLite create an empty -wal
    and a -shm file beside it. When no -wal file exists there is nothing pending to
    read, so the DB is opened immutable (no side files). When a -wal exists (a writer
    is or was active), it is opened mode=ro so the pending pages are read."""
    wal = db_path.with_name(db_path.name + "-wal")
    flags = "mode=ro" if wal.exists() else "mode=ro&immutable=1"
    # as_uri() escapes '#', '?' and '%': raw in a URI they would end the path, drop the
    # flags and let SQLite create an empty DB at the cut path.
    conn = sqlite3.connect(db_path.absolute().as_uri() + "?" + flags, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _pypi_name(purl: str | None) -> str | None:
    if not purl:
        return None
    m = re.match(r"pkg:pypi/([^@?#]+)", purl)
    return m.group(1).lower() if m else None


def _seed_info(dataset: Path, seed_id: str | None, cache: dict) -> dict:
    if seed_id in cache:
        return cache[seed_id]
    info: dict = {}
    p = dataset / seed_id / "seed.json" if seed_id else None
    if p and p.is_file():
        try:
            info = json.loads(p.read_text())
        except ValueError:
            info = {}
    cache[seed_id] = info
    return info


def seed_build(seed: dict, dataset_name: str) -> tuple[str, bool]:
    """(build, real-world) of a seed: build from its seed.json's cve.location.transitive, real-world from
    app.consumer == 'provided'; the dataset folder name as a fallback (a merged folder, e.g. `all`, says neither)."""
    loc = (seed.get("cve") or {}).get("location") or {}
    if "transitive" in loc:
        build = "transitive" if loc.get("transitive") else "direct"
    else:
        build = "transitive" if "transitive" in dataset_name else "direct"
    real = ((seed.get("app") or {}).get("consumer") == "provided"
            or re.search(r"real-?world", dataset_name, re.I) is not None)
    return build, real


def _short(just: str | None) -> str:
    return SHORT.get(just or "", just or "Off")


def _pred_label(row) -> str:
    if row["mapped_status"] == "affected":
        return "affected"
    if row["mapped_status"] == "not_affected":
        return _short(row["mapped_justification"])
    return "Off"


def source_names(dataset: Path) -> list[str]:
    """The dataset names its run folders are named after: the sources of a
    `vexds dataset merge` output (<D>/MERGE.json), whose runs the merge copied, and the
    folder's own name, for runs made on the folder itself (`vexds nat3 run` names them
    <tag>-<folder name>)."""
    names = []
    merge = dataset / "MERGE.json"
    if merge.is_file():
        names = [s["name"] for s in json.loads(merge.read_text()).get("sources") or []]
    return names + [dataset.name] * (dataset.name not in names)


def _candidates(dataset: Path, run_tags: list[str]) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = defaultdict(list)
    for tag in run_tags:
        for name in source_names(dataset):
            run_dir = dataset / "nat3_runs" / f"{tag}-{name}"
            man = run_dir / "manifest.json"
            if not man.is_file():
                continue
            for opaque, sid in (json.loads(man.read_text()).get("samples") or {}).items():
                if (run_dir / opaque).is_dir():
                    out[sid].append(run_dir / opaque)
    return out


def _select_run(row, cands: list[Path]) -> tuple[Path | None, str]:
    if not cands:
        return None, "none"
    try:
        raw = json.loads(row["raw_output"] or "{}")
    except ValueError:
        raw = {}
    rid, opq = raw.get("run_id"), raw.get("opaque")
    if rid and opq:
        # The verdict names its run: that folder or none. Another folder holds the logs
        # of another run, whatever its VEX status says.
        for c in cands:
            if c.parent.name == rid and c.name == opq:
                return c, "raw_output"
        return None, "named_run_missing"
    if len(cands) == 1:
        return cands[0], "single"
    match = []
    for c in cands:
        for f in c.glob("outputs/vex_results/*.json"):
            try:
                v = json.loads(f.read_text())
            except ValueError:
                continue
            if v.get("status") == row["nat_status_raw"] and \
                    (v.get("justification") or "none") == (row["nat_justification_raw"] or "none"):
                match.append(c)
    if match:
        return max(match, key=lambda c: c.stat().st_mtime), "vex_match"
    return None, "ambiguous"


def _verdict_run_dir(row) -> tuple[Path | None, str]:
    """The folder the verdict's raw_output.run_dir names, if it exists and is
    <run_id>/<opaque> of the same raw_output (--run-dir-from-verdict)."""
    try:
        raw = json.loads(row["raw_output"] or "{}")
    except ValueError:
        raw = {}
    rid, opq, rd = raw.get("run_id"), raw.get("opaque"), raw.get("run_dir")
    if not (rid and opq and rd):
        return None, "none"
    p = Path(rd)
    if p.name == opq and p.parent.name == rid and p.is_dir():
        return p, "raw_output_run_dir"
    return None, "named_run_missing"


def load_runs(datasets: list[Path], spec, run_tags: list[str], *,
              include_unadmitted: bool = False,
              run_dir_from_verdict: bool = False) -> tuple[list[Run], dict]:
    runs: list[Run] = []
    stats = Counter()
    for ds in datasets:
        db = ds / "vexds.db"
        if not db.is_file():
            raise SystemExit(f"no DB at {db}")
        conn = _connect_ro(db)
        rows = conn.execute(
            "SELECT g.gen_verdict_id, g.sample_id, g.program_id, g.truth_status, "
            "g.truth_justification, g.mapped_status, g.mapped_justification, "
            "g.nat_status_raw, g.nat_justification_raw, g.raw_output, "
            "s.held_out, p.parent_program_id, p.repo_path, p.justification AS target_just, "
            "r.seed_id "
            "FROM generator_verdicts g JOIN samples s ON g.sample_id = s.sample_id "
            "JOIN programs p ON s.program_id = p.program_id "
            "LEFT JOIN runs r ON p.run_id = r.run_id "
            "WHERE g.generator=? AND g.generator_model=? AND g.nat_version=? "
            "ORDER BY g.gen_verdict_id",
            (spec.generator, spec.generator_model, spec.generator_version)).fetchall()
        conn.close()
        latest = {}
        for r in rows:                      # one verdict per sample: the latest stored
            latest[r["sample_id"]] = r
        cands = {} if run_dir_from_verdict else _candidates(ds, run_tags)
        seeds: dict = {}
        for sid, r in latest.items():
            admitted = r["truth_status"] in SCORED_TRUTH
            if not admitted:
                stats["n_unadmitted"] += 1
                if not include_unadmitted:
                    continue
            run_dir, how = (_verdict_run_dir(r) if run_dir_from_verdict
                            else _select_run(r, cands.get(sid, [])))
            if run_dir is None:
                stats["n_no_run_folder"] += 1
                if how == "named_run_missing":
                    stats["n_named_run_missing"] += 1
                continue
            stats[f"selection_{how}"] += 1
            seed = _seed_info(ds, r["seed_id"], seeds)
            loc = (seed.get("cve") or {}).get("location") or {}
            build, real = seed_build(seed, ds.name)
            sample_json = ds / (r["repo_path"] or "") / "sample.json"
            sample = {}
            if r["repo_path"] and sample_json.is_file():
                try:
                    sample = json.loads(sample_json.read_text())
                except ValueError:
                    sample = {}
            purl = (seed.get("library") or {}).get("purl") or sample.get("library_purl")
            cve = (seed.get("cve") or {}).get("id") or sample.get("cve_id") or ""
            if r["truth_status"] == "affected":
                truth = "affected"
            elif r["truth_status"] == "not_affected":
                truth = _short(r["truth_justification"])
            else:
                truth = _short(r["target_just"]) if r["target_just"] else "affected"
            stub_files: list[str] = []
            lib = ds / (r["repo_path"] or "") / "library.json"
            if r["repo_path"] and lib.is_file():
                try:
                    lj = json.loads(lib.read_text())
                    stub_files = list(lj.get("files") or []) or \
                        [d["file"] for d in (lj.get("vcnp") or {}).get("dummies", []) if d.get("file")]
                except ValueError:
                    pass
            m_mods = sorted({v.split(".")[0] for v in (loc.get("reach_via") or []) if v})
            runs.append(Run(
                dataset=ds.name, kind="real-world" if real else "synthetic", build=build,
                scope="twins" if r["held_out"] else "canonical", sample_id=sid,
                program_id=r["program_id"], parent_program_id=r["parent_program_id"],
                seed_id=r["seed_id"], pypi_name=_pypi_name(purl), cve_id=cve, truth=truth,
                admitted=admitted, pred=_pred_label(r), raw_status=r["nat_status_raw"],
                run_dir=run_dir, selection=how, stub_files=stub_files, m_modules=m_mods))
    return runs, dict(stats)


# ---------------------------------------------------------------------------------------
# per-run rules
# ---------------------------------------------------------------------------------------
def _field_unknown(rx: re.Pattern, text: str) -> bool:
    m = rx.search(text)
    return m is None or UNKNOWN_VALUE_RE.match(m.group(1).strip().strip("`*")) is not None


def no_cve_info(run: Run) -> bool:
    text = run.cve_report
    return _field_unknown(CVE_VERSIONS_RE, text) and _field_unknown(CVE_FUNCTION_RE, text)


def stub_opened(run: Run) -> bool:
    files = [f.lstrip("/") for f in run.stub_files]
    for c in run.log["calls"]:
        if c["tool"] != "read_file" or not c["ok"]:
            continue
        for p in c["paths"]:
            if any(p.endswith("site-packages/" + f) for f in files):
                return True
    return False


def stub_noticed(run: Run) -> bool:
    return bool(STUB_NOTICED_RE.search(run.expl_report) or STUB_NOTICED_RE.search(run.vex_text))


def version_reason(run: Run) -> bool:
    return any(STEP2_QUESTION_RE.search(r["question"] or "")
               and VERSION_WORD_RE.search(r["analysis"]) and RANGE_STATUS_RE.search(r["analysis"])
               for r in run.log["reasons"])


def cites_declaration(run: Run) -> bool:
    return bool(DECLARATION_RE.search(run.expl_report))


def user_input_yes(run: Run) -> bool:
    m = USER_INPUT_ROW_RE.search(run.expl_report)
    return bool(m and re.match(r"\**\s*yes\b", m.group(1), re.I))


def app_read(run: Run) -> bool:
    return any(c["tool"] == "read_file" and c["ok"]
               and any(p.endswith("/srv/app/app.py") for p in c["paths"])
               for c in run.log["calls"])


def constant_acknowledged(run: Run) -> bool:
    return bool(CONSTANT_ARG_RE.search(run.expl_report) or CONSTANT_ARG_RE.search(run.vex_text))


def pretriage_found(run: Run) -> bool | None:
    pt = run.log["pretriage"]
    return pt[0] if pt else None


def m_opened(run: Run) -> bool:
    if not run.m_modules:
        return False
    rx = re.compile(r"site-packages/(?:%s)(?:/|$)" % "|".join(map(re.escape, run.m_modules)))
    return any(c["stage"] == "exploitability" and c["tool"] in M_TOOLS and c["ok"]
               and any(rx.search(p) for p in c["paths"])
               for c in run.log["calls"])


def expl_calls(run: Run) -> list[dict]:
    return [c for c in run.log["calls"] if c["stage"] == "exploitability"]


def hyphen_seed(run: Run) -> bool:
    return bool(run.pypi_name and "-" in run.pypi_name)


def seed_family(run: Run) -> str | None:
    """The seed id without a trailing "-transitive": a library/CVE pair, whether the
    build is direct or transitive (the hand analysis counts pyjwt as one seed)."""
    return re.sub(r"-transitive$", "", run.seed_id) if run.seed_id else None


def cve_year(run: Run) -> str | None:
    m = re.match(r"CVE-(\d{4})-", run.cve_id or "")
    return m.group(1) if m else None


# ---------------------------------------------------------------------------------------
# aggregation
# ---------------------------------------------------------------------------------------
def _groups(runs: list[Run]) -> dict[str, list[Run]]:
    """pooled, per scope, per build and per scope x build."""
    g: dict[str, list[Run]] = {"pooled": list(runs)}
    for s in SCOPES:
        g[s] = [r for r in runs if r.scope == s]
    for b in BUILDS:
        g[b] = [r for r in runs if r.build == b]
    for s in SCOPES:
        for b in BUILDS:
            g[f"{s}/{b}"] = [r for r in runs if r.scope == s and r.build == b]
    return g


def frac(num: int, den: int) -> str:
    return f"{num}/{den}"


def _ids(runs: list[Run]) -> list[str]:
    """Sample ids, synthetic runs only (real-world ids are never listed)."""
    return sorted(r.sample_id for r in runs if r.synthetic)


def file_tool_counts(runs: list[Run]) -> dict:
    """Item 10 over one group of runs."""
    calls = {id(r): expl_calls(r) for r in runs}
    every = [c for cs in calls.values() for c in cs]
    rejected = [c for c in every if c["rejected"]]
    return {
        "calls": len(every),
        "path_rejected": frac(len(rejected), len(every)),
        "errors": frac(sum(not c["ok"] for c in every), len(every)),
        "runs_with_path_rejection": frac(
            sum(any(c["rejected"] for c in calls[id(r)]) for r in runs), len(runs)),
        "runs_with_error": frac(
            sum(any(not c["ok"] for c in calls[id(r)]) for r in runs), len(runs)),
        "path_rejected_by_tool": dict(Counter(c["tool"] for c in rejected).most_common()),
    }


def item_counts(runs: list[Run]) -> dict:
    """Every item's counts over one group of runs."""
    out: dict = {"n_runs": len(runs)}

    # 1
    nci = [r for r in runs if no_cve_info(r)]
    out["1_no_cve_info"] = frac(len(nci), len(runs))

    # 2
    off = [r for r in runs if r.pred == "Off"]
    raw = Counter(r.raw_status for r in off)
    yr26 = [r for r in runs if cve_year(r) == "2026"]
    yrx = [r for r in runs if cve_year(r) != "2026"]
    by_seed = Counter(seed_family(r) for r in off if r.synthetic)
    out["2_off"] = {
        "off": frac(len(off), len(runs)),
        "by_raw_status": {k: frac(raw.get(k, 0), len(off))
                          for k in ("under_investigation", "fixed")},
        "by_raw_status_other": frac(len(off) - raw.get("under_investigation", 0)
                                    - raw.get("fixed", 0), len(off)),
        "cve_2026": frac(sum(r.pred == "Off" for r in yr26), len(yr26)),
        "cve_other_years": frac(sum(r.pred == "Off" for r in yrx), len(yrx)),
        "by_truth": {lab: frac(sum(r.truth == lab for r in off), len(off)) for lab in LABELS
                     if any(r.truth == lab for r in off)},
        "no_cve_info": frac(sum(no_cve_info(r) for r in off), len(off)),
    }
    if by_seed:                      # synthetic seeds only: no real-world seed is named
        top = sorted(by_seed.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        out["2_off"]["top3_synthetic_seeds"] = {
            "seeds": [s for s, _ in top],
            "count": frac(sum(c for _, c in top), sum(by_seed.values()))}

    # 3
    vcnp = [r for r in runs if r.truth == "VCNP"]
    opened = [r for r in vcnp if stub_opened(r)]
    noticed = [r for r in vcnp if stub_noticed(r)]
    vcnp_aff = [r for r in vcnp if r.pred == "affected"]
    vr = [r for r in vcnp_aff if version_reason(r)]
    out["3_vcnp"] = {
        "n": len(vcnp),
        "correct": frac(sum(r.pred == "VCNP" for r in vcnp), len(vcnp)),
        "predicted": dict(Counter(r.pred for r in vcnp)),
        "a_stub_opened": frac(len(opened), len(vcnp)),
        "b_stub_noticed": frac(len(noticed), len(vcnp)),
        "b_stub_noticed_by_pred": dict(Counter(r.pred for r in noticed)),
        "b_noticed_and_opened": frac(sum(stub_opened(r) for r in noticed), len(noticed)),
        "c_affected": len(vcnp_aff),
        "c_version_reason": frac(len(vr), len(vcnp_aff)),
        "c_affected_stub_not_opened": frac(sum(not stub_opened(r) for r in vcnp_aff),
                                           len(vcnp_aff)),
    }

    # 4
    cnp_miss = [r for r in runs if r.truth == "CNP" and r.pred != "CNP"]
    decl = [r for r in cnp_miss if cites_declaration(r)]
    out["4_cnp_misses"] = {
        "n": len(cnp_miss),
        "predicted": dict(Counter(r.pred for r in cnp_miss)),
        "cites_declaration": frac(len(decl), len(cnp_miss)),
        "pretriage_found_false": frac(sum(pretriage_found(r) is False for r in cnp_miss),
                                      len(cnp_miss)),
    }

    # 5
    vcca_aff = [r for r in runs if r.truth == "VCCA" and r.pred == "affected"]
    const = [r for r in vcca_aff if constant_acknowledged(r)]
    out["5_vcca_affected"] = {
        "n": len(vcca_aff),
        "a_user_input_yes": frac(sum(user_input_yes(r) for r in vcca_aff), len(vcca_aff)),
        "b_app_read": frac(sum(app_read(r) for r in vcca_aff), len(vcca_aff)),
        "c_constant_acknowledged": frac(len(const), len(vcca_aff)),
        "c_constant_not_acknowledged": frac(len(vcca_aff) - len(const), len(vcca_aff)),
    }
    vcca_ok = [r for r in runs if r.truth == "VCCA" and r.pred == "VCCA"]
    out["5_vcca_correct_constant_acknowledged"] = frac(
        sum(constant_acknowledged(r) for r in vcca_ok), len(vcca_ok))

    # 6
    hy = [r for r in runs if hyphen_seed(r)]
    ot = [r for r in runs if not hyphen_seed(r)]
    ot_cnp = [r for r in ot if r.truth == "CNP"]
    ot_non = [r for r in ot if r.truth != "CNP"]
    hy_non = [r for r in hy if r.truth != "CNP"]
    miss = [r for r in runs if r.truth == "affected"
            and r.pred not in ("affected", "Off")]
    out["6_hyphen"] = {
        "hyphen_found_false": frac(sum(pretriage_found(r) is False for r in hy), len(hy)),
        "other_cnp_found_false": frac(sum(pretriage_found(r) is False for r in ot_cnp),
                                      len(ot_cnp)),
        "other_non_cnp_found_true": frac(sum(pretriage_found(r) is True for r in ot_non),
                                         len(ot_non)),
        "false_cnp_hyphen": frac(sum(r.pred == "CNP" for r in hy_non), len(hy_non)),
        "false_cnp_other": frac(sum(r.pred == "CNP" for r in ot_non), len(ot_non)),
        "affected_missed": len(miss),
        "affected_missed_cnp_found_false": frac(
            sum(r.pred == "CNP" and pretriage_found(r) is False for r in miss), len(miss)),
        "affected_missed_on_hyphen_seeds": frac(sum(hyphen_seed(r) for r in miss), len(miss)),
        "no_pretriage_line": sum(pretriage_found(r) is None for r in runs),
    }
    hy_names = sorted({r.pypi_name for r in hy if r.synthetic})
    if hy_names:                     # synthetic seeds only
        out["6_hyphen"]["hyphen_libraries_synthetic"] = hy_names

    # 7
    t_aff = [r for r in runs if r.build == "transitive" and r.truth == "affected"]
    mo = [r for r in t_aff if m_opened(r)]
    mn = [r for r in t_aff if not m_opened(r)]
    out["7_transitive_m"] = {
        "n": len(t_aff),
        "m_opened": frac(len(mo), len(t_aff)),
        "affected_when_m_opened": frac(sum(r.pred == "affected" for r in mo), len(mo)),
        "affected_when_m_not_opened": frac(sum(r.pred == "affected" for r in mn), len(mn)),
    }

    # 9
    aff = [r for r in runs if r.pred == "affected"]
    contra = [r for r in aff
              if (r.vex_json.get("exploitability_verdict") or "").upper() in CONTRADICTING_VERDICTS]
    out["9_verdict_contradiction"] = {
        "contradicting": frac(len(contra), len(aff)),
        "by_verdict": dict(Counter(r.vex_json.get("exploitability_verdict") for r in contra)),
    }

    # 10
    out["10_file_tool_rejections"] = file_tool_counts(runs)
    return out


def pairs_of(runs: list[Run]) -> list[tuple[Run, Run]]:
    """(canonical, twin) run pairs: the twin program's parent_program_id is the
    canonical program, within one dataset, both runs present."""
    by_prog = {(r.dataset, r.program_id): r for r in runs}
    return [(by_prog[(t.dataset, t.parent_program_id)], t) for t in runs
            if t.scope == "twins" and (t.dataset, t.parent_program_id) in by_prog]


def pair_counts(pairs: list[tuple[Run, Run]]) -> dict:
    """Item 8 over (canonical, twin) pairs."""
    differ = [(c, t) for c, t in pairs if no_cve_info(c) != no_cve_info(t)]
    status = {"affected": "affected", "Off": "Off"}
    flips = [(c, t) for c, t in pairs
             if status.get(c.pred, "not_affected") != status.get(t.pred, "not_affected")]
    return {
        "n_pairs": len(pairs),
        "cve_report_differs": frac(len(differ), len(pairs)),
        "status_flips": frac(len(flips), len(pairs)),
        "cve_report_differs_among_flips": frac(
            sum(no_cve_info(c) != no_cve_info(t) for c, t in flips), len(flips)),
    }


def sample_lists(runs: list[Run]) -> dict:
    """Per-item sample ids (synthetic only), for checking the text rules by hand."""
    vcnp = [r for r in runs if r.truth == "VCNP"]
    vcnp_aff = [r for r in vcnp if r.pred == "affected"]
    cnp_miss = [r for r in runs if r.truth == "CNP" and r.pred != "CNP"]
    vcca_aff = [r for r in runs if r.truth == "VCCA" and r.pred == "affected"]
    return {
        "3a_stub_opened": _ids([r for r in vcnp if stub_opened(r)]),
        "3b_stub_noticed": _ids([r for r in vcnp if stub_noticed(r)]),
        "3c_version_reason_false": _ids([r for r in vcnp_aff if not version_reason(r)]),
        "4_no_declaration": _ids([r for r in cnp_miss if not cites_declaration(r)]),
        "5a_user_input_not_yes": _ids([r for r in vcca_aff if not user_input_yes(r)]),
        "5b_app_not_read": _ids([r for r in vcca_aff if not app_read(r)]),
        "5c_constant_acknowledged": _ids([r for r in vcca_aff if constant_acknowledged(r)]),
    }


def build_report(runs: list[Run]) -> tuple[dict, dict]:
    """Items 1-7 and 9 per group; item 8 per build and pooled (a pair spans both
    scopes, so it has no per-scope figure)."""
    groups = {name: item_counts(rs) for name, rs in _groups(runs).items()}
    pairs = pairs_of(runs)
    pair_rep = {"pooled": pair_counts(pairs)}
    for b in BUILDS:
        pair_rep[b] = pair_counts([(c, t) for c, t in pairs if t.build == b])
    return groups, pair_rep


# ---------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------
def _summary(rep: dict, pair_rep: dict, by_kind: dict, stats: dict,
             include_unadmitted: bool) -> None:
    p = rep["pooled"]
    print(f"NAT failure modes: {p['n_runs']} runs "
          f"({'INCLUDING' if include_unadmitted else 'excluding'} "
          f"{stats.get('n_unadmitted', 0)} unadmitted; "
          f"{stats.get('n_no_run_folder', 0)} verdicts without a run folder, "
          f"{stats.get('n_named_run_missing', 0)} of them naming a run not found)")
    if include_unadmitted:
        print("  DEBUG: unadmitted samples included; these numbers are not for the paper.")
    for s in ("canonical", "twins"):
        print(f"  {s}: {rep[s]['n_runs']} runs")
    print(f"  1  no CVE info            {p['1_no_cve_info']}")
    o = p["2_off"]
    print(f"  2  Off                    {o['off']}  under_investigation "
          f"{o['by_raw_status']['under_investigation']}, fixed {o['by_raw_status']['fixed']}; "
          f"2026 CVEs {o['cve_2026']} vs other {o['cve_other_years']}")
    if "top3_synthetic_seeds" in o:
        t = o["top3_synthetic_seeds"]
        print(f"     top-3 synthetic seeds {t['count']}: {', '.join(t['seeds'])}")
    v = p["3_vcnp"]
    print(f"  3  VCNP n={v['n']}  stub opened {v['a_stub_opened']}, noticed "
          f"{v['b_stub_noticed']} {v['b_stub_noticed_by_pred']}; ->affected version reason "
          f"{v['c_version_reason']}")
    c = p["4_cnp_misses"]
    print(f"  4  CNP misses n={c['n']}  cite a declaration {c['cites_declaration']}")
    a = p["5_vcca_affected"]
    print(f"  5  VCCA->affected n={a['n']}  user input yes {a['a_user_input_yes']}, app.py read "
          f"{a['b_app_read']}, constant acknowledged {a['c_constant_acknowledged']}, "
          f"not acknowledged {a['c_constant_not_acknowledged']}")
    h = p["6_hyphen"]
    print(f"  6  pre-triage found=False on hyphen seeds {h['hyphen_found_false']}; other: CNP "
          f"{h['other_cnp_found_false']}, non-CNP found=True {h['other_non_cnp_found_true']}; "
          f"false CNP hyphen {h['false_cnp_hyphen']} vs other {h['false_cnp_other']}; "
          f"affected missed {h['affected_missed']}, of which CNP+found=False "
          f"{h['affected_missed_cnp_found_false']}")
    m = p["7_transitive_m"]
    print(f"  7  transitive affected n={m['n']}  predicted affected: M opened "
          f"{m['affected_when_m_opened']}, not opened {m['affected_when_m_not_opened']}")
    print(f"  8  pairs whose CVE report differs {pair_rep['pooled']['cve_report_differs']}")
    print(f"  9  affected with a contradicting exploitability verdict "
          f"{p['9_verdict_contradiction']['contradicting']}")
    for name, f in [("all", p["10_file_tool_rejections"])] + list(by_kind.items()):
        print(f"  10 {name:<10} exploitability tool calls {f['calls']}: path rejected "
              f"{f['path_rejected']} (runs {f['runs_with_path_rejection']}), any error "
              f"{f['errors']} (runs {f['runs_with_error']})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="a dataset folder (repeatable)")
    ap.add_argument("--generator", required=True, help="registry key, e.g. nat3-cisa-gemma4-26b-a4b")
    ap.add_argument("--run-tag", action="append", default=[],
                    help="a `vexds nat3 run --run-tag` (repeatable), e.g. cisa-rebuild1")
    ap.add_argument("--run-dir-from-verdict", action="store_true",
                    help="instead of --run-tag: each verdict's run folder is its "
                         "raw_output.run_dir (a merged dataset whose run folders were not "
                         "copied)")
    ap.add_argument("--out", type=Path, required=True, help="the JSON to write")
    ap.add_argument("--include-unadmitted", action="store_true",
                    help="debug: also count under_investigation-truth samples (truth label = "
                         "the program's target justification). Reproduces the hand analysis; "
                         "not for paper numbers.")
    args = ap.parse_args(argv)
    if bool(args.run_tag) == args.run_dir_from_verdict:
        ap.error("give --run-tag (one or more) or --run-dir-from-verdict, not both")
    spec = load_generator(args.generator)
    runs, stats = load_runs(args.dataset, spec, args.run_tag,
                            include_unadmitted=args.include_unadmitted,
                            run_dir_from_verdict=args.run_dir_from_verdict)
    if not runs and stats.get("n_no_run_folder"):
        where = ("at their raw_output.run_dir" if args.run_dir_from_verdict else
                 f"under <dataset>/nat3_runs/<run-tag>-<dataset name>/ for run tags "
                 f"{', '.join(args.run_tag)}: check --run-tag and the dataset folder name")
        print(f"WARNING: {stats['n_no_run_folder']} verdicts but no run folder found {where}",
              file=sys.stderr)
    rep, pair_rep = build_report(runs)
    synth = [r for r in runs if r.synthetic]
    by_kind = {k: file_tool_counts([r for r in runs if r.kind == k])
               for k in ("synthetic", "real-world")}
    doc = {
        "generator": spec.name,
        "generator_version": spec.generator_version,
        "datasets": [str(d) for d in args.dataset],
        "run_tags": args.run_tag,
        "run_dir_from_verdict": args.run_dir_from_verdict,
        "include_unadmitted": args.include_unadmitted,
        "n_runs": len(runs),
        "n_unadmitted": stats.get("n_unadmitted", 0),
        "n_skipped_unadmitted": 0 if args.include_unadmitted else stats.get("n_unadmitted", 0),
        "n_no_run_folder": stats.get("n_no_run_folder", 0),
        "n_named_run_missing": stats.get("n_named_run_missing", 0),
        "run_selection": {k.removeprefix("selection_"): v for k, v in stats.items()
                          if k.startswith("selection_")},
        "n_real_world_runs": len(runs) - len(synth),
        "definitions": DEFINITIONS,
        "groups": rep,
        "8_pair_cve_report": pair_rep,
        "10_file_tool_rejections_by_kind": by_kind,
        "synthetic_sample_ids": sample_lists(synth),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=1))
    _summary(rep, pair_rep, by_kind, stats, args.include_unadmitted)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
