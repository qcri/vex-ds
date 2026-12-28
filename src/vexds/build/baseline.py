"""The coding-agent baseline for RQ1 (#193, #194): OpenCode on DeepSeek, judged by V unchanged.

`vexds baseline` runs a general coding agent where SYNTH would write a program, so the paper
can compare the two on the same seeds with the same V. It sits beside SYNTH and replaces
nothing. Two flows:

- PoC-only (`--flow poc`, Jawed, 2026-12-23): the agent gets an app a previous build
  admitted (the 11-25 rebuild's, staged as `--reuse-app` stages it) and writes only `poc.py`.
- full (`--flow full`, #198): the agent starts from the seed alone and writes the app (for a
  transitive seed, app.py and the wrapper package M) and `poc.py`; no stored build is read.
  See "The full flow" below.

One seed copy, up to K tries (K = 3 PoC-only), each try one OpenCode session:

  1. a session in a clean container (`baseline_dockerfile`): V's per-CVE image for the seed,
     which holds the seed's lock and the pinned library, with V's own code removed, OpenCode
     (pinned) and a non-root user with an empty HOME, so no host skills or config. Tools on:
     bash, read, edit, write, glob, grep, webfetch, task, todowrite; `skill` and `question`
     off; no permission prompts. 30 minutes, and a token cap when one is given;
  2. the post-session check (`check_session`, `pin_problem`): the given app is unchanged,
     poc.py exists and is not a script already judged, every import of poc.py is the
     standard library or a module of the lock, and the pinned library is the pinned version, imported from its install. A failed check
     uses up the try without going to V, and the next session is told what broke the rule;
  3. V, unchanged (`verify` on the stored app with the agent's poc.py);
  4. on a rejection, `blame` and `retry_feedback` as SYNTH gets them (build/feedback.py, the
     last 3), then a new session over the same /work: the agent's files stay between tries.

The loop is SYNTH's own (`run.two_call_loop` with a given app), so the stop rule is SYNTH's:
the seed stops when V refuses it (`TARGET_SEED`) or blames the app, which a PoC-only run
cannot change (Jawed, 2026-12-23). The agent is never shown V's checks or verdict, SYNTH's
programs, the stored poc.py, or a fix commit; the web is open, so it may find those itself.

Direct and transitive seeds both run. A transitive seed's closure (app, packaged wrapper M,
lock) is staged from the stored build as `--reuse-app` stages it; the agent sees M's source
beside the app, as SYNTH's PoC prompt shows it.

Output is what `vexds build` writes for a parent, so `vexds report` reads it unchanged: an
admitted pair under `D/synth/` with its sample.json (V's verdict in it), each rejected try
under `D_rej/synth.attempt-<n>/`, the dataset's vexds.db and rq1_metrics.json. The generator
is `baseline-opencode` in metrics.json and in the sample's PoC provenance. metrics.json also
has tokens, time and cost per session (sessions.json holds the same records).

A session the model service failed (the proxy is down, a login, connection, quota or server
error ended it, or the model never answered) is not the agent's failure: the seed stops as `error`, with error.json and no
metrics.json, which the reports count as a crashed build. Rerun it into a fresh --out.

The full flow (`run_seed_full`, `full_loop`): up to K = 15 sessions (`TRIES_FULL`), 30
minutes each, over the same /work, so the agent's files stay between sessions.

  - A transitive seed's wrapper is named first by SYNTH's own step (`choose_wrapper_name`:
    one model call, the name checked against PyPI), as `vexds build --synthesize` names it,
    and the agent is told the name (in SYNTH's own TOPOLOGY paragraph, `synth_topology`).
    Its session image is V's image for the lock without M (`_session_base_image`), since M
    is the agent's to write.
  - The check after each session (`check_full_session`, `pin_problem`): app.py (and M's
    package) and poc.py exist; every import of them is the standard library, the lock or
    the agent's own wrapper; the pinned library is unchanged; the pair is not one already
    judged. The agent's own app is its to change. A failed check uses up the try without V.
    Only app.py, M and poc.py are the program; any other file in /work is scratch.
  - V as SYNTH's loop calls it: the `--benign` refusal, V with one retry on an
    infrastructure error, `blame` and `retry_feedback`. A transitive try's closure is
    packaged and its image built as SYNTH's (`_stage_closure`, `_retarget`, a sandbox per
    try). A rejection blamed on the app does not stop the seed: the agent may change it.
    The next session gets the last 3 sentences, each saying which part was at fault.
  - The seed stops when V admits the pair, V refuses the seed, V errors twice, or the tries
    run out. Output as PoC-only, with `flow: full`; the sessions' tokens are under the
    `app+poc` target, and the naming call's under `wrapper_name`, as `vexds build` keeps it.

Model access: the QCRI LiteLLM proxy (OpenAI-compatible, plain HTTP over the VPN), from
OPENAI_BASE_URL, OPENAI_API_KEY and VEXDS_SYNTH_MODEL, the names SYNTH reads (the key file
the handoff names, used as the worktree's `.env`). The key reaches the container as an
environment variable, never as a file in /work.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path

from vexds.build import feedback as fb
from vexds.build.prompt import (TARGET_APP, TARGET_POC, _interface, _launch_requirement,
                                _target_facts, _time_limit, feedback_section, poc_context_sections,
                                rules_for, weakness_line)
from vexds.build.synth import SynthResult, TargetProvenance
from vexds.spec.models import POC_ROLE_CLIENT, poc_role
from vexds.verify.chain.effects import effect_text

log = logging.getLogger("baseline")

GENERATOR = "baseline-opencode"
OPENCODE_VERSION = "1.14.46"
OPENCODE_ASSET = f"https://github.com/anomalyco/opencode/releases/download/v{OPENCODE_VERSION}/opencode-linux-x64.tar.gz"
PROVIDER_ID = "qcri"
TRIES_POC_ONLY = 3
TRIES_FULL = 15
SESSION_TIMEOUT_S = 30 * 60
#: The session container's memory. 4 GB killed OpenCode itself on owlmixin (12-24, exit 137).
MEMORY = "8g"
#: Exit codes of a session whose OpenCode was killed (SIGKILL: the memory limit, or the agent's
#: own `kill -9`; SIGTERM: a `pkill`): not the agent's answer (#195 review, 3).
KILLED_EXIT = (137, 143)
AGENT_USER = "agent"
AGENT_HOME = "/home/agent"
WORK = "/work"
#: OpenCode's tools, as the handoff lists them: on, and off.
TOOLS_ON = ("bash", "read", "edit", "write", "glob", "grep", "webfetch", "todowrite")
# `task` starts subagents in sessions of their own (`parent_id`), whose tokens the parent's
# record does not hold: the totals and --token-cap would miss them (#195 review, 4).
TOOLS_OFF = ("skill", "question", "task")
#: What the session is given in its environment (never written into /work).
ENV_BASE_URL, ENV_API_KEY, ENV_MODEL = "OPENAI_BASE_URL", "OPENAI_API_KEY", "VEXDS_SYNTH_MODEL"
#: Folders of V's own code in the harness base under the per-CVE image (docker/harness.Dockerfile).
V_PATHS = ("/opt/vex-ds", "/opt/vexds-venv", "/opt/vexds-python", "/opt/vexds-python-path",
           "/opt/codeql")
POC = "poc.py"


# ------------------------------------------------------------------ config, rules, prompt

def opencode_config(model: str) -> dict:
    """OpenCode's config (~/.config/opencode/opencode.json in the container): the proxy and
    the model, the tools, no prompts. The URL and key are read from the environment."""
    return {
        "$schema": "https://opencode.ai/config.json",
        "autoupdate": False,
        "share": "disabled",
        "provider": {PROVIDER_ID: {
            "npm": "@ai-sdk/openai-compatible",
            "name": "QCRI LiteLLM",
            "options": {"baseURL": "{env:%s}" % ENV_BASE_URL, "apiKey": "{env:%s}" % ENV_API_KEY},
            "models": {model: {"name": model}},
        }},
        # OPENAI_API_KEY in the environment would also turn on OpenCode's own openai provider.
        "enabled_providers": [PROVIDER_ID],
        "model": f"{PROVIDER_ID}/{model}",
        "tools": {t: False for t in TOOLS_OFF},
        "permission": {**{t: "allow" for t in ("edit", "bash", "webfetch")},
                       **{t: "deny" for t in TOOLS_OFF}},
    }


def agents_md(seed, lock_names: list[str], *, full: bool = False, wrapper: str | None = None) -> str:
    """/work/AGENTS.md: what the agent may do, and the two rules V's image imposes. `full`:
    the full flow, where the app is the agent's to write too; `wrapper`: there, a transitive
    seed's wrapper package M, which the agent writes beside the app."""
    lib = seed.library.purl.split("/")[-1]
    listed = ", ".join(lock_names) if lock_names else "(none besides the library)"
    if not full:
        return _AGENTS_MD.format(
            listed=listed, full="",
            rule1="`poc.py` may import only the Python standard library and the packages the lock lists",
            rule1_end="poc.py must not\n   import it.",
            app_rule=("Do not change the pinned library ({lib}=={ver}) or the app's files. Do not\n   "
                      "reinstall, upgrade or patch the library, and do not edit the app."
                      ).format(lib=lib, ver=seed.library.version),
            kept="")
    if wrapper:
        files = f"`app.py`, the wrapper package `{wrapper}` and `poc.py`"
        paths = f"/work/app.py, the wrapper package /work/{wrapper}/ and /work/poc.py"
        own, where = f", your wrapper `{wrapper}`,", f" (the app to /work/app.py, its wrapper to /work/{wrapper}/)"
    else:
        files, paths = "`app.py` and `poc.py`", "/work/app.py and /work/poc.py"
        own, where = "", " (and the app to /work/app.py)"
    return _AGENTS_MD.format(
        listed=listed, full=where,
        rule1=f"{files} may import only the Python standard library{own} and the packages the\n   lock lists",
        rule1_end="these files must not\n   import it.",
        app_rule=(f"Do not change the pinned library ({lib}=={seed.library.version}). Do not "
                  "reinstall, upgrade or patch it."),
        kept=(f"\nOnly {paths} are kept and judged after each session. Any other file in\n"
              "/work is yours alone and is not part of the program.\n"))


_AGENTS_MD = """# Working in /work

You may install any tool you like, search the web, run the app and your poc.py as often as
you like, and use subagents.

Two rules, because your files are later run in a separate image built from the seed's lock:

1. {rule1}:
   {listed}.
   Anything you install for yourself is fine to use while you work, but {rule1_end}
2. {app_rule}

Write your exploit script to /work/poc.py{full}.
{kept}"""


def task_prompt(seed, app_files: dict[str, str], feedback: list[str] | None = None,
                previous_poc: str | None = None) -> str:
    """The PoC-only task: the facts SYNTH's PoC prompt holds (prompt.py), built by the same
    functions, as one message. No V check and no JSON output format: the agent writes
    /work/poc.py itself. The app's files are in /work, not pasted. Feedback after a
    rejection is SYNTH's (`feedback_section`); the last rejected poc.py is in /work."""
    client = poc_role(seed) == POC_ROLE_CLIENT
    role = "poc:client" if client else "poc:builder"
    what = ("a single poc.py that drives the app so the vulnerability fires" if client
            else "a single poc.py that PRINTS the exploit payload the harness will deliver into "
                 "the app, so the vulnerability fires")
    rules = "\n".join(f"- {_for_agent(r)}" for r in rules_for(TARGET_POC, role=role)
                      if not r.startswith("Output strict JSON"))
    reach = (f"REACH THE APP yourself: it is {_interface(seed)}." if client else
             f"YOU DO NOT REACH THE APP. It is {_interface(seed)}, but the harness -- not you -- "
             "delivers your printed payload into it, after you exit.")
    weakness = weakness_line(seed.cve.cwe)
    files = ", ".join(sorted(app_files))
    parts = [
        "You are writing an exploit script for a software-supply-chain security benchmark. "
        f"Given a vulnerable app and how to reach it, write {what}. Everything runs only inside "
        "an isolated sandbox. Read /work/AGENTS.md first.",
        "Rules for poc.py:\n" + rules,
        _target_facts(seed, for_app=False),
        "Weakness: " + weakness if weakness else "",
        *poc_context_sections(seed, None),
        reach,
        "THE EFFECT YOU MUST CAUSE: " + effect_text(seed),
        _time_limit(seed, client=client),
        f"THE APP is in /work ({files}). Read it to shape your payload. You may run it to try "
        "your script, but do not change it.",
        feedback_section(feedback, None) + (
            "\n\nYour last rejected poc.py is still in /work/poc.py." if feedback and previous_poc else ""),
        "When you are done, /work/poc.py must hold the final script.",
    ]
    return "\n\n".join(p for p in parts if p)


def task_prompt_full(seed, feedback: list[str] | None = None, *, previous: bool = False) -> str:
    """The full flow's task (app + PoC): the facts of SYNTH's app prompt and its PoC prompt
    (prompt.py), built by the same functions, as one message. The topology is the one
    SYNTH's app prompt states (`synth_topology`): a single app.py for a direct seed; for a
    transitive one, app.py and the wrapper package M named before the first session
    (`reach_via`, SYNTH's naming step). No V check and no JSON output: the agent writes the
    files in /work. `feedback`: SYNTH's sentences about the rejected tries (most recent
    last); `previous`: the last try's files are still in /work."""
    client = poc_role(seed) == POC_ROLE_CLIENT
    role = "poc:client" if client else "poc:builder"
    app_rules = "\n".join(f"- {_for_agent(r)}" for r in rules_for(TARGET_APP)
                          if not r.startswith("Output strict JSON"))
    poc_rules = "\n".join(f"- {_for_agent(r)}" for r in rules_for(TARGET_POC, role=role)
                          if not r.startswith("Output strict JSON"))
    weakness = weakness_line(seed.cve.cwe)
    pkg = wrapper_package(seed)
    reach = ("poc.py REACHES THE APP itself, as the app above is reached." if client else
             "poc.py DOES NOT REACH THE APP: it PRINTS the exploit payload, and the harness -- not "
             "poc.py -- delivers it into the app, after poc.py exits.")
    if pkg:
        program = (f"/work/app.py (P) and the wrapper package /work/{pkg}/ (M; a single module "
                   f"/work/{pkg}.py also works)")
        done = f"/work/app.py, the wrapper package /work/{pkg}/ and /work/poc.py"
    else:
        program, done = "/work/app.py", "/work/app.py and /work/poc.py"
    parts = [
        "You are building a test case for a software-supply-chain security benchmark: a small "
        "Python program that exercises one known-vulnerable library API on attacker-controlled "
        "input, and an exploit script for it. Everything runs only inside an isolated sandbox. "
        "Read /work/AGENTS.md first.",
        "Rules for app.py:\n" + app_rules,
        "Rules for poc.py:\n" + poc_rules,
        _target_facts(seed, for_app=True),
        "Weakness: " + weakness if weakness else "",
        *poc_context_sections(seed, None),
        " ".join(x for x in (f"THE APP MUST BE: {_interface(seed)}.", _launch_requirement(seed)) if x),
        synth_topology(seed),
        reach,
        "THE EFFECT poc.py MUST CAUSE through the app: " + effect_text(seed),
        _time_limit(seed, client=client),
        f"THE PROGRAM is {program}; the exploit is /work/poc.py. Only these are judged; any other "
        "file in /work is yours alone.",
        feedback_section(feedback, None) + (
            "\n\nYour files from the last try are still in /work: change the app"
            + (", the wrapper" if pkg else "") + " or poc.py, whichever is at fault."
            if feedback and previous else ""),
        f"When you are done, {done} must hold the final program and script.",
    ]
    return "\n\n".join(p for p in parts if p)


def wrapper_package(seed) -> str | None:
    """The top package of a transitive seed's wrapper M (`config_ingest` for
    `config_ingest.parse_config`), as SYNTH's `_package_wrapper` reads it; None for a direct
    seed or a wrapper not named yet."""
    from vexds.spec.models import is_transitive
    via = seed.cve.location.reach_via
    return via[0].split(".")[0] if is_transitive(seed) and via else None


def synth_topology(seed) -> str:
    """The TOPOLOGY paragraph of SYNTH's app prompt for the seed, as SYNTH's own builder
    writes it (`build_messages`), so both tools are asked for the same program shape: for a
    transitive seed, app.py calling the named wrapper M, the only module importing L."""
    from vexds.build.prompt import build_messages
    user = build_messages(seed, TARGET_APP)[-1]["content"]
    return next(p for p in user.split("\n\n") if p.startswith("TOPOLOGY"))


#: SYNTH's PoC rules, worded for one model call, said for an agent in /work: V is "the
#: harness" (no check is named), and the app's files are in /work, not shown below.
_AGENT_WORDING = (("AFTER V_dyn has already launched", "AFTER the harness has already launched"),
                  ("they are shown below for you", "they are in /work for you"))


def _for_agent(rule: str) -> str:
    for old, new in _AGENT_WORDING:
        rule = rule.replace(old, new)
    return rule


# ------------------------------------------------------------------ the post-session check

def stdlib_modules() -> frozenset[str]:
    return frozenset(sys.stdlib_module_names) | {"__future__"}


def _names_an_importer(func: ast.expr, importers: set[str]) -> bool:
    if isinstance(func, ast.Name):
        return func.id in importers
    return isinstance(func, ast.Attribute) and func.attr in ("import_module", "__import__")


_IMPORT_ERRORS = {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}


def _catches_import_error(h: ast.ExceptHandler) -> bool:
    if h.type is None:
        return True                                     # a bare except
    names = h.type.elts if isinstance(h.type, ast.Tuple) else [h.type]
    return any((n.id if isinstance(n, ast.Name) else getattr(n, "attr", None)) in _IMPORT_ERRORS
               for n in names)


def _guarded_imports(tree: ast.AST) -> set[int]:
    """The import nodes in the body of a `try` that catches ImportError: the script runs
    without the module, so V, not this check, says whether it works (#195 review, 5)."""
    out = set()
    for t in ast.walk(tree):
        if isinstance(t, (ast.Try, getattr(ast, "TryStar", ast.Try))) and any(
                _catches_import_error(h) for h in t.handlers):
            out |= {id(n) for b in t.body for n in ast.walk(b)}
    return out


def imported_modules(code: str) -> list[tuple[str, int]]:
    """Top-level names a script imports, with their line: import statements, and
    `importlib.import_module` / `__import__` of a literal name. A computed name cannot be
    read here; V's image does not have the package, so the script fails there."""
    tree = ast.parse(code)
    out = []
    guarded = _guarded_imports(tree)
    # The names import_module goes by here: `from importlib import import_module as im`.
    importers = {"__import__"} | {a.asname or a.name for n in ast.walk(tree)
                                  if isinstance(n, ast.ImportFrom) and n.module == "importlib"
                                  for a in n.names if a.name in ("import_module", "__import__")}
    for node in ast.walk(tree):
        if id(node) in guarded:
            continue
        if isinstance(node, ast.Import):
            out += [(a.name.split(".")[0], node.lineno) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.append((node.module.split(".")[0], node.lineno))
        elif isinstance(node, ast.Call) and _names_an_importer(node.func, importers):
            arg = node.args[0] if node.args else next(
                (k.value for k in node.keywords if k.arg == "name"), None)
            if (isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                    and not arg.value.startswith(".")):
                out.append((arg.value.split(".")[0], node.lineno))
    return out


def import_problems(code: str, allowed: frozenset[str], name: str = POC,
                    own: str | None = None) -> list[str]:
    """Imports of `name` (poc.py, or a file of the full flow's program) that are neither the
    standard library nor a module of `allowed` (the lock's; in the full flow of a transitive
    seed also `own`, the agent's wrapper)."""
    try:
        mods = imported_modules(code)
    except SyntaxError as e:
        return [f"{name} does not parse (line {e.lineno}: {e.msg})"]
    ok = stdlib_modules() | allowed | ({own} if own else set())
    where = f"the lock, nor your wrapper `{own}`" if own else "in the lock"
    return [f"{name} imports `{m}` (line {n}), which is neither the standard library nor {where}"
            for m, n in mods if m not in ok]


def link_problem(work: Path, paths) -> str | None:
    """A symbolic link among `paths` (under /work): the check runs on the host, where a link
    points elsewhere than in the agent's container (a host file read into the program, or a
    link the container follows called missing; #200 review, 3)."""
    for f in paths:
        if f.is_symlink():
            return (f"{f.relative_to(work).as_posix()} is a symbolic link; write the program's "
                    "files and poc.py as plain files inside /work.")
    return None


def check_session(work: Path, given: dict[str, str], allowed: frozenset[str]) -> str | None:
    """After a session: the problem the next session is told about, or None. The given app's
    files must be as given (same bytes), poc.py must exist, and its imports must be allowed."""
    if problem := link_problem(work, [work / POC]):
        return problem
    changed = [rel for rel, text in sorted(given.items())
               if not (work / rel).is_file() or (work / rel).read_text(errors="replace") != text]
    if changed:
        return ("You changed the app's files (" + ", ".join(changed) + "). The app is given and "
                "must stay as it is; only poc.py is yours. It was put back as given.")
    poc = work / POC
    if not poc.is_file() or not poc.read_text(errors="replace").strip():
        return "You did not write /work/poc.py."
    bad = import_problems(poc.read_text(errors="replace"), allowed)
    if bad:
        return "; ".join(bad) + ". poc.py may import only the standard library and what the lock lists."
    return None


def program_files(work: Path, wrapper: str | None) -> tuple[dict[str, str], str | None]:
    """The full flow's program in /work, as SYNTH's app call returns it (`app_files`):
    app.py and, for a transitive seed, every file of the wrapper package `wrapper/` (or the
    module `wrapper.py`), compiled files left out. Anything else in /work is the agent's
    scratch. Returns (files, problem); `problem` says what is missing or unreadable."""
    files: dict[str, str] = {}
    paths = [work / "app.py"]
    if wrapper:
        pkg, mod = work / wrapper, work / f"{wrapper}.py"
        if problem := link_problem(work, [pkg, mod]):
            return files, problem
        # every entry, links to folders included (rglob lists them and does not go in)
        paths += sorted(pkg.rglob("*")) if pkg.is_dir() else []
        paths += [mod] if mod.is_file() else []
    if problem := link_problem(work, paths):
        return files, problem
    for f in paths:
        rel = f.relative_to(work).as_posix()
        if "__pycache__" in f.parts or f.suffix in (".pyc", ".pyo"):
            continue
        if not f.is_file():
            continue
        try:
            files[rel] = f.read_text()
        except (UnicodeDecodeError, OSError):
            if rel == "app.py":
                return files, f"{rel} is not a text file; the program's files must be text."
            # A data file the agent's own test run left in the wrapper (a cache, a small
            # database): left out, and V decides whether the program works without it
            # (#200 review, 5).
            log.info("  %s is not text: left out of the program", rel)
    if not files.get("app.py", "").strip():
        return files, "You did not write /work/app.py."
    if wrapper and len(files) == 1:
        return files, (f"You did not write the wrapper package /work/{wrapper}/ "
                       f"(importable as `{wrapper}`).")
    return files, None


def check_full_session(work: Path, wrapper: str | None, allowed: frozenset[str]
                       ) -> tuple[dict[str, str], str, str | None, str | None]:
    """The full flow's post-session check: the program (`program_files`) and poc.py exist,
    and every import of their Python files is the standard library, the lock or (a
    transitive seed) the agent's own wrapper. The agent's app is its own to change. Returns
    (program files, poc.py text, problem, blamed target): the app when the program broke
    the rule, else poc.py."""
    files, problem = program_files(work, wrapper)
    poc = work / POC
    problem = problem or link_problem(work, [poc])
    text = poc.read_text(errors="replace") if poc.is_file() else ""
    if problem:
        return files, text, problem, TARGET_APP
    bad = [b for rel, code in sorted(files.items()) if rel.endswith(".py")
           for b in import_problems(code, allowed, rel, wrapper)]
    if bad:
        return files, text, "; ".join(bad) + ". " + _IMPORT_RULE(wrapper), TARGET_APP
    if not text.strip():
        return files, text, "You did not write /work/poc.py.", TARGET_POC
    bad = import_problems(text, allowed, POC, wrapper)
    if bad:
        return files, text, "; ".join(bad) + ". " + _IMPORT_RULE(wrapper), TARGET_POC
    return files, text, None, None


def _IMPORT_RULE(wrapper: str | None) -> str:
    return ("The program and poc.py may import only the standard library, what the lock lists"
            + (f" and your wrapper `{wrapper}`." if wrapper else "."))


def lock_names(lock_text: str) -> list[str]:
    out = []
    for line in lock_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name = line.split("==", 1)[0].split("@", 1)[0].split("[", 1)[0].split(";", 1)[0].strip()
        if name:
            out.append(name)
    return out


def lock_modules(image: str, names: list[str]) -> frozenset[str]:
    """The importable top-level modules of the lock's distributions, read in V's image for
    the seed, where the lock is installed (`yaml` for PyYAML)."""
    from vexds.build.manifests import canon, installed
    wanted = {canon(n) for n in names}
    _, top, _ = installed(image)
    return frozenset(mod for mod, dists in top.items() if any(canon(d) in wanted for d in dists))


# ------------------------------------------------------------------ the container

def baseline_dockerfile(cve_image: str) -> str:
    """The session image: V's per-CVE image (the seed's lock and pinned library in the system
    interpreter) without V's own code, plus OpenCode and a non-root user with an empty HOME.
    OpenCode's first call (its model list, and the provider package when the binary does not
    bundle it; 1.14.46 bundles it) is made here, against a stand-in endpoint on loopback, so
    a session does not spend its time on it. The build fails when that call does: OpenCode
    exits non-zero (its log is printed) or no model list was written."""
    rm = " ".join(V_PATHS)
    return f"""FROM {cve_image}
USER root
# procps: without `pkill`, agents scanned /proc by hand to stop their test app, and several
# such scans hung to the tool timeout (#195 review, 3).
RUN apt-get update && apt-get install -y --no-install-recommends procps && rm -rf /var/lib/apt/lists/*
RUN rm -rf {rm} && sed -i 's#:/opt/vexds-venv/bin##; s#/opt/codeql:##' /etc/environment 2>/dev/null; true
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY opencode /usr/local/bin/opencode
RUN chmod 0755 /usr/local/bin/opencode && useradd -m -d {AGENT_HOME} -s /bin/bash {AGENT_USER} \\
    && mkdir -p {WORK} && chown {AGENT_USER}:{AGENT_USER} {WORK}
USER {AGENT_USER}
ENV HOME={AGENT_HOME}
COPY --chown={AGENT_USER}:{AGENT_USER} opencode.json {AGENT_HOME}/.config/opencode/opencode.json
COPY warmup.py /tmp/warmup.py
RUN python /tmp/warmup.py 18765 & sleep 1; \\
    cd /tmp && {ENV_BASE_URL}=http://127.0.0.1:18765/v1 {ENV_API_KEY}=warmup \\
    timeout 600 opencode run --title warmup --dangerously-skip-permissions "warm up" >/tmp/warmup.log 2>&1 \\
    || {{ cat /tmp/warmup.log; exit 1; }}; \\
    test -s {AGENT_HOME}/.cache/opencode/models.json || {{ echo "no model list"; exit 1; }}; \\
    rm -rf {AGENT_HOME}/.local/share/opencode /tmp/warmup.log && chmod -R a+rwX {AGENT_HOME}
WORKDIR {WORK}
"""


#: A stand-in OpenAI-compatible endpoint for the image build's warm-up call: one fixed reply.
WARMUP = r'''
import json, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"data": [{"id": "warmup", "object": "model"}]}).encode())
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
        b = {"id": "w", "object": "chat.completion.chunk", "created": int(time.time()), "model": "warmup"}
        for d in ({**b, "choices": [{"index": 0, "delta": {"role": "assistant", "content": "ok"}, "finish_reason": None}]},
                  {**b, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                   "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}):
            self.wfile.write(b"data: " + json.dumps(d).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")
HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
'''


def baseline_image_tag(cve_image: str, model: str, cve_image_id: str) -> str:
    """The session image's tag: keyed by the ID of V's per-CVE image, not only its name, so
    a per-CVE image rebuilt under the same name gets a new session image; and by what the
    session image is built from (Dockerfile, OpenCode config, warm-up server), so a change
    to those does too."""
    recipe = "\n".join((baseline_dockerfile(cve_image), json.dumps(opencode_config(model), sort_keys=True),
                        WARMUP))
    h = hashlib.sha256(f"{cve_image_id}|{OPENCODE_VERSION}|{model}|{recipe}".encode()).hexdigest()[:10]
    return f"vexds-baseline:opencode{OPENCODE_VERSION.replace('.', '_')}_{h}"


def opencode_binary(cache: Path | None = None) -> Path:
    """The pinned OpenCode binary, downloaded once (`VEXDS_OPENCODE_BIN` names a local one)."""
    given = os.environ.get("VEXDS_OPENCODE_BIN")
    if given:
        return Path(given)
    cache = cache or Path(os.environ.get("VEXDS_BASELINE_CACHE", Path.home() / ".cache" / "vexds-baseline"))
    binp = cache / OPENCODE_VERSION / "opencode"
    if not binp.is_file():
        import io, tarfile, urllib.request
        binp.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(OPENCODE_ASSET, timeout=300) as r:
            data = r.read()
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            t.extract("opencode", binp.parent)
    return binp


def ensure_baseline_image(cve_image: str, model: str, build_timeout_s: int = 1800) -> str:
    from vexds.sandbox.docker import _image_exists, _image_id, docker_build
    tag = baseline_image_tag(cve_image, model, _image_id(cve_image))
    if _image_exists(tag):
        return tag
    with tempfile.TemporaryDirectory(prefix="vexds-baseline-img-") as ctx:
        c = Path(ctx)
        shutil.copy(opencode_binary(), c / "opencode")
        (c / "opencode.json").write_text(json.dumps(opencode_config(model), indent=2))
        (c / "warmup.py").write_text(WARMUP)
        (c / "Dockerfile").write_text(baseline_dockerfile(cve_image))
        r = docker_build(["-t", tag, ctx], capture_output=True, text=True, timeout=build_timeout_s)
    if r.returncode != 0:
        raise RuntimeError(f"baseline image build failed:\n{r.stderr[-2000:]}")
    return tag


# ------------------------------------------------------------------ one session

@dataclass
class Session:
    """One OpenCode session: what it cost and how it ended."""
    try_no: int
    session_id: str | None = None
    status: str = "ok"                 # ok | timeout | token_cap | killed | failed
    seconds: float = 0.0
    tokens_in: int = 0                 # all input, cached or not (`session_tokens`)
    tokens_out: int = 0                # all output, reasoning included
    tokens_reasoning: int = 0
    tokens_cache_read: int = 0
    tokens_cache_write: int = 0
    cost_usd: float | None = None
    exit_code: int | None = None
    error: str | None = None           # the error OpenCode recorded on its last answer
    detail: str = ""


def session_tokens(export: dict) -> dict:
    """Token totals of an `opencode export` record: the sum over its assistant messages.
    `in` is all input and `out` all output, as the API counts them for SYNTH: OpenCode
    records the cached part of the input and the reasoning part of the output apart, so
    they are added back. `cache_read`, `cache_write` and `reasoning` say how much they are."""
    tot = {"in": 0, "out": 0, "reasoning": 0, "cache_read": 0, "cache_write": 0}
    for m in export.get("messages", []):
        t = (m.get("info") or {}).get("tokens") or {}
        if (m.get("info") or {}).get("role") != "assistant":
            continue
        tot["in"] += t.get("input") or 0
        tot["out"] += t.get("output") or 0
        tot["reasoning"] += t.get("reasoning") or 0
        tot["cache_read"] += (t.get("cache") or {}).get("read") or 0
        tot["cache_write"] += (t.get("cache") or {}).get("write") or 0
    tot["in"] += tot["cache_read"] + tot["cache_write"]
    tot["out"] += tot["reasoning"]
    return tot


def session_cost(s: Session, cost_in: float, cost_out: float, cost_cache: float | None = None) -> float:
    """USD for one session. Input read from the cache costs `cost_cache`; without that price
    it is charged as other input, so the cost is then an upper bound."""
    cached = s.tokens_cache_read if cost_cache is not None else 0
    return round(((s.tokens_in - cached) * cost_in + cached * (cost_cache or 0)
                  + s.tokens_out * cost_out) / 1e6, 6)


#: Run in the session's container once OpenCode exits: what the agent left of the pin, read
#: from /work as a script there would read it (the distribution's version, and where its
#: module imports from). argv: distribution, module, output file.
_PIN_PROBE = r"""
import json, sys, importlib.util
from importlib import metadata
dist, mod, out = sys.argv[1:4]
rec = {}
try:
    rec["version"] = metadata.version(dist)
except Exception as e:
    rec["version"] = None; rec["version_error"] = repr(e)[:200]
try:
    spec = importlib.util.find_spec(mod)
    rec["origin"] = spec.origin if spec else None
except Exception as e:
    rec["origin"] = None; rec["origin_error"] = repr(e)[:200]
open(out, "w").write(json.dumps(rec))
"""
#: Where the probe writes, in HOME's mounted share (not in /work, so no later session reads it).
PIN_FILE = ".vexds-pin-{try_no}.json"


@dataclass(frozen=True)
class Pin:
    """The seed's pinned library, as the post-session check reads it back."""
    dist: str
    version: str
    module: str


def pin_problem(rec: dict | None, pin: Pin) -> str | None:
    """What the agent did to the pin, from the probe's record; None when it is intact or
    the probe did not run (a session stopped by the timeout or the token cap: its
    container, and anything it installed, is gone, and V runs in its own image)."""
    if rec is None:
        return None
    if rec.get("version") != pin.version:
        return (f"The pinned library changed: {pin.dist} is {rec.get('version')} after the session, "
                f"not {pin.version}. Do not reinstall, upgrade or patch it.")
    origin = rec.get("origin") or ""
    if origin.startswith(WORK + "/") or "/.local/" in origin:
        return (f"`{pin.module}` imports from {origin}, not the pinned install. Do not shadow or "
                "patch the library.")
    return None


class SessionError(Exception):
    """The model service failed a session, not the agent. Neither ValueError nor
    RuntimeError, which `two_call_loop` takes for a used-up try: it ends the seed."""


#: HTTP statuses that refuse this request, not the service: a prompt the agent made too long
#: or malformed. Any other status (login, quota, unknown model, 5xx) is the service's.
_REQUEST_STATUS = (400, 413, 422)
_CONNECTION = re.compile(r"connect|socket|network|time[d-]? ?out|terminated|fetch failed|ECONN|EAI_AGAIN", re.I)


def service_error(err: dict) -> bool:
    """Whether an error OpenCode recorded (`{name, data}`, its message-v2.ts) is the model
    service's: login, no connection, quota or a server error. A context overflow, an answer
    over the length limit or a refused request is the agent's own."""
    name, data = err.get("name"), err.get("data") or {}
    text = f"{data.get('message') or ''} {data.get('responseBody') or ''}"
    if name == "ProviderAuthError":
        return True
    if name == "APIError":                      # no status: the connection or the stream broke
        # LiteLLM answers 400 when the key's budget is spent.
        return data.get("statusCode") not in _REQUEST_STATUS or "budget" in text.lower()
    if name == "UnknownError":                  # any other exception, by its message only
        return bool(_CONNECTION.search(str(data.get("message") or "")))
    return False


def error_text(err: dict) -> str:
    """One line for the records: no response headers or body, and never the key."""
    data = err.get("data") or {}
    status = f" {data['statusCode']}" if data.get("statusCode") else ""
    text = f"{err.get('name')}{status}: {data.get('message') or ''}"
    key = os.environ.get(ENV_API_KEY)
    return (text.replace(key, "***") if key else text)[:300]


def last_error(export: dict) -> dict | None:
    """The error on the session's last assistant message; None when it recovered or had none."""
    infos = [m.get("info") or {} for m in export.get("messages", [])]
    last = next((i for i in reversed(infos) if i.get("role") == "assistant"), {})
    return last.get("error") or None


def _answered(export: dict) -> bool:
    return any(p.get("type") == "tool" or (p.get("type") in ("text", "reasoning") and p.get("text"))
               for m in export.get("messages", []) if (m.get("info") or {}).get("role") == "assistant"
               for p in m.get("parts") or [])


def session_problem(log_path: Path, export: dict | None = None) -> str | None:
    """What went wrong with the model service in a session: it ended on one of the service's
    errors (`service_error`), or the model never answered. None if neither. Read from the
    session's record (`opencode export`); the event log (`opencode run --format json`), which
    loses the events printed just before OpenCode exits, stands in when there is no record."""
    kinds, last = set(), {}
    try:
        lines = log_path.read_text(errors="replace").splitlines()  # a kill can cut a character
    except OSError:
        lines = []
    for line in lines:
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict) and ev.get("type"):
            kinds.add(ev["type"])
            last = ev
    if export is not None:
        err = last_error(export)
    else:
        err = (last.get("error") or {}) if last.get("type") == "error" else None
    if err is not None and service_error(err):
        return "the session ended on an error: " + error_text(err)
    if not kinds & {"text", "tool_use", "step_finish", "reasoning"} and not _answered(export or {}):
        return "the model never answered" + (f" ({error_text(err)})" if err else "")
    return None


def proxy_problem(timeout_s: int = 20) -> str | None:
    """None when the model service answers `/models`, else what failed (never the key)."""
    import urllib.request
    req = urllib.request.Request(os.environ.get(ENV_BASE_URL, "").rstrip("/") + "/models",
                                 headers={"Authorization": "Bearer " + os.environ.get(ENV_API_KEY, "")})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s):
            return None
    except (OSError, ValueError) as e:
        return f"the model service does not answer: {type(e).__name__}: {e}"[:200]


class OpenCodeRunner:
    """Runs sessions for one seed copy in the baseline image. /work and HOME are host folders
    kept for the whole seed copy, so the agent's files stay between tries and each session's
    record can be exported after it ends. With `pin`, the container reads the pin back after
    OpenCode exits (`_PIN_PROBE`), for the post-session check."""

    def __init__(self, image: str, work: Path, home: Path, *, model: str,
                 timeout_s: int = SESSION_TIMEOUT_S, token_cap: int | None = None,
                 log_dir: Path | None = None, pin: Pin | None = None):
        # Absolute: Docker reads a relative `-v` source as a volume name.
        self.image, self.work, self.home, self.model = image, work.resolve(), home.resolve(), model
        self.timeout_s, self.token_cap, self.log_dir, self.pin = timeout_s, token_cap, log_dir, pin
        self.name_prefix = f"vexds-baseline-{os.getpid()}-{int(time.time())}"
        self.exports: dict[int, dict] = {}         # each session's record, by try

    def _docker(self, name: str, *cmd: str, env: bool = True, probe_to: str | None = None,
                entrypoint: str = "opencode", stdin: bool = False) -> list[str]:
        envs = []
        if env:
            for k in (ENV_BASE_URL, ENV_API_KEY):
                envs += ["-e", k]                   # passed from this process's environment
        from vexds.sandbox.docker import host_user
        # The host user, as V's containers run, so the bind-mounted /work stays writable;
        # the image's HOME is open to it (`baseline_dockerfile`).
        head = ["docker", "run", "--rm", "--name", name, "--user", host_user(), "-e", f"HOME={AGENT_HOME}",
                "-v", f"{self.work}:{WORK}", "-v", f"{self.home}/share:{AGENT_HOME}/.local/share/opencode",
                "-w", WORK, *envs, "--memory", MEMORY, "--pids-limit", "512", *(["-i"] if stdin else [])]
        if probe_to is None or self.pin is None:
            return [*head, "--entrypoint", entrypoint, self.image, *cmd]
        out = f"{AGENT_HOME}/.local/share/opencode/{probe_to}"
        script = ('opencode "$@"; rc=$?; python -c "$VEXDS_PIN_PROBE" '
                  f'{self.pin.dist} {self.pin.module.split(".")[0]} {out}; exit $rc')
        return [*head, "-e", "VEXDS_PIN_PROBE=" + _PIN_PROBE, "--entrypoint", "sh", self.image,
                "-c", script, "sh", *cmd]

    def service_problem(self) -> str | None:
        return proxy_problem()

    def log_problem(self, try_no: int) -> str | None:
        return session_problem((self.log_dir or self.home) / f"session-{try_no}.jsonl",
                               self.exports.get(try_no))

    def pin_record(self, try_no: int) -> dict | None:
        f = self.home / "share" / PIN_FILE.format(try_no=try_no)
        try:
            return json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            return None

    def export(self, sid: str) -> dict:
        """The session's record. OpenCode exits before a pipe has taken all of its output, which
        cuts a record at 64 KB, so it writes to a file in HOME's mounted share."""
        rec = f".vexds-export-{sid}.json"
        cmd = self._docker(f"{self.name_prefix}-export-{sid[-6:]}", "-c",
                           f'opencode export "$1" > {AGENT_HOME}/.local/share/opencode/{rec}',
                           "sh", sid, env=False, entrypoint="sh")
        host = self.home / "share" / rec
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                raise RuntimeError(f"opencode export {sid} failed: {r.stderr[-300:]}")
            text = host.read_text()
        finally:
            host.unlink(missing_ok=True)            # no later session reads it
        return json.loads(text[text.index("{"):])

    def run(self, try_no: int, prompt: str) -> Session:
        s = Session(try_no)
        name = f"{self.name_prefix}-try{try_no}"
        cmd = self._docker(name, "run", "--format", "json", "--dangerously-skip-permissions",
                           "--title", f"vexds-baseline-try{try_no}",
                           "-m", f"{PROVIDER_ID}/{self.model}",
                           probe_to=PIN_FILE.format(try_no=try_no), stdin=True)
        # The prompt goes in on stdin (OpenCode reads it when stdin is no TTY), not on the
        # command line: an agent that kills "every process whose command line names app.py"
        # killed OpenCode too (copier, 12-24).
        t0 = time.monotonic()
        out_path = (self.log_dir or self.home) / f"session-{try_no}.jsonl"
        stop = threading.Event()
        capped = []

        def watch_cap():                        # the token cap, when set: poll the session's record
            while not stop.wait(60):
                sid = _first_session_id(out_path)
                if not sid:
                    continue
                try:
                    tok = session_tokens(self.export(sid))
                except Exception:               # noqa: BLE001 - a poll that fails is retried
                    continue
                if tok["in"] + tok["out"] > (self.token_cap or 0):
                    capped.append(tok)
                    subprocess.run(["docker", "kill", name], capture_output=True)
                    return

        watcher = threading.Thread(target=watch_cap, daemon=True) if self.token_cap else None
        with open(out_path, "w") as out:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.PIPE, text=True)
            if watcher:
                watcher.start()
            try:
                _, err = proc.communicate(prompt, timeout=self.timeout_s)
                s.exit_code = proc.returncode
                if proc.returncode in KILLED_EXIT:
                    s.status, s.detail = "killed", (err or "")[-500:]
                elif proc.returncode != 0:
                    s.status, s.detail = "failed", (err or "")[-500:]
            except subprocess.TimeoutExpired:
                subprocess.run(["docker", "kill", name], capture_output=True)
                proc.communicate()
                s.status, s.detail = "timeout", f"stopped after {self.timeout_s} s"
            finally:
                stop.set()
        if capped:
            s.status, s.detail = "token_cap", f"stopped over {self.token_cap} tokens"
        s.seconds = round(time.monotonic() - t0, 1)
        s.session_id = _first_session_id(out_path)
        if s.session_id:
            try:
                record = self.exports[try_no] = self.export(s.session_id)
                err = last_error(record)
                s.error = error_text(err) if err else None
                tok = session_tokens(record)
                s.tokens_in, s.tokens_out = tok["in"], tok["out"]
                s.tokens_reasoning = tok["reasoning"]
                s.tokens_cache_read, s.tokens_cache_write = tok["cache_read"], tok["cache_write"]
            except Exception as e:              # noqa: BLE001 - recorded, not fatal
                s.detail = (s.detail + f"; export failed: {e}").strip("; ")
        return s


def _first_session_id(path: Path) -> str | None:
    try:
        for line in path.read_text(errors="replace").splitlines():
            try:
                sid = json.loads(line).get("sessionID")
            except json.JSONDecodeError:
                continue
            if sid:
                return sid
    except OSError:
        pass
    return None


# ------------------------------------------------------------------ the agent as SYNTH's PoC writer

#: Sessions run again, without using a try, when one is killed (`KILLED_EXIT`).
KILLED_RERUNS = 1


class BaselineAgent:
    """`synthesize_poc` for `run.two_call_loop`: one session per call, over the same /work."""

    def __init__(self, runner, seed, app_files: dict[str, str], lock_mods: frozenset[str],
                 lock_list: list[str], cost_in=None, cost_out=None, cost_cache=None):
        self.runner, self.seed, self.app_files = runner, seed, app_files
        self.allowed = lock_mods
        self.cost_in, self.cost_out, self.cost_cache = cost_in, cost_out, cost_cache
        self.sessions: list[Session] = []
        self.judged: set[str] = set()              # each poc.py that passed the check
        runner.work.mkdir(parents=True, exist_ok=True)
        self._stage()
        (runner.work / "AGENTS.md").write_text(agents_md(seed, lock_list))

    def _stage(self) -> None:
        """The given app's files, as given. Before every session: an edit costs its own try
        (`check_session`), and the next session starts from the app again, as it has no copy
        of it (#195 review, 2)."""
        for rel, text in self.app_files.items():
            f = self.runner.work / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)

    def __call__(self, seed, *, given, feedback=None, context=None, previous_poc=None) -> SynthResult:
        prompt = task_prompt(seed, self.app_files, feedback, previous_poc)
        n, s = self._session(prompt)
        poc = self.runner.work / POC
        text = poc.read_text(errors="replace") if poc.is_file() else ""
        prov = TargetProvenance(prompt_id=GENERATOR, model=self.runner.model,
                                backend=f"opencode-{OPENCODE_VERSION}",
                                prompt_tokens=s.tokens_in, completion_tokens=s.tokens_out,
                                version=1, prompt_sha=hashlib.sha256(prompt.encode()).hexdigest())
        return SynthResult(poc_py=text, per_target={TARGET_POC: prov})

    def _session(self, prompt: str) -> tuple[int, Session]:
        """One try's session: (its number, the Session). A killed session (`KILLED_EXIT`) is
        not the agent's answer: the try is not charged, and the same task runs again in a new
        session over the same /work (both sessions are counted); killed twice in a row, the
        seed ends as an error. A service failure ends it too (`SessionError`)."""
        for again in range(KILLED_RERUNS + 1):
            n = len(self.sessions)
            self._service_up(n, "before")
            self._stage()
            s = self.runner.run(n, prompt)
            if self.cost_in is not None and self.cost_out is not None:
                s.cost_usd = session_cost(s, self.cost_in, self.cost_out, self.cost_cache)
            self.sessions.append(s)
            if s.status != "killed":
                break
            if again == KILLED_RERUNS:
                raise SessionError(f"session {n} was killed (exit {s.exit_code}) "
                                   f"{KILLED_RERUNS + 1} times in a row: {s.detail[-200:]}")
        log_problem = getattr(self.runner, "log_problem", lambda n: None)(n)
        if log_problem:
            raise SessionError(f"session {n} ({s.status}): {log_problem}; {s.detail[-200:]}")
        if s.status in ("failed", "timeout"):
            self._service_up(n, "after")
        return n, s

    def _service_up(self, n: int, when: str) -> None:
        problem = getattr(self.runner, "service_problem", lambda: None)()
        if problem:
            raise SessionError(f"{when} session {n}: {problem}")

    def precheck(self, pair) -> str | None:
        problem = check_session(self.runner.work, self.app_files, self.allowed)
        pin = getattr(self.runner, "pin", None)
        if problem is None and pin is not None:
            problem = pin_problem(self.runner.pin_record(len(self.sessions) - 1), pin)
        if problem is None and pair.poc_py in self.judged:
            problem = "You did not change poc.py: this script was already rejected."
        if problem is None:
            self.judged.add(pair.poc_py)
        return problem


# ------------------------------------------------------------------ one seed copy

@dataclass
class SeedOutcome:
    seed_id: str
    status: str                        # admitted | rejected | skipped | refused | error
    detail: str = ""
    tries: int = 0
    sessions: list = field(default_factory=list)
    metrics: dict | None = None


@dataclass(frozen=True)
class GivenApp:
    """A stored build's admitted app: its code folder, and for a transitive seed the packaged
    wrapper M and the closure's lock. `files` is what the agent sees in /work and what a
    rejected try archives: the app, and M's package beside it, as SYNTH's prompt shows them."""
    files: dict[str, str]
    code: Path
    lock: Path | None = None
    deps: Path | None = None

    @property
    def wrappers(self) -> list[str]:
        """M's distribution name(s): installed in V's image, but never in the lock."""
        return sorted(d.name for d in self.deps.iterdir() if d.is_dir()) if self.deps else []


def stored_app(reuse_root: Path, seed_id: str, *, transitive: bool = False) -> GivenApp | None:
    """The app a previous build admitted for the seed (`--reuse-app`'s layout), without its
    PoC. None when there is none (a transitive seed also needs M and the lock)."""
    from vexds.store import progstore
    frozen = Path(reuse_root) / seed_id
    code = progstore.find_program_dir(frozen, "synth") / progstore.CODE_DIR
    if not (code / "app.py").is_file():
        return None

    def read(root: Path, *, skip: tuple[str, ...] = ()) -> dict[str, str]:
        return {p.relative_to(root).as_posix(): p.read_text() for p in sorted(root.rglob("*"))
                if p.is_file() and "__pycache__" not in p.parts and p.name not in skip}

    files = read(code)
    if not transitive:
        return GivenApp(files, code)
    lock = frozen / progstore.SHARED_DIR / progstore.LOCK_FILE
    deps = frozen / progstore.SHARED_DIR / progstore.DEPS_DIR
    if not (lock.is_file() and deps.is_dir()):
        return None
    for dist in sorted(d for d in deps.iterdir() if d.is_dir()):
        files.update(read(dist, skip=("pyproject.toml",)))
    return GivenApp(files, code, lock, deps)


def run_seed_poc_only(seed_id: str, out_root: Path, reuse_root: Path, *, model: str,
                      tries: int = TRIES_POC_ONLY, timeout_s: int = SESSION_TIMEOUT_S,
                      token_cap: int | None = None, cost_in=None, cost_out=None, cost_cache=None,
                      recorder=None, runner_factory=None, sandbox_factory=None) -> SeedOutcome:
    """The PoC-only flow on one seed copy. `runner_factory(sandbox, out_dir, names)` and
    `sandbox_factory(seed)` replace the container and V's sandbox in tests."""
    from vexds.build import run as R
    from vexds.spec.models import is_provided_app, is_transitive
    from vexds.store import progstore

    seed = R.load_seed(R._seed_path(seed_id))
    transitive = is_transitive(seed)
    if is_provided_app(seed) or (seed.app is not None and not transitive):
        return SeedOutcome(seed.seed_id, "skipped", "a real project's seed: not part of RQ1")
    frozen = Path(reuse_root) / seed.seed_id
    given = stored_app(reuse_root, seed.seed_id, transitive=transitive)
    if given is None:
        return SeedOutcome(seed.seed_id, "skipped", f"no stored app under {frozen}")
    # V would refuse this seed after the first session (`chain_incomplete`), and the stop
    # rule would end it: `vexds build` refuses it up front, so no session is paid for here.
    if problem := R.chain_problem(seed):
        return SeedOutcome(seed.seed_id, "refused", f"chain_incomplete: {problem}")
    out_dir = Path(out_root).resolve() / seed.seed_id
    if out_dir.exists():
        raise FileExistsError(f"{out_dir} already exists; use a fresh --out")
    if transitive:
        # As `run_seed` does with --reuse-app: the wrapper's name and the closure's lock are
        # the stored build's, and V judges over that closure.
        if not seed.cve.location.reach_via:
            seed = R._with_reach_via(seed, R._reused_reach_via(frozen))
        if seed.app is None:
            seed = R._synthetic_app(seed, given.lock)
        seed = R._retarget(seed, given.code.resolve(), given.lock.resolve(), given.deps.resolve())
    elif (stored := frozen / progstore.SHARED_DIR / progstore.LOCK_FILE).is_file():
        # V's image installs the versions the app was admitted with, as a closure's does: with
        # today's (monai's torch, say) the app may not start, which no PoC can fix.
        seed = seed.model_copy(deep=True)
        seed.library.lockfile = str(stored.resolve())
    out_dir.mkdir(parents=True)
    origin = R._recorded_path(Path(reuse_root))
    # The app keeps the record of the build that wrote it, as `vexds build --reuse-app` does.
    app = SynthResult(app_files=given.files, per_target={
        TARGET_APP: R._reused(Path(reuse_root), seed.seed_id, TARGET_APP)})
    t0 = time.monotonic()
    kwargs = (dict(app_spec=seed.app) if transitive else
              dict(extra_reqs=seed.library.extra_reqs, lockfile=seed.library.lockfile))
    open_sb = sandbox_factory or (lambda s: R.open_sandbox(
        s.library.purl, s.library.version, python_version=s.library.python_version, **kwargs))
    with open_sb(seed) as sandbox, tempfile.TemporaryDirectory(prefix="vexds-baseline-lock-") as tmp:
        if not transitive:                      # a closure's sandbox starts with the app staged
            for rel, text in given.files.items():
                f = sandbox.workdir / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
        # What V's image installs: the closure's lock, or the per-CVE image frozen, which is
        # the seed's own lock when it has one.
        lock = given.lock if transitive else R._freeze_dependencies(seed, Path(tmp))
        names = lock_names(lock.read_text()) + given.wrappers
        if runner_factory is None:
            image = ensure_baseline_image(sandbox.docker_image, model)
            mods = lock_modules(sandbox.docker_image, names)
            pin = Pin(progstore._purl_pkg_name(seed.library.purl), seed.library.version,
                      seed.cve.location.module)
            (out_dir / "home" / "share").mkdir(parents=True, exist_ok=True)
            runner = OpenCodeRunner(image, out_dir / "work", out_dir / "home", model=model,
                                    timeout_s=timeout_s, token_cap=token_cap, log_dir=out_dir, pin=pin)
        else:
            runner, mods = runner_factory(sandbox, out_dir, names)
        agent = BaselineAgent(runner, seed, given.files, mods, names, cost_in, cost_out, cost_cache)

        @contextmanager
        def candidate(app):
            def attempt(pair):
                (sandbox.workdir / POC).write_text(pair.poc_py)
                return R.verify(sandbox, seed, app.app_py, expect_affected=True)
            yield attempt, None

        try:
            res = R.two_call_loop(seed, 1, tries, candidate=candidate, seed_dir=out_dir, given_app=app,
                                  poc_context=None, synthesize_poc=agent, precheck=agent.precheck)
        except SessionError as e:
            sessions = [asdict(s) for s in agent.sessions]
            (out_dir / "error.json").write_text(json.dumps(
                {"seed_id": seed.seed_id, "generator": GENERATOR, "error": str(e),
                 "sessions": sessions}, indent=2))
            return SeedOutcome(seed.seed_id, "error", str(e), len(sessions), sessions)
        synth, run_id = res["synth"], None
        if synth is not None:
            run_id = _store_admitted(seed, out_dir, given, lock, synth, res["aff_verdict"], recorder)
    head = {"flow": "poc-only", "opencode": OPENCODE_VERSION, "model": model, "app_from": origin}
    return _finish(seed, out_dir, agent, res, run_id, head, tries=tries, timeout_s=timeout_s,
                   token_cap=token_cap, cost_in=cost_in, cost_out=cost_out, cost_cache=cost_cache,
                   recorder=recorder, t0=t0)


def _finish(seed, out_dir: Path, agent, res: dict, run_id, head: dict, *, tries: int, timeout_s: int,
            token_cap, cost_in, cost_out, cost_cache, recorder, t0: float,
            by_target: str = TARGET_POC) -> SeedOutcome:
    """metrics.json, sessions.json and the rejected tries' DB rows of a seed copy both flows
    ran to the end, as `vexds build` writes them for a parent; the outcome. `head`: the
    flow's own fields. `by_target`: the target the sessions' tokens and cost are under
    (the PoC in PoC-only; `TARGET_SESSION` in the full flow, where one session writes both)."""
    from vexds.build import run as R
    synth = res["synth"]
    sessions = [asdict(s) for s in agent.sessions]
    attempts = res["attempts"]
    priced = cost_in is not None and cost_out is not None
    cost = round(sum(s["cost_usd"] or 0 for s in sessions), 6) if priced else None
    block = R._synth_block(attempts, synth, cost_in if priced else 0.0, cost_out if priced else 0.0)
    # The sessions' own cost, which knows the cached input; an unknown price is not a free run.
    block["cost_usd"] = block["by_target"][TARGET_POC]["cost_usd"] = cost
    if not priced:
        block["by_target"][TARGET_APP]["cost_usd"] = None
    if by_target != TARGET_POC:
        block["by_target"] = {by_target: block["by_target"][TARGET_POC]}
    n = 1 if synth is not None else 0
    m = {"seed_id": seed.seed_id, "cve": seed.cve.id, "cwe": seed.cve.cwe,
         "category": seed.category.value, "sink": seed.cve.location.fq_call,
         "generator": GENERATOR, **head,
         "tries": tries, "session_timeout_s": timeout_s, "token_cap": token_cap,
         "cost_rate": {"usd_per_mtok_in": cost_in, "usd_per_mtok_out": cost_out,
                       "usd_per_mtok_cache_read": cost_cache},
         "synth": block, "mutants": [], "obfuscations": [],
         "counts": {"affected": n, "not_affected": 0, "held_out": 0, "disagreements": 0, "n_samples": n},
         "sessions": sessions,
         "totals": {"sessions": len(sessions),
                    "v_judgments": sum(1 for a in attempts if a.get("verify_s") is not None),
                    **{k: sum(s[k] for s in sessions)
                       for k in ("tokens_in", "tokens_out", "tokens_reasoning",
                                 "tokens_cache_read", "tokens_cache_write")},
                    "seconds": round(sum(s["seconds"] for s in sessions), 1),
                    "cost_usd": cost},
         "wall_s": round(time.monotonic() - t0, 3)}
    (out_dir / "metrics.json").write_text(json.dumps(m, indent=2, default=str))
    (out_dir / "sessions.json").write_text(json.dumps(sessions, indent=2))
    R._record_rejected_attempts(recorder, run_id, seed, out_dir, m)
    if recorder is not None and run_id is not None:
        recorder.finish_run(run_id, "ok")
    last = attempts[-1] if attempts else {}
    if synth is None and last.get("verify_s") is not None and last.get("error"):
        status = "error"                        # V errored twice: nothing was judged
    else:
        status = "admitted" if synth is not None else "rejected"
    return SeedOutcome(seed.seed_id, status,
                       "" if synth is not None else (last.get("error") or f"blame {last.get('blame')}"),
                       len(attempts), sessions, m)


def _store_admitted(seed, out_dir: Path, given: GivenApp, lock: Path, synth, verdict, recorder):
    """An admitted pair, stored as `run_seed` stores a parent: the program, the shared PoC and
    lock (what a replay installs), sample.json with V's verdict, and the DB rows. Returns the
    DB run id (None without a DB)."""
    from vexds.build import run as R
    from vexds.build.writer import fresh_sample_id, make_sample, write_sample
    from vexds.spec.models import VexStatus
    from vexds.store import progstore
    if given.deps is not None:
        seed = R._promote_closure(seed, out_dir, given.code, given.lock, given.deps)
    progstore.write_shared(out_dir, seed, poc_py=synth.poc_py)
    if given.deps is None:
        shutil.copy(lock, out_dir / progstore.SHARED_DIR / progstore.LOCK_FILE)
    else:
        R._write_closure_manifests(seed, out_dir)
    run_id = (recorder.start_run(seed, synth_model=synth.model, synth_backend=synth.backend)
              if recorder is not None else None)
    prog = progstore.store_path(out_dir, progstore.STORE_D, "synth")
    extra = {k: v for k, v in given.files.items() if k != "app.py"} if given.deps is None else None
    pid = R._archive_program(recorder, run_id, "synth", prog, seed=seed, source=synth.app_py,
                             poc_py=synth.poc_py, expect_affected=True, extra_file_overrides=extra)
    sample_id = fresh_sample_id()
    path = write_sample(make_sample(
        seed=seed, sample_id=sample_id, program_source=synth.app_py, poc_py=synth.poc_py,
        status=VexStatus.affected, justification=None, breakdown=verdict,
        synth=synth.provenance()), prog)
    if recorder is not None:
        vid = recorder.record_verdict(pid, expect_affected=True, breakdown=verdict)
        recorder.record_sample(sample_id, program_id=pid, verdict_id=vid, status=VexStatus.affected,
                               justification=None, held_out=False, json_path=path)
    return run_id


# ------------------------------------------------------------------ the full flow: app + PoC

#: A full-flow attempt record's `target`: one session writes the app and the PoC.
TARGET_SESSION = "app+poc"


class FullAgent:
    """The full flow's writer: one session per try over the same /work, which writes the
    program (app.py, and a transitive seed's wrapper M) and poc.py, then the post-session
    check. Each call returns SYNTH's pair (`SynthResult`) with the session's tokens on the
    PoC target: one session made both, and the app's entry has the same prompt and no
    tokens, so nothing is counted twice."""

    def __init__(self, runner, seed, lock_mods: frozenset[str], lock_list: list[str],
                 cost_in=None, cost_out=None, cost_cache=None):
        self.runner, self.seed = runner, seed
        self.wrapper = wrapper_package(seed)
        self.allowed = lock_mods
        self.cost_in, self.cost_out, self.cost_cache = cost_in, cost_out, cost_cache
        self.sessions: list[Session] = []
        self.judged: set[str] = set()              # each pair that passed the check
        runner.work.mkdir(parents=True, exist_ok=True)
        (runner.work / "AGENTS.md").write_text(
            agents_md(seed, lock_list, full=True, wrapper=self.wrapper))

    _service_up = BaselineAgent._service_up
    _session = BaselineAgent._session

    def _stage(self) -> None:
        """Nothing is given: the program is the agent's own to change between sessions."""

    def __call__(self, feedback: list[str] | None = None):
        """One session, then the check: (Session, pair, problem, blamed target). `problem`
        is None when the pair may go to V."""
        prompt = task_prompt_full(self.seed, feedback, previous=bool(self.sessions))
        n, s = self._session(prompt)
        files, poc, problem, target = check_full_session(self.runner.work, self.wrapper, self.allowed)
        prov = dict(prompt_id=GENERATOR, model=self.runner.model, backend=f"opencode-{OPENCODE_VERSION}",
                    version=1, prompt_sha=hashlib.sha256(prompt.encode()).hexdigest())
        pair = SynthResult(app_files=files, poc_py=poc, per_target={
            TARGET_APP: TargetProvenance(**prov),
            TARGET_POC: TargetProvenance(**prov, prompt_tokens=s.tokens_in,
                                         completion_tokens=s.tokens_out)})
        pin = getattr(self.runner, "pin", None)
        if problem is None and pin is not None:
            problem, target = pin_problem(self.runner.pin_record(n), pin), TARGET_POC
        key = json.dumps([sorted(files.items()), poc])
        if problem is None and key in self.judged:
            problem, target = ("You changed neither the program nor poc.py: this pair was "
                               "already rejected."), TARGET_POC
        if problem is None:
            self.judged.add(key)
        return s, pair, problem, target


def _at_fault(target: str, wrapper: str | None) -> str:
    """Which part a rejection blamed, said to the next session (one session writes both)."""
    if target == TARGET_APP:
        return "The app" + (f" or its wrapper `{wrapper}`" if wrapper else "") + " was at fault."
    return "poc.py was at fault."


#: Said when a transitive try's closure could not be installed (V's image build failed).
NOT_INSTALLABLE = ("The program could not be installed: the wrapper package must install as a "
                   "plain Python package beside the lock, with nothing else to build or fetch.")


class BuildError(SessionError):
    """The program's image could not be built, and neither could one without the agent's
    code: not the agent's failure. The seed ends as an error, as for a dead model service."""


#: The lines of pip's output an uninstallable wrapper's next session is shown.
BUILD_TAIL_LINES = 15


def _build_tail(exc: Exception) -> str:
    lines = [ln for ln in str(exc).splitlines() if ln.strip()]
    return fb.scrub("\n".join(lines[-BUILD_TAIL_LINES:]))


def _with_v_reason(history: list, v_last) -> list:
    """The next session's sentences: the last KEEP, and V's last reason always among them,
    so sessions that end without a change (or checks that fail) do not push out what V
    found (#200 review, 2)."""
    if v_last is None or v_last in history:
        return history
    return [v_last, *history[-(fb.KEEP - 1):]]


def full_loop(seed, tries: int, agent: FullAgent, candidate, seed_dir: Path | None = None,
              control=None) -> dict:
    """The full flow's loop: up to `tries` sessions, each followed by the check and, when it
    passes, V. SYNTH's own pieces are used as `run.two_call_loop` uses them: the attempt
    record (`_new_rec`), the `--benign` refusal before V, V with one retry on an
    infrastructure error, `blame` and `retry_feedback`, and D_rej. One session writes both
    targets, so a rejection blamed on the app does not end the loop (the agent may change
    the app); the next session gets the last `fb.KEEP` sentences, whatever their target, a
    V rejection's saying which part was at fault. The seed stops when V admits the pair, V
    refuses the seed (`TARGET_SEED`), V errors twice, or the tries run out.

    `candidate(pair)` is a context manager yielding `(attempt, state)` as two_call_loop's
    does, opened for each pair that reaches V (a transitive seed's closure is staged and
    its image built per try). A staging that fails is tried once more; failing again, it is
    the agent's (with pip's last lines) unless `control()`, a build without the agent's code,
    fails too (it returns what failed, or None): then the seed ends (`BuildError`). Returns
    two_call_loop's dict."""
    from vexds.build import run as R
    from vexds.store import db as dbmod, progstore, rejection as rejmod
    from vexds.verify.dyn import knows_benign_source
    attempts: list[dict] = []
    history: list[tuple[str, str]] = []           # (blamed target, sentence), most recent last
    v_last = None                                 # V's last reason, kept in every prompt

    def done(synth=None, v=None, state=None) -> dict:
        return {"attempts": attempts, "synth": synth, "aff_verdict": v, "state": state}

    for i in range(tries):
        rec = R._new_rec(i, i, 0)
        rec["target"] = TARGET_SESSION
        shown = _with_v_reason(history, v_last)
        rec["feedback"] = {t: [x for k, x in shown if k == t] for t in (TARGET_APP, TARGET_POC)}
        t0 = time.monotonic()
        s, pair, problem, target = agent([x for _, x in shown] or None)
        rec["synth_s"] = rec["poc_synth_s"] = round(time.monotonic() - t0, 3)
        rec["ok_synth"] = True
        rec["poc_tokens"] = [s.tokens_in, s.tokens_out]
        rec["prompt_tokens"], rec["completion_tokens"] = s.tokens_in, s.tokens_out
        rec["poc_kind"] = pair.poc_kind
        if problem or not knows_benign_source(pair.poc_py):
            # Caught before V: the try is used up and nothing is verified. A program with no
            # app.py is not archived (D_rej holds programs); the record keeps the error.
            if problem:
                rec["error"], cause = f"{rejmod.CHECK_ERROR}{problem}"[:300], rejmod.BASELINE_CHECK
                sentence = problem
            else:
                rec["error"], cause, target = "poc: does not handle --benign", None, TARGET_POC
                sentence = fb.POC_NO_BENIGN
            rec["blame"] = target
            attempts.append(rec)
            if seed_dir is not None and "app.py" in pair.app_files:
                progstore.write_rejected(seed_dir, rec["attempt"], files=pair.app_files,
                                         poc_py=pair.poc_py, verdict=None, error=rec["error"],
                                         cause=cause, blamed=rejmod.blamed(target))
            history = fb.keep(history, (target, sentence))
            log.warning("  try %d refused before V: %s", i, sentence)
            continue
        tv = time.monotonic()
        staged = None
        for build in range(2):                    # a failed build is tried once more
            try:
                with candidate(pair) as (attempt, state):
                    v, error = R._verify_with_one_retry(attempt, pair, i, 0)
                staged = True
                break
            except Exception as exc:  # noqa: BLE001 - staging failed (V's image for the closure)
                staged = exc
                log.warning("  try %d could not be staged (build %d): %s", i, build, exc)
        if staged is not True:
            exc = staged
            rec["error"], rec["blame"] = f"stage: {type(exc).__name__}: {exc}"[:200], TARGET_APP
            attempts.append(rec)
            if control is not None and (ctl := control()) is not None:
                raise BuildError(f"try {i}: the program's image failed twice, and an image without "
                                 f"the agent's code failed too: {ctl}"[:500])
            history = fb.keep(history, (TARGET_APP, NOT_INSTALLABLE + " pip said:\n" + _build_tail(exc)))
            continue
        rec["verify_s"] = round(time.monotonic() - tv, 3)
        if v is None:
            rec["error"] = error
            attempts.append(rec)
            log.error("  try %d: verify errored twice, stopping the seed: %s", i, error)
            return done()
        rec["admitted"] = v.admitted
        rec["baseline"] = R.baseline_state(v)
        attempts.append(rec)
        log.info("  try %d: admitted=%s baseline=%s (session %.1fs, V %.1fs)",
                 i, v.admitted, rec["baseline"], rec["synth_s"], rec["verify_s"])
        if v.admitted:
            return done(pair, v, state)
        rec["blame"] = R.blame(v)
        if seed_dir is not None:
            progstore.write_rejected(seed_dir, rec["attempt"], files=pair.app_files,
                                     poc_py=pair.poc_py, verdict=dbmod.verdict_summary(v),
                                     blamed=rejmod.blamed(rec["blame"]))
        if rec["blame"] == R.TARGET_SEED:
            log.warning("  try %d: V_dyn refused the seed (%s); the seed stops", i, v.v_dyn.refused)
            return done()
        why = fb.retry_feedback(v, rec["blame"], seed)
        v_last = (rec["blame"], f"{_at_fault(rec['blame'], agent.wrapper)} {why}")
        history = fb.keep(history, v_last)
    return done()


def _session_base_image(seed, lock: Path) -> str:
    """A transitive seed's session image base: V's image for the closure without M (the
    seed's lock and pinned library, `ensure_app_image` over a folder holding only the lock),
    since M is the agent's to write. A direct seed's is V's per-CVE image (the sandbox's)."""
    from vexds.sandbox import docker as dockersandbox
    from vexds.store import progstore
    root = Path(tempfile.mkdtemp(prefix="vexds-baseline-base-"))
    try:
        stage = root / "session-base"           # the image's cache key reads the folder's name
        stage.mkdir()
        shutil.copy(lock, stage / progstore.LOCK_FILE)
        spec = seed.app.model_copy(update={"source": str(stage) + "/", "deps": None,
                                           "lockfile": str(stage / progstore.LOCK_FILE)})
        return dockersandbox.ensure_app_image(spec, python_version=seed.library.python_version)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _error_outcome(seed_id: str, out_dir: Path, error: str, sessions: list[dict], **extra) -> SeedOutcome:
    """A seed the model service (or SYNTH's naming step) failed: error.json, no metrics.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "error.json").write_text(json.dumps(
        {"seed_id": seed_id, "generator": GENERATOR, "error": error, **extra,
         "sessions": sessions}, indent=2, default=str))
    return SeedOutcome(seed_id, "error", error, len(sessions), sessions)


def run_seed_full(seed_id: str, out_root: Path, *, model: str, tries: int = TRIES_FULL,
                  timeout_s: int = SESSION_TIMEOUT_S, token_cap: int | None = None,
                  cost_in=None, cost_out=None, cost_cache=None, recorder=None,
                  runner_factory=None, sandbox_factory=None, name_wrapper=None) -> SeedOutcome:
    """The full flow on one seed copy: the agent writes the app (and a transitive seed's
    wrapper M) and the PoC, from the seed alone. No stored build is read.

    A transitive seed's wrapper is named first by SYNTH's own step (`choose_wrapper_name`:
    one model call, the name checked against PyPI), as `vexds build --synthesize` names it,
    and the agent is told the name. Each try's closure is packaged and V's image built as
    SYNTH's are (`_stage_closure`, `_retarget`, an app sandbox per try).

    `runner_factory(base_image, out_dir, names)`, `sandbox_factory(seed)` and
    `name_wrapper(seed)` replace the container, V's sandbox and the naming call in tests."""
    from vexds.build import run as R
    from vexds.build.synth import choose_wrapper_name
    from vexds.spec.models import is_provided_app, is_transitive
    from vexds.store import progstore

    seed = R.load_seed(R._seed_path(seed_id))
    transitive = is_transitive(seed)
    if is_provided_app(seed) or (seed.app is not None and not transitive):
        return SeedOutcome(seed.seed_id, "skipped", "a real project's seed: not part of RQ1")
    if problem := R.chain_problem(seed):
        return SeedOutcome(seed.seed_id, "refused", f"chain_incomplete: {problem}")
    out_dir = Path(out_root).resolve() / seed.seed_id
    if out_dir.exists():
        raise FileExistsError(f"{out_dir} already exists; use a fresh --out")
    t0 = time.monotonic()
    wrapper_name = None
    stage_root = Path(tempfile.mkdtemp(prefix="vexds-baseline-full-"))
    try:
        if transitive:
            if not seed.cve.location.reach_via:
                try:
                    wrapper_name = (name_wrapper or choose_wrapper_name)(seed)
                except Exception as e:  # noqa: BLE001 - SYNTH's step failed: not the agent's
                    return _error_outcome(seed.seed_id, out_dir, f"wrapper name: {type(e).__name__}: {e}"[:300], [])
                # SYNTH's own call, priced as `run_seed` prices it; an unknown price is not free.
                wrapper_name["cost_usd"] = (R._cost(wrapper_name["prompt_tokens"],
                                                    wrapper_name["completion_tokens"], cost_in, cost_out)
                                            if cost_in is not None and cost_out is not None else None)
                seed = R._with_reach_via(seed, [wrapper_name["reach_via"]])
                log.info("  wrapper named %s", wrapper_name["reach_via"])
            try:
                R._refuse_a_published_wrapper_name(seed)
            except ValueError as e:
                if wrapper_name:                # the naming call was paid for: keep its record
                    out_dir.mkdir(parents=True)
                    (out_dir / "refused.json").write_text(json.dumps(
                        {"seed_id": seed.seed_id, "generator": GENERATOR, "refused": str(e),
                         "wrapper_name": wrapper_name}, indent=2, default=str))
                return SeedOutcome(seed.seed_id, "refused", str(e))
            if seed.app is None:
                seed = R._synthetic_app(seed, R._freeze_dependencies(seed, stage_root / "freeze"))
            lock = R.REPO_ROOT / seed.app.lockfile
        out_dir.mkdir(parents=True)
        kwargs = dict(extra_reqs=seed.library.extra_reqs, lockfile=seed.library.lockfile)
        open_sb = sandbox_factory or (lambda s: R.open_sandbox(
            s.library.purl, s.library.version, python_version=s.library.python_version,
            **(dict(app_spec=s.app) if transitive else kwargs)))
        with ExitStack() as seed_stack:
            if transitive:
                sandbox = None
                base = _session_base_image(seed, lock)
            else:
                sandbox = seed_stack.enter_context(open_sb(seed))
                base = sandbox.docker_image
                lock = R._freeze_dependencies(seed, stage_root / "freeze")
            names = lock_names(lock.read_text())
            if runner_factory is None:
                image = ensure_baseline_image(base, model)
                mods = lock_modules(base, names)
                pin = Pin(progstore._purl_pkg_name(seed.library.purl), seed.library.version,
                          seed.cve.location.module)
                (out_dir / "home" / "share").mkdir(parents=True, exist_ok=True)
                runner = OpenCodeRunner(image, out_dir / "work", out_dir / "home", model=model,
                                        timeout_s=timeout_s, token_cap=token_cap, log_dir=out_dir, pin=pin)
            else:
                runner, mods = runner_factory(base, out_dir, names)
            agent = FullAgent(runner, seed, mods, names, cost_in, cost_out, cost_cache)

            @contextmanager
            def candidate(pair):
                if not transitive:
                    def attempt(p):
                        (sandbox.workdir / POC).write_text(p.poc_py)
                        return R.verify(sandbox, seed, p.app_py, expect_affected=True)
                    yield attempt, None
                    return
                # As SYNTH's candidate (`_generate_transitive_closure`): the closure packaged
                # (`_package_wrapper`) and staged, the seed retargeted at it, V's image for it.
                code, clock, deps = R._stage_closure(seed, stage_root / "attempt", pair.app_files, lock)
                tseed = R._retarget(seed, code, clock, deps)
                with open_sb(tseed) as sb:
                    def attempt(p):
                        (sb.workdir / POC).write_text(p.poc_py)
                        return R.verify(sb, tseed, p.app_py, expect_affected=True)
                    yield attempt, (code, clock, deps)

            def control():
                """A closure with the same lock and a stand-in wrapper of the same name: if this
                cannot be built either, the failure is not the agent's (#200 review, 1)."""
                if not transitive:
                    return None
                w = agent.wrapper
                # A line that changes on every call: the stand-in's image is keyed on the
                # wrapper's hash, so a fixed one would be found from an earlier call (or run)
                # and not built (#200 review, follow-up).
                files = {"app.py": f"import {w}\n", f"{w}/__init__.py": f"# control {uuid.uuid4().hex}\n"}
                try:
                    code, clock, deps = R._stage_closure(seed, stage_root / "control", files, lock)
                    with open_sb(R._retarget(seed, code, clock, deps)):
                        return None
                except Exception as exc:  # noqa: BLE001 - what failed is the answer
                    return f"{type(exc).__name__}: {_build_tail(exc)}"
                finally:
                    shutil.rmtree(stage_root / "control", ignore_errors=True)

            try:
                res = full_loop(seed, tries, agent, candidate, seed_dir=out_dir, control=control)
            except SessionError as e:
                return _error_outcome(seed.seed_id, out_dir, str(e), [asdict(s) for s in agent.sessions],
                                      **({"wrapper_name": wrapper_name} if wrapper_name else {}))
            synth, run_id = res["synth"], None
            if synth is not None:
                if transitive:
                    code, clock, deps = res["state"]
                    given = GivenApp(synth.app_files, code, clock, deps)
                else:
                    given, clock = GivenApp(synth.app_files, out_dir), lock
                run_id = _store_admitted(seed, out_dir, given, clock, synth, res["aff_verdict"], recorder)
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)
    head = {"flow": "full", "opencode": OPENCODE_VERSION, "model": model,
            **({"wrapper_name": wrapper_name} if wrapper_name else {})}
    return _finish(seed, out_dir, agent, res, run_id, head, tries=tries, timeout_s=timeout_s,
                   token_cap=token_cap, cost_in=cost_in, cost_out=cost_out, cost_cache=cost_cache,
                   recorder=recorder, t0=t0, by_target=TARGET_SESSION)


# ------------------------------------------------------------------ CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds baseline",
        description="The RQ1 coding-agent baseline: OpenCode (pinned) on the proxy's model writes the "
                    "PoC for an app a previous build admitted (--flow poc), or the app and the PoC "
                    "from the seed alone (--flow full); V judges them unchanged (#193, #198).")
    ap.add_argument("seeds", nargs="+", help="seed ids (as `vexds build` takes them)")
    ap.add_argument("--seeds-dir", type=Path, default=None,
                    help="where the seed ids are looked up (as `vexds build --seeds-dir`)")
    ap.add_argument("--reuse-app", type=Path, default=None,
                    help="--flow poc: the build whose admitted apps the agent gets (e.g. the 11-25 "
                         "rebuild); not used by --flow full")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--flow", choices=("poc", "full"), default="poc",
                    help="poc: PoC-only on a given app; full: the agent writes the app (and a "
                         "transitive seed's wrapper) and the PoC")
    ap.add_argument("--tries", type=int, default=None,
                    help=f"tries per seed copy: a session whose check fails uses one, as a V judgment does (default {TRIES_POC_ONLY} with --flow poc, "
                         f"{TRIES_FULL} with --flow full)")
    ap.add_argument("--session-timeout", type=int, default=SESSION_TIMEOUT_S, help="seconds per session")
    ap.add_argument("--token-cap", type=int, default=None,
                    help="stop a session past this many tokens (input, cached included, + output); off until the pilot sets it")
    ap.add_argument("--cost-in", type=float, default=None, help="USD per 1M input tokens")
    ap.add_argument("--cost-out", type=float, default=None, help="USD per 1M output tokens")
    ap.add_argument("--cost-cache", type=float, default=None,
                    help="USD per 1M input tokens read from the cache; without it they cost --cost-in, "
                         "so the reported cost is an upper bound")
    a = ap.parse_args(argv)
    if a.seeds_dir is not None:
        from vexds.build import run as R
        R.SEEDS_DIR = a.seeds_dir
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    model = os.environ.get(ENV_MODEL)
    missing = [k for k in (ENV_BASE_URL, ENV_API_KEY, ENV_MODEL) if not os.environ.get(k)]
    if missing:
        ap.error("set " + ", ".join(missing) + " (the proxy's URL, key and model; see the handoff)")
    if (a.cost_in is None) != (a.cost_out is None):
        ap.error("--cost-in and --cost-out go together")
    if a.cost_cache is not None and a.cost_in is None:
        ap.error("--cost-cache needs --cost-in and --cost-out")
    if a.flow == "poc" and a.reuse_app is None:
        ap.error("--flow poc needs --reuse-app (the build whose apps the agent gets)")
    if a.flow == "full" and a.reuse_app is not None:
        ap.error("--flow full starts from the seed alone: drop --reuse-app")
    if a.tries is None:
        a.tries = TRIES_FULL if a.flow == "full" else TRIES_POC_ONLY
    if os.getuid() == 0:
        ap.error("do not run as root: the session container runs as this user, and the agent "
                 "must not be root")
    a.out = a.out.resolve()
    a.out.mkdir(parents=True, exist_ok=True)
    from vexds.build import run as R
    from vexds.store import db
    rows, metrics = [], []
    conn = db.connect(a.out / "vexds.db")
    recorder = db.Recorder(conn, a.out)
    for sid in a.seeds:
        try:
            common = dict(model=model, tries=a.tries, timeout_s=a.session_timeout,
                          token_cap=a.token_cap, cost_in=a.cost_in, cost_out=a.cost_out,
                          cost_cache=a.cost_cache, recorder=recorder)
            o = (run_seed_full(sid, a.out, **common) if a.flow == "full"
                 else run_seed_poc_only(sid, a.out, a.reuse_app, **common))
        except Exception as e:              # noqa: BLE001 - one seed does not stop the batch
            o = SeedOutcome(sid, "error", f"{type(e).__name__}: {e}"[:300])
        rows.append({k: v for k, v in asdict(o).items() if k != "metrics"})
        if o.metrics is not None:
            metrics.append(o.metrics)
        elif o.status == "error":
            metrics.append({"seed_id": o.seed_id, "synth": {}, "mutants": [], "obfuscations": []})
        print(f"{o.seed_id}: {o.status}" + (f" after {o.tries} tries" if o.tries else "")
              + (f" ({o.detail})" if o.detail else ""), flush=True)
    (a.out / "baseline-summary.json").write_text(json.dumps(rows, indent=2, default=str))
    conn.close()
    (a.out / "rq1_metrics.json").write_text(json.dumps(R.aggregate(metrics, a.cost_in, a.cost_out), indent=2))
    for status, why in (("skipped", "no stored app, or a real project"),
                        ("refused", "V cannot check the seed's chain"),
                        ("error", "not judged; rerun into a fresh --out")):
        ids = [r["seed_id"] for r in rows if r["status"] == status]
        if ids:
            print(f"{status} ({why}): " + ", ".join(ids))
    return 1 if any(r["status"] == "error" for r in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
