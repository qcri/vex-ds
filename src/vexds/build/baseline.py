"""The coding-agent baseline for RQ1 (#193, #194): OpenCode on DeepSeek, judged by V unchanged.

`vexds baseline` runs a general coding agent where SYNTH would write a program, so the paper
can compare the two on the same seeds with the same V. It sits beside SYNTH and replaces
nothing. This module has the PoC-only flow (Jawed, 2026-12-23), which comes first: the agent
gets an app a previous build admitted (the 11-25 rebuild's, staged as `--reuse-app` stages
it) and writes only `poc.py`. The full app + PoC flow is not written yet.

One seed copy, up to K tries (K = 3 PoC-only), each try one OpenCode session:

  1. a session in a clean container (`baseline_dockerfile`): V's per-CVE image for the seed,
     which holds the seed's lock and the pinned library, with V's own code removed, OpenCode
     (pinned) and a non-root user with an empty HOME, so no host skills or config. Tools on:
     bash, read, edit, write, glob, grep, webfetch, task, todowrite; `skill` and `question`
     off; no permission prompts. 30 minutes, and a token cap when one is given;
  2. the post-session check (`check_session`, `pin_problem`): the given app is unchanged,
     poc.py exists, every import of poc.py is the standard library or a module of the lock,
     and the pinned library is the pinned version, imported from its install. A failed check
     uses up the try without going to V, and the next session is told what broke the rule;
  3. V, unchanged (`verify` on the stored app with the agent's poc.py);
  4. on a rejection, `blame` and `retry_feedback` as SYNTH gets them (build/feedback.py, the
     last 3), then a new session over the same /work: the agent's files stay between tries.

The loop is SYNTH's own (`run.two_call_loop` with a given app), so the stop rule is SYNTH's:
the seed stops when V refuses it (`TARGET_SEED`) or blames the app, which a PoC-only run
cannot change (Jawed, 2026-12-23). The agent is never shown V's checks or verdict, SYNTH's
programs, the stored poc.py, or a fix commit; the web is open, so it may find those itself.

Output goes to the usual store layout, marked `baseline-opencode`: an admitted pair under
`D/baseline-opencode/`, each rejected try under `D_rej/synth.attempt-<n>/`, and
`metrics.json` with tokens, time and cost per session, plus `sessions.json`.

Model access: the QCRI LiteLLM proxy (OpenAI-compatible, plain HTTP over the VPN), from
VEXDS_BASELINE_BASE_URL, VEXDS_BASELINE_API_KEY and VEXDS_BASELINE_MODEL (the key file the
handoff names, used as the worktree's `.env`). The key reaches the container as an
environment variable, never as a file in /work.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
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
AGENT_USER = "agent"
AGENT_HOME = "/home/agent"
WORK = "/work"
#: OpenCode's tools, as the handoff lists them: on, and off.
TOOLS_ON = ("bash", "read", "edit", "write", "glob", "grep", "webfetch", "task", "todowrite")
TOOLS_OFF = ("skill", "question")
#: What the session is given in its environment (never written into /work).
ENV_BASE_URL, ENV_API_KEY, ENV_MODEL = "VEXDS_BASELINE_BASE_URL", "VEXDS_BASELINE_API_KEY", "VEXDS_BASELINE_MODEL"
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
        "model": f"{PROVIDER_ID}/{model}",
        "tools": {t: False for t in TOOLS_OFF},
        "permission": {**{t: "allow" for t in ("edit", "bash", "webfetch")},
                       **{t: "deny" for t in TOOLS_OFF}},
    }


def agents_md(seed, lock_names: list[str], *, full: bool = False) -> str:
    """/work/AGENTS.md: what the agent may do, and the two rules V's image imposes. `full`:
    the full flow, where the app is the agent's to write too."""
    full_txt = " (and the app to /work/app.py)" if full else ""
    lib = seed.library.purl.split("/")[-1]
    listed = ", ".join(lock_names) if lock_names else "(none besides the library)"
    app_rule = ("Do not change the pinned library ({lib}=={ver}). Do not reinstall, upgrade or "
                "patch it." if full else
                "Do not change the pinned library ({lib}=={ver}) or the app's files. Do not\n   "
                "reinstall, upgrade or patch the library, and do not edit the app.")
    app_rule = app_rule.format(lib=lib, ver=seed.library.version)
    full = full_txt
    return f"""# Working in /work

You may install any tool you like, search the web, run the app and your poc.py as often as
you like, and use subagents.

Two rules, because your files are later run in a separate image built from the seed's lock:

1. `poc.py` may import only the Python standard library and the packages the lock lists:
   {listed}.
   Anything you install for yourself is fine to use while you work, but poc.py must not
   import it.
2. {app_rule}

Write your exploit script to /work/poc.py{full}.
"""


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


def task_prompt_full(seed, feedback: list[str] | None = None) -> str:
    """The full flow's task (app + PoC, direct seeds): the facts of SYNTH's app prompt and
    its PoC prompt (prompt.py), as one message. The loop that runs it is not written yet;
    the template is here so both flows are built from the same facts."""
    client = poc_role(seed) == POC_ROLE_CLIENT
    role = "poc:client" if client else "poc:builder"
    app_rules = "\n".join(f"- {_for_agent(r)}" for r in rules_for(TARGET_APP)
                          if not r.startswith("Output strict JSON"))
    poc_rules = "\n".join(f"- {_for_agent(r)}" for r in rules_for(TARGET_POC, role=role)
                          if not r.startswith("Output strict JSON"))
    weakness = weakness_line(seed.cve.cwe)
    parts = [
        "You are building a test case for a software-supply-chain security benchmark: a small "
        "Python program that exercises one known-vulnerable library API on attacker-controlled "
        "input, and an exploit script for it. Everything runs only inside an isolated sandbox. "
        "Read /work/AGENTS.md first.",
        "Rules for app.py:\n" + app_rules,
        "Rules for poc.py:\n" + poc_rules,
        _target_facts(seed, for_app=True),
        "Weakness: " + weakness if weakness else "",
        " ".join(x for x in (f"THE APP MUST BE: {_interface(seed)}.", _launch_requirement(seed)) if x),
        "TOPOLOGY -- a single file app.py that imports the library directly and calls the sink "
        "on the attacker input.",
        "THE EFFECT poc.py MUST CAUSE through the app: " + effect_text(seed),
        _time_limit(seed, client=client),
        feedback_section(feedback, None),
        "When you are done, /work/app.py and /work/poc.py must hold the final program and script.",
    ]
    return "\n\n".join(p for p in parts if p)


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


def imported_modules(code: str) -> list[tuple[str, int]]:
    """Top-level names a script imports (absolute imports), with their line."""
    tree = ast.parse(code)
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [(a.name.split(".")[0], node.lineno) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.append((node.module.split(".")[0], node.lineno))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
              and node.func.id == "__import__" and node.args and isinstance(node.args[0], ast.Constant)
              and isinstance(node.args[0].value, str)):
            out.append((node.args[0].value.split(".")[0], node.lineno))
    return out


def import_problems(code: str, allowed: frozenset[str]) -> list[str]:
    """Imports of poc.py that are neither the standard library nor a module of the lock."""
    try:
        mods = imported_modules(code)
    except SyntaxError as e:
        return [f"poc.py does not parse (line {e.lineno}: {e.msg})"]
    ok = stdlib_modules() | allowed
    return [f"poc.py imports `{m}` (line {n}), which is neither the standard library nor in the lock"
            for m, n in mods if m not in ok]


def check_session(work: Path, given: dict[str, str], allowed: frozenset[str]) -> str | None:
    """After a session: the problem the next session is told about, or None. The given app's
    files must be as given (same bytes), poc.py must exist, and its imports must be allowed."""
    changed = [rel for rel, text in sorted(given.items())
               if not (work / rel).is_file() or (work / rel).read_text(errors="replace") != text]
    if changed:
        return ("You changed the app's files (" + ", ".join(changed) + "). The app is given and "
                "must stay as it is; only poc.py is yours.")
    poc = work / POC
    if not poc.is_file() or not poc.read_text(errors="replace").strip():
        return "You did not write /work/poc.py."
    bad = import_problems(poc.read_text(errors="replace"), allowed)
    if bad:
        return "; ".join(bad) + ". poc.py may import only the standard library and what the lock lists."
    return None


_LOCK_MODULES = r"""
import json, sys
from importlib import metadata
names = {n.lower().replace("_", "-") for n in json.loads(sys.argv[1])}
mods = set()
for mod, dists in metadata.packages_distributions().items():
    if any(d.lower().replace("_", "-") in names for d in dists):
        mods.add(mod)
print(json.dumps(sorted(mods)))
"""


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


def lock_modules(image: str, names: list[str], timeout_s: int = 300) -> frozenset[str]:
    """The importable top-level modules of the lock's distributions, read in V's per-CVE
    image, where the lock is installed (`yaml` for PyYAML)."""
    r = subprocess.run(["docker", "run", "--rm", "--network=none", "--entrypoint", "python", image,
                        "-c", _LOCK_MODULES, json.dumps(names)],
                       capture_output=True, text=True, timeout=timeout_s)
    if r.returncode != 0:
        raise RuntimeError(f"reading the lock's modules in {image} failed: {r.stderr[-300:]}")
    return frozenset(json.loads(r.stdout.strip().splitlines()[-1]))


# ------------------------------------------------------------------ the container

def baseline_dockerfile(cve_image: str) -> str:
    """The session image: V's per-CVE image (the seed's lock and pinned library in the system
    interpreter) without V's own code, plus OpenCode and a non-root user with an empty HOME.
    The provider package and model list OpenCode fetches on its first call are fetched here,
    against a stand-in endpoint on loopback, so a session does not spend its time on them."""
    rm = " ".join(V_PATHS)
    return f"""FROM {cve_image}
USER root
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
    timeout 600 opencode run --title warmup --dangerously-skip-permissions "warm up" >/dev/null 2>&1; \\
    rm -rf {AGENT_HOME}/.local/share/opencode/storage {AGENT_HOME}/.local/share/opencode/log; \\
    test -d {AGENT_HOME}/.config/opencode/node_modules && chmod -R a+rwX {AGENT_HOME}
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


def baseline_image_tag(cve_image: str, model: str) -> str:
    h = hashlib.sha256(f"{cve_image}|{OPENCODE_VERSION}|{model}".encode()).hexdigest()[:10]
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
    from vexds.sandbox.docker import _image_exists, docker_build
    tag = baseline_image_tag(cve_image, model)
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
    status: str = "ok"                 # ok | timeout | token_cap | failed
    seconds: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    tokens_reasoning: int = 0
    tokens_cache_read: int = 0
    tokens_cache_write: int = 0
    cost_usd: float | None = None
    exit_code: int | None = None
    detail: str = ""


def session_tokens(export: dict) -> dict:
    """Token totals of an `opencode export` record: the sum over its assistant messages."""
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
    return tot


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


class OpenCodeRunner:
    """Runs sessions for one seed copy in the baseline image. /work and HOME are host folders
    kept for the whole seed copy, so the agent's files stay between tries and each session's
    record can be exported after it ends. With `pin`, the container reads the pin back after
    OpenCode exits (`_PIN_PROBE`), for the post-session check."""

    def __init__(self, image: str, work: Path, home: Path, *, model: str,
                 timeout_s: int = SESSION_TIMEOUT_S, token_cap: int | None = None,
                 log_dir: Path | None = None, pin: Pin | None = None):
        self.image, self.work, self.home, self.model = image, work, home, model
        self.timeout_s, self.token_cap, self.log_dir, self.pin = timeout_s, token_cap, log_dir, pin
        self.name_prefix = f"vexds-baseline-{os.getpid()}-{int(time.time())}"

    def _docker(self, name: str, *cmd: str, env: bool = True, probe_to: str | None = None) -> list[str]:
        envs = []
        if env:
            for k in (ENV_BASE_URL, ENV_API_KEY):
                envs += ["-e", k]                   # passed from this process's environment
        from vexds.sandbox.docker import host_user
        # The host user, as V's containers run, so the bind-mounted /work stays writable;
        # the image's HOME is open to it (`baseline_dockerfile`).
        head = ["docker", "run", "--rm", "--name", name, "--user", host_user(), "-e", f"HOME={AGENT_HOME}",
                "-v", f"{self.work}:{WORK}", "-v", f"{self.home}/share:{AGENT_HOME}/.local/share/opencode",
                "-w", WORK, *envs, "--memory", "4g", "--pids-limit", "512"]
        if probe_to is None or self.pin is None:
            return [*head, "--entrypoint", "opencode", self.image, *cmd]
        out = f"{AGENT_HOME}/.local/share/opencode/{probe_to}"
        script = ('opencode "$@"; rc=$?; python -c "$VEXDS_PIN_PROBE" '
                  f'{self.pin.dist} {self.pin.module.split(".")[0]} {out}; exit $rc')
        return [*head, "-e", "VEXDS_PIN_PROBE=" + _PIN_PROBE, "--entrypoint", "sh", self.image,
                "-c", script, "sh", *cmd]

    def pin_record(self, try_no: int) -> dict | None:
        f = self.home / "share" / PIN_FILE.format(try_no=try_no)
        try:
            return json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            return None

    def export(self, sid: str) -> dict:
        r = subprocess.run(self._docker(f"{self.name_prefix}-export-{sid[-6:]}", "export", sid, env=False),
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"opencode export {sid} failed: {r.stderr[-300:]}")
        return json.loads(r.stdout[r.stdout.index("{"):])

    def run(self, try_no: int, prompt: str) -> Session:
        s = Session(try_no)
        name = f"{self.name_prefix}-try{try_no}"
        cmd = self._docker(name, "run", "--format", "json", "--dangerously-skip-permissions",
                           "--title", f"vexds-baseline-try{try_no}",
                           "-m", f"{PROVIDER_ID}/{self.model}", prompt,
                           probe_to=PIN_FILE.format(try_no=try_no))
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
            proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.PIPE, text=True)
            if watcher:
                watcher.start()
            try:
                _, err = proc.communicate(timeout=self.timeout_s)
                s.exit_code = proc.returncode
                if proc.returncode != 0:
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
                tok = session_tokens(self.export(s.session_id))
                s.tokens_in, s.tokens_out = tok["in"], tok["out"]
                s.tokens_reasoning = tok["reasoning"]
                s.tokens_cache_read, s.tokens_cache_write = tok["cache_read"], tok["cache_write"]
            except Exception as e:              # noqa: BLE001 - recorded, not fatal
                s.detail = (s.detail + f"; export failed: {e}").strip("; ")
        return s


def _first_session_id(path: Path) -> str | None:
    try:
        for line in path.read_text().splitlines():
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

class BaselineAgent:
    """`synthesize_poc` for `run.two_call_loop`: one session per call, over the same /work."""

    def __init__(self, runner, seed, app_files: dict[str, str], lock_mods: frozenset[str],
                 lock_list: list[str], cost_in=None, cost_out=None):
        self.runner, self.seed, self.app_files = runner, seed, app_files
        self.allowed, self.cost_in, self.cost_out = lock_mods, cost_in, cost_out
        self.sessions: list[Session] = []
        work = runner.work
        work.mkdir(parents=True, exist_ok=True)
        for rel, text in app_files.items():
            f = work / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        (work / "AGENTS.md").write_text(agents_md(seed, lock_list))

    def __call__(self, seed, *, given, feedback=None, context=None, previous_poc=None) -> SynthResult:
        n = len(self.sessions)
        prompt = task_prompt(seed, self.app_files, feedback, previous_poc)
        s = self.runner.run(n, prompt)
        if self.cost_in is not None and self.cost_out is not None:
            s.cost_usd = round(s.tokens_in / 1e6 * self.cost_in + s.tokens_out / 1e6 * self.cost_out, 6)
        self.sessions.append(s)
        if s.status == "failed" and not s.session_id:
            raise RuntimeError(f"session {n} did not start: {s.detail[-200:]}")
        poc = self.runner.work / POC
        text = poc.read_text(errors="replace") if poc.is_file() else ""
        prov = TargetProvenance(prompt_id=GENERATOR, model=self.runner.model,
                                backend=f"opencode-{OPENCODE_VERSION}",
                                prompt_tokens=s.tokens_in, completion_tokens=s.tokens_out,
                                version=1, prompt_sha=hashlib.sha256(prompt.encode()).hexdigest())
        return SynthResult(poc_py=text, per_target={TARGET_POC: prov})

    def precheck(self, pair) -> str | None:
        problem = check_session(self.runner.work, self.app_files, self.allowed)
        pin = getattr(self.runner, "pin", None)
        if problem is None and pin is not None:
            problem = pin_problem(self.runner.pin_record(len(self.sessions) - 1), pin)
        return problem


# ------------------------------------------------------------------ one seed copy

@dataclass
class SeedOutcome:
    seed_id: str
    status: str                        # admitted | rejected | skipped | error
    detail: str = ""
    tries: int = 0
    sessions: list = field(default_factory=list)


def stored_app(reuse_root: Path, seed_id: str) -> dict[str, str] | None:
    """The app a previous build admitted for the seed (`--reuse-app`'s layout), without its PoC."""
    from vexds.store import progstore
    code = progstore.find_program_dir(Path(reuse_root) / seed_id, "synth") / progstore.CODE_DIR
    if not (code / "app.py").is_file():
        return None
    return {str(p.relative_to(code)): p.read_text() for p in sorted(code.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts}


def run_seed_poc_only(seed_id: str, out_root: Path, reuse_root: Path, *, model: str,
                      tries: int = TRIES_POC_ONLY, timeout_s: int = SESSION_TIMEOUT_S,
                      token_cap: int | None = None, cost_in=None, cost_out=None,
                      runner_factory=None, sandbox_factory=None) -> SeedOutcome:
    """The PoC-only flow on one seed copy. `runner_factory(image, work, home)` and
    `sandbox_factory(seed)` replace the container and V's sandbox in tests."""
    from vexds.build import run as R
    from vexds.spec.models import is_provided_app, is_transitive
    from vexds.store import progstore

    seed = R.load_seed(R._seed_path(seed_id))
    if is_transitive(seed) or is_provided_app(seed) or seed.app is not None:
        return SeedOutcome(seed_id, "skipped", "not a synthesized direct seed (PoC-only covers those first)")
    app_files = stored_app(reuse_root, seed.seed_id)
    if app_files is None:
        return SeedOutcome(seed_id, "skipped", f"no stored app under {Path(reuse_root) / seed.seed_id}")
    out_dir = Path(out_root) / seed.seed_id
    if out_dir.exists():
        raise FileExistsError(f"{out_dir} already exists; use a fresh --out")
    out_dir.mkdir(parents=True)
    origin = str(reuse_root)
    app = SynthResult(app_files=app_files, per_target={TARGET_APP: TargetProvenance.reused(origin)})
    t0 = time.monotonic()
    open_sb = sandbox_factory or (lambda s: R.open_sandbox(
        s.library.purl, s.library.version, python_version=s.library.python_version,
        extra_reqs=s.library.extra_reqs, lockfile=s.library.lockfile))
    with open_sb(seed) as sandbox:
        for rel, text in app_files.items():
            f = sandbox.workdir / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        lock_text = _seed_lock_text(seed)
        names = lock_names(lock_text) if lock_text else [seed.library.purl.split("/")[-1]]
        if runner_factory is None:
            image = ensure_baseline_image(sandbox.docker_image, model)
            mods = lock_modules(sandbox.docker_image, names)
            pin = Pin(seed.library.purl.split("/")[-1], seed.library.version, seed.cve.location.module)
            runner = OpenCodeRunner(image, out_dir / "work", out_dir / "home", model=model,
                                    timeout_s=timeout_s, token_cap=token_cap, log_dir=out_dir, pin=pin)
            (out_dir / "home" / "share").mkdir(parents=True, exist_ok=True)
        else:
            runner, mods = runner_factory(sandbox, out_dir, names)
        agent = BaselineAgent(runner, seed, app_files, mods, names, cost_in, cost_out)

        from contextlib import contextmanager

        @contextmanager
        def candidate(app):
            def attempt(pair):
                (sandbox.workdir / POC).write_text(pair.poc_py)
                return R.verify(sandbox, seed, app.app_py, expect_affected=True)
            yield attempt, None

        res = R.two_call_loop(seed, 1, tries, candidate=candidate, seed_dir=out_dir, given_app=app,
                              poc_context=None, synthesize_poc=agent, precheck=agent.precheck)
    admitted = res["synth"] is not None
    if admitted:
        prog = progstore.store_path(out_dir, progstore.STORE_D, GENERATOR)
        progstore.materialize(prog, source=app.app_py, seed=seed,
                              extra_file_overrides={k: v for k, v in app_files.items() if k != "app.py"})
        progstore.write_shared(out_dir, seed, res["synth"].poc_py)
    sessions = [asdict(s) for s in agent.sessions]
    attempts = res["attempts"]
    m = {"seed_id": seed.seed_id, "generator": GENERATOR, "flow": "poc-only",
         "opencode": OPENCODE_VERSION, "model": model, "app_from": origin,
         "tries": tries, "session_timeout_s": timeout_s, "token_cap": token_cap,
         "admitted": admitted, "attempts": attempts, "sessions": sessions,
         "totals": {"sessions": len(sessions),
                    "v_judgments": sum(1 for a in attempts if a.get("verify_s") is not None),
                    "tokens_in": sum(s["tokens_in"] for s in sessions),
                    "tokens_out": sum(s["tokens_out"] for s in sessions),
                    "seconds": round(sum(s["seconds"] for s in sessions), 1),
                    "cost_usd": (round(sum(s["cost_usd"] or 0 for s in sessions), 6)
                                 if cost_in is not None else None)},
         "wall_s": round(time.monotonic() - t0, 1)}
    (out_dir / "metrics.json").write_text(json.dumps(m, indent=2, default=str))
    (out_dir / "sessions.json").write_text(json.dumps(sessions, indent=2))
    last = attempts[-1] if attempts else {}
    return SeedOutcome(seed.seed_id, "admitted" if admitted else "rejected",
                       "" if admitted else (last.get("error") or f"blame {last.get('blame')}"),
                       len(attempts), sessions)


def _seed_lock_text(seed) -> str | None:
    if not seed.library.lockfile:
        return None
    from vexds.sandbox import resolve_repo_path
    p = resolve_repo_path(seed.library.lockfile)
    return p.read_text() if p.is_file() else None


# ------------------------------------------------------------------ CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vexds baseline",
        description="The RQ1 coding-agent baseline: OpenCode (pinned) on the proxy's model writes the "
                    "PoC for an app a previous build admitted; V judges it unchanged (#193).")
    ap.add_argument("seeds", nargs="+", help="seed ids (as `vexds build` takes them)")
    ap.add_argument("--seeds-dir", type=Path, default=None,
                    help="where the seed ids are looked up (as `vexds build --seeds-dir`)")
    ap.add_argument("--reuse-app", type=Path, required=True,
                    help="the build whose admitted apps the agent gets (e.g. the 11-25 rebuild)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--flow", choices=("poc",), default="poc",
                    help="poc: PoC-only on a given app (the full app + PoC flow is not written yet)")
    ap.add_argument("--tries", type=int, default=TRIES_POC_ONLY, help="V judgments per seed copy")
    ap.add_argument("--session-timeout", type=int, default=SESSION_TIMEOUT_S, help="seconds per session")
    ap.add_argument("--token-cap", type=int, default=None,
                    help="stop a session past this many tokens (in + out); off until the pilot sets it")
    ap.add_argument("--cost-in", type=float, default=None, help="USD per 1M input tokens")
    ap.add_argument("--cost-out", type=float, default=None, help="USD per 1M output tokens")
    a = ap.parse_args(argv)
    if a.seeds_dir is not None:
        from vexds.build import run as R
        R.SEEDS_DIR = a.seeds_dir
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    model = os.environ.get(ENV_MODEL)
    missing = [k for k in (ENV_BASE_URL, ENV_API_KEY, ENV_MODEL) if not os.environ.get(k)]
    if missing:
        ap.error("set " + ", ".join(missing) + " (the proxy's URL, key and model; see the handoff)")
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for sid in a.seeds:
        try:
            o = run_seed_poc_only(sid, a.out, a.reuse_app, model=model, tries=a.tries,
                                  timeout_s=a.session_timeout, token_cap=a.token_cap,
                                  cost_in=a.cost_in, cost_out=a.cost_out)
        except Exception as e:              # noqa: BLE001 - one seed does not stop the batch
            o = SeedOutcome(sid, "error", f"{type(e).__name__}: {e}"[:300])
        rows.append(asdict(o))
        print(f"{o.seed_id}: {o.status}" + (f" after {o.tries} tries" if o.tries else "")
              + (f" ({o.detail})" if o.detail else ""), flush=True)
    (a.out / "baseline-summary.json").write_text(json.dumps(rows, indent=2, default=str))
    skipped = [r["seed_id"] for r in rows if r["status"] == "skipped"]
    if skipped:
        print("skipped (no stored app, or not a synthesized direct seed): " + ", ".join(skipped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
