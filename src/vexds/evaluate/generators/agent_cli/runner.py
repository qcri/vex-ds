#!/usr/bin/env python3
r"""Agent-CLI runner: a coding agent (Claude Code) decides one sample in a container.

One runner, three tools, picked by the registry entry's `agent:`

  vexbench  VEX-Bench's setup (steven1518/vex-bench @ 80cddeac): their prompt verbatim
            (vexbench_prompt.txt, `{cve_id}` filled), the staged program as /work, one
            JSON answer {"category", "reasoning"} in their 12 categories.
  hve_core  Microsoft hve-core's CVE Analyzer subagent (.github/agents/security/subagents/
            cve-analyzer.agent.md) with the `vex` skill mounted, at the pinned commit
            `hve_core_commit`. The parent orchestrator's job (Trivy scan + advisory
            enrichment) is replaced by the profile we know: CVE, package, version, CWE
            (what NAT gets). Read-only, as the agent file says: no Bash/Edit/Write.
  scarva    SCARVA's analyst (anonymous artifact, zip sha256 377006cd...): its case-001
            GOAL.md with our case filled in (scarva_goal.md), the program and the
            library's sdist as git repos under /workspace/repos, run in SCARVA's own
            Claude image with their command. Answer = analysis/report.json
            `classification_state`. No judge, no tooling stack (see the handoff).

Model: Claude through Azure AI Foundry (CLAUDE_CODE_USE_FOUNDRY=1). The resource and
key come from configs/nat/.env (ANTHROPIC_FOUNDRY_RESOURCE, ANTHROPIC_FOUNDRY_API_KEY)
and reach the container by name only (`-e NAME`), never on the command line.

Per sample, <dataset>/agent_runs/<entry>/<sid>/ keeps the workspace, the stream-json
transcript (result.jsonl) and the parsed answer. A run without a parseable answer is a
run failure (rc != 0): not cached, retried by the next `vexds score`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.nat.runner import ENV_FILE, load_env_file
from vexds.evaluate.generators.staging import (CACHE, image_present, load_mapping, map_label,
                                               require_docker)
from vexds.spec.models import load_stored_seed
from vexds.store import progstore

log = logging.getLogger("agent_cli.runner")

HERE = Path(__file__).resolve().parent
KINDS = ("vexbench", "hve_core", "scarva")
FOUNDRY_SECRETS = ("ANTHROPIC_FOUNDRY_RESOURCE", "ANTHROPIC_FOUNDRY_API_KEY")

VEXBENCH_CATEGORIES = (
    "false_positive", "code_not_present", "code_not_reachable", "requires_configuration",
    "requires_dependency", "requires_environment", "compiler_protected", "runtime_protected",
    "perimeter_protected", "mitigating_control_protected", "uncertain", "vulnerable")

HVE_FILES = {
    "agent": ".github/agents/security/subagents/cve-analyzer.agent.md",
    "skill/SKILL.md": ".github/skills/security/vex/SKILL.md",
    "skill/references/openvex-schema.md": ".github/skills/security/vex/references/openvex-schema.md",
    "skill/references/vex-status-logic.md": ".github/skills/security/vex/references/vex-status-logic.md",
    "skill/references/cve-data-sources.md": ".github/skills/security/vex/references/cve-data-sources.md",
    "skill/references/vex-generation.md": ".github/skills/security/vex/references/vex-generation.md",
}

SCARVA_PROMPT = "/goal-completion Read GOAL.md and complete the requested assessment."


# ── parsing (pure) ────────────────────────────────────────────────────────────


def final_text(jsonl: str) -> tuple[str, dict]:
    """(final answer, stats) of a Claude Code stream-json transcript: the terminal
    `result` event's text, else the last assistant text (VEX-Bench's extract_text)."""
    events = []
    for line in jsonl.splitlines():
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    result = next((e for e in reversed(events) if e.get("type") == "result"), None)
    stats = {}
    if result is not None:
        stats = {k: result.get(k) for k in ("subtype", "is_error", "num_turns",
                                            "duration_ms", "total_cost_usd")}
        if isinstance(result.get("result"), str) and result["result"].strip():
            return result["result"].strip(), stats
    for e in reversed(events):
        if e.get("type") == "assistant":
            texts = [b.get("text", "") for b in e.get("message", {}).get("content", [])
                     if isinstance(b, dict) and b.get("type") == "text"]
            if "".join(texts).strip():
                return "\n".join(t for t in texts if t).strip(), stats
    return "", stats


def first_json_object(text: str) -> dict | None:
    """The first parseable JSON object in `text` (fences and prose tolerated)."""
    s = text.strip()
    m = re.match(r"^```(?:json)?\s*\n?(.*?)\n?```\s*$", s, re.DOTALL)
    if m:
        s = m.group(1).strip()
    depth, start = 0, -1
    for i, ch in enumerate(s):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and start >= 0:
                try:
                    obj = json.loads(s[start:i + 1])
                    if isinstance(obj, dict):
                        return obj
                except json.JSONDecodeError:
                    pass
                start = -1
    return None


def parse_vexbench(text: str) -> tuple[str | None, str | None]:
    obj = first_json_object(text) or {}
    cat = obj.get("category")
    if not isinstance(cat, str) or cat.lower() not in VEXBENCH_CATEGORIES:
        return None, None
    reasoning = obj.get("reasoning")
    return cat.lower(), reasoning if isinstance(reasoning, str) else None


def parse_hve(text: str) -> tuple[str | None, dict]:
    """Label 'status' or 'not_affected/<justification>' from a CVE Finding block."""
    def field(name: str) -> str | None:
        m = re.search(r"\*\*" + name + r":\*\*\s*`?([A-Za-z_ ]+?)`?\s*(?:\n|$|\()", text)
        return m.group(1).strip().lower().replace(" ", "_") if m else None
    status, just, band = field("Recommended status"), field("Justification code"), field("Confidence band")
    info = {"status": status, "justification": just, "confidence_band": band}
    if status not in ("affected", "not_affected", "fixed", "under_investigation"):
        return None, info
    if status == "not_affected" and just and just not in ("na", "—", "n/a"):
        return f"not_affected/{just}", info
    return status, info


def parse_scarva(report: dict | None, text: str) -> str | None:
    state = (report or {}).get("classification_state")
    if not state:
        m = re.search(r"Applicability state:\s*`?([a-z_]+)`?", text)
        state = m.group(1) if m else None
    return state


# ── workspace helpers ─────────────────────────────────────────────────────────


def copy_program(stage_dir: Path, dest: Path) -> Path:
    """The staged program as the agent sees it: files and the one-commit git repo, names kept."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(stage_dir, dest)
    return dest


def _git_repo(path: Path, message: str, tag: str | None = None) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(path), "-c", "user.email=vexds@localhost",
                        "-c", "user.name=vexds", "-c", "commit.gpgsign=false", *args],
                       check=True, capture_output=True, text=True)
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", message)
    if tag:
        git("tag", tag)


def library_source(package: str, version: str) -> Path:
    """The library's PyPI sdist (else its wheel) unpacked as a git repo tagged v<version>,
    cached in <tool cache>/libsrc. Downloaded from the PyPI JSON API and never run."""
    dest = CACHE / "libsrc" / f"{package.lower()}-{version}"
    if (dest / ".git").is_dir():
        return dest
    meta = json.loads(urllib.request.urlopen(
        f"https://pypi.org/pypi/{package}/{version}/json", timeout=60).read())
    files = meta.get("urls") or []
    pick = (next((f for f in files if f["packagetype"] == "sdist"), None)
            or next((f for f in files if f["filename"].endswith(".whl")), None))
    if pick is None:
        raise RuntimeError(f"no sdist or wheel for {package}=={version} on PyPI")
    dl = CACHE / "libsrc" / "_downloads" / pick["filename"]
    dl.parent.mkdir(parents=True, exist_ok=True)
    if not dl.is_file():
        data = urllib.request.urlopen(pick["url"], timeout=120).read()
        if hashlib.sha256(data).hexdigest() != pick["digests"]["sha256"]:
            raise RuntimeError(f"sha256 mismatch for {pick['filename']}")
        dl.write_bytes(data)
    tmp = dest.with_name(dest.name + ".tmp")
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    if pick["filename"].endswith((".tar.gz", ".tgz", ".tar.bz2")):
        with tarfile.open(dl) as tf:
            tf.extractall(tmp, filter="data")
    else:
        with zipfile.ZipFile(dl) as zf:
            for name in zf.namelist():
                if name.startswith("/") or ".." in Path(name).parts:
                    raise RuntimeError(f"unsafe path {name!r} in {pick['filename']}")
            zf.extractall(tmp)
    inner = [p for p in tmp.iterdir()]
    root = inner[0] if len(inner) == 1 and inner[0].is_dir() else tmp
    _git_repo(root, f"{package} {version} from PyPI ({pick['filename']})", tag=f"v{version}")
    shutil.move(str(root), dest)
    shutil.rmtree(tmp, ignore_errors=True)
    return dest


def fetch_hve_core(commit: str) -> Path:
    """hve-core's CVE Analyzer + vex skill at `commit`, cached in <tool cache>/hve-core-<sha12>."""
    dest = CACHE / f"hve-core-{commit[:12]}"
    if all((dest / k).is_file() for k in HVE_FILES):
        return dest
    for key, path in HVE_FILES.items():
        url = f"https://raw.githubusercontent.com/microsoft/hve-core/{commit}/{path}"
        out = dest / key
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(urllib.request.urlopen(url, timeout=60).read())
    return dest


def strip_front_matter(md: str) -> str:
    if md.startswith("---"):
        end = md.find("\n---", 3)
        if end != -1:
            return md[end + 4:].lstrip("\n")
    return md


# ── runner ────────────────────────────────────────────────────────────────────


class AgentCliRunner:
    """Claude Code in Docker per sample (generators.base.GeneratorRunner)."""

    def __init__(self, spec, dataset: Path):
        self.spec = spec
        self.dataset = Path(dataset)
        raw = spec.raw
        self.kind = raw.get("agent")
        if self.kind not in KINDS:
            raise SystemExit(f"{spec.name}: agent must be one of {KINDS}, got {self.kind!r}")
        self.image = raw["image"]
        self.model = raw["model"]
        self.effort = raw.get("effort")
        self.timeout = int(raw.get("timeout", 1200))
        self.run_dir = (self.dataset / "agent_runs" / spec.name).resolve()
        self.mapping = load_mapping(self.kind)
        self.hve_dir: Path | None = None

    # ── environment ───────────────────────────────────────────────────────────

    def build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.update(load_env_file(ENV_FILE))
        return env

    def container_env(self) -> list[str]:
        """`-e` flags: secrets by name only, the model wiring by value."""
        flags: list[str] = []
        for name in FOUNDRY_SECRETS:
            flags += ["-e", name]
        wiring = {
            "CLAUDE_CODE_USE_FOUNDRY": "1",
            "IS_SANDBOX": "1",
            "DISABLE_AUTOUPDATER": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            # Every model slot on the one Foundry deployment, so no background call asks
            # for a deployment the resource does not have.
            "ANTHROPIC_DEFAULT_OPUS_MODEL": self.model,
            "ANTHROPIC_DEFAULT_SONNET_MODEL": self.model,
            "ANTHROPIC_DEFAULT_HAIKU_MODEL": self.model,
            "CLAUDE_CODE_SUBAGENT_MODEL": self.model,
        }
        for k, v in wiring.items():
            flags += ["-e", f"{k}={v}"]
        return flags

    # ── GeneratorRunner protocol ──────────────────────────────────────────────

    def preflight(self) -> None:
        require_docker(self.spec.name)
        problems = []
        if not image_present(self.image):
            problems.append(f"image {self.image} missing: build it as "
                            "src/vexds/evaluate/generators/README.md (Images) says")
        env = self.build_env()
        for name in FOUNDRY_SECRETS:
            if not env.get(name):
                problems.append(f"{name} not set (configs/nat/.env or environment)")
        if self.kind == "hve_core" and not self.spec.raw.get("hve_core_commit"):
            problems.append("hve_core entry needs hve_core_commit")
        if problems:
            raise SystemExit(f"{self.spec.name} preflight failed:\n  - " + "\n  - ".join(problems))

    def setup(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        if self.kind == "hve_core":
            self.hve_dir = fetch_hve_core(self.spec.raw["hve_core_commit"])

    def teardown(self) -> None:
        pass

    # ── per-kind workspaces ───────────────────────────────────────────────────

    def _vexbench(self, sample: dict, prepared, sdir: Path) -> tuple[list[str], list[str], str]:
        work = copy_program(prepared.stage_dir, sdir / "work")
        prompt = (HERE / "vexbench_prompt.txt").read_text().strip().replace(
            "{cve_id}", sample["cve_id"])
        mounts = ["-v", f"{work}:/work", "-w", "/work"]
        flags = ["--effort", self.effort] if self.effort else []
        return mounts, flags, prompt

    def _hve_core(self, sample: dict, prepared, sdir: Path) -> tuple[list[str], list[str], str]:
        work = copy_program(prepared.stage_dir, sdir / "work")
        meta = prepared.meta
        agent = strip_front_matter((self.hve_dir / "agent").read_text())
        prompt = (
            f"{agent}\n\n## Invocation\n\n"
            "Analyze this one CVE against the codebase in /work (the current directory).\n\n"
            "Enriched CVE profile (from the parent orchestrator):\n"
            f"- CVE identifier: {sample['cve_id']}\n"
            f"- Package: pkg:{meta['system']}/{meta['package']}@{meta['package_version']}\n"
            f"- Installed version: {meta['package_version']}\n"
            f"- CWE: {meta.get('cwe') or '—'}\n"
            "- CVSS, advisory URLs and the vulnerable symbol were not supplied: look them up "
            "from public sources as the vex skill's references/cve-data-sources.md describes.\n\n"
            "The `vex` skill is installed at ~/.claude/skills/vex (read its references there). "
            "Return exactly one finding block in the Response Format.\n")
        mounts = ["-v", f"{work}:/work", "-w", "/work",
                  "-v", f"{self.hve_dir / 'skill'}:/tmp/.claude/skills/vex:ro"]
        # The agent file declares tools search/read/web/skill and "make no edits and run
        # no commands": the same restriction in Claude Code's terms. One `=` argument: the
        # flag is variadic and would swallow the prompt.
        flags = ["--disallowedTools=Bash,Edit,Write,NotebookEdit"]
        return mounts, flags, prompt

    def _scarva(self, sample: dict, prepared, sdir: Path) -> tuple[list[str], list[str], str]:
        meta = prepared.meta
        pkg, ver = meta["package"], meta["package_version"]
        ws = sdir / "workspace"
        if ws.exists():
            shutil.rmtree(ws)
        (ws / "analysis").mkdir(parents=True)
        (ws / "notes").mkdir()
        app = copy_program(prepared.stage_dir, ws / "repos" / "app")
        lib = library_source(pkg, ver)
        pdir = (self.dataset / sample["repo_path"]).resolve()
        seed = load_stored_seed(progstore.seed_file_for(pdir).read_text())
        manifest = next((f for f in ("requirements.txt", "requirements.lock")
                         if (app / f).is_file()), "requirements.txt")
        fill = {
            "@@CASE_ID@@": "case-" + hashlib.sha1(sample["sample_id"].encode()).hexdigest()[:8],
            "@@CVE@@": sample["cve_id"],
            "@@TARGET@@": "app",
            "@@TARGET_SCOPE@@": (f"app at its single commit (/workspace/repos/app); a Python "
                                 f"program whose {manifest} pins {pkg}=={ver}"),
            "@@COMPONENT@@": pkg,
            "@@VERSIONS@@": ver,
            "@@SUMMARY@@": " ".join((seed.cve.advisory_text or "").split()),
        }
        goal = (HERE / "scarva_goal.md").read_text()
        if goal.startswith("<!--"):
            goal = goal.split("\n", 1)[1]
        for k, v in fill.items():
            goal = goal.replace(k, v)
        (ws / "GOAL.md").write_text(goal)
        mounts = ["-v", f"{ws / 'GOAL.md'}:/workspace/GOAL.md:ro",
                  "-v", f"{app}:/workspace/repos/app:ro",
                  "-v", f"{lib}:/workspace/repos/{pkg.lower()}:ro",
                  "-v", f"{ws / 'analysis'}:/workspace/analysis",
                  "-v", f"{ws / 'notes'}:/workspace/notes",
                  "-w", "/workspace"]
        return mounts, ["--permission-prompts", "none"], SCARVA_PROMPT

    # ── scoring ───────────────────────────────────────────────────────────────

    def docker_argv(self, sid: str, mounts: list[str], flags: list[str], prompt: str) -> list[str]:
        argv = ["docker", "run", "--rm", "--name", f"vexds-agent-{self.spec.name}-{sid}",
                *self.container_env(), *mounts]
        if self.kind == "scarva":
            argv += [self.image, "claude"]       # SCARVA's image: tini entrypoint, user `user`
        else:
            argv += ["--user", f"{os.getuid()}:{os.getgid()}", self.image]  # entrypoint claude
        return argv + ["-p", "--output-format", "stream-json", "--verbose",
                       "--model", self.model, "--dangerously-skip-permissions",
                       *flags, prompt]

    def score(self, sample: dict, prepared) -> ScoreResult:
        sid = sample["sample_id"]
        sdir = self.run_dir / sid
        sdir.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic()
        try:
            mounts, flags, prompt = getattr(self, "_" + self.kind)(sample, prepared, sdir)
        except Exception as e:                          # workspace could not be built
            return ScoreResult(None, None, None, None, rc=3, elapsed=time.monotonic() - t0,
                               raw_blob={"error": f"workspace: {e!r}"})
        (sdir / "prompt.txt").write_text(prompt)
        argv = self.docker_argv(sid, mounts, flags, prompt)
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout,
                                env=self.build_env())
            out, err, rc = cp.stdout, cp.stderr, cp.returncode
        except subprocess.TimeoutExpired as e:
            subprocess.run(["docker", "rm", "-f", f"vexds-agent-{self.spec.name}-{sid}"],
                           capture_output=True)
            out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
            err, rc = "timeout", -1
        elapsed = time.monotonic() - t0
        (sdir / "result.jsonl").write_text(out)
        (sdir / "stderr.txt").write_text(err or "")
        text, stats = final_text(out)

        info: dict = {}
        if self.kind == "vexbench":
            label, reasoning = parse_vexbench(text)
            info["reasoning"] = (reasoning or "")[:4000]
        elif self.kind == "hve_core":
            label, info = parse_hve(text)
            info["finding"] = text[:6000]
        else:
            rpath = sdir / "workspace" / "analysis" / "report.json"
            try:
                report = json.loads(rpath.read_text()) if rpath.is_file() else None
            except json.JSONDecodeError:
                report = None
            label = parse_scarva(report, text)
            info.update({k: (report or {}).get(k) for k in ("assessment", "confidence", "summary")})
            info["report_json"] = str(rpath) if report else None

        blob = {"agent": self.kind, "model": self.model, "image": self.image, "rc": rc,
                "stats": stats, "elapsed_s": round(elapsed, 1), "run_dir": str(sdir), **info}
        if label is None:
            blob["error"] = (f"no parseable answer (rc={rc}); "
                             f"tail: {(text or err or '')[-300:]}")
            return ScoreResult(None, None, None, None, rc=rc or 2, elapsed=elapsed, raw_blob=blob)
        status, just = map_label(self.mapping, label)
        return ScoreResult(status_raw=label, label_raw=label, mapped_status=status,
                           mapped_justification=just, rc=0, elapsed=elapsed, raw_blob=blob)
