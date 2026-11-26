#!/usr/bin/env python3
r"""OWASP SBOM-VEX-Taint-Analysis runner.

The tool (github.com/OWASP/SBOM-VEX-Taint-Analysis, pinned `source_commit`) reads an SBOM,
looks every component up in OSV/NVD/EPSS, searches the code under --workspace for the
component, and has three agents write a CycloneDX 1.6 VEX. Per sample we give it

  --sbom       a CycloneDX 1.6 SBOM of the program's manifest (one component per
               `name==version` line: the same package facts NAT's manual SBOM carries)
  --workspace  the staged program (read-only)

and read the target CVE's `analysis.state` / `analysis.justification` from its VEX.

Its LLM client speaks the OpenAI API only (VLLM_BASE_URL). Claude on Azure AI Foundry
speaks the Anthropic API, so setup starts a LiteLLM proxy (pinned image) on a private
Docker network and the tool talks to it; the proxy holds the Foundry key (passed by name).
Qdrant (its RAG of past signed rulings) is not started: the tool then answers "no past
decisions", which is right for a benchmark run.

The tool falls back to a rule-based VEX when the LLM errors or times out
("Deterministic Evidence-Based Synthesis": affected iff the package name occurs in the
code). That VEX is what a user of the tool gets, so it is scored as the tool's answer and
marked (`raw_output.fallback`), never dropped: dropping it graded each version on a different
set of samples (Jawed, 2026-11-25). VEXDS_OWASP_REUSE=1 re-reads the runs already made (their
owasp.log and VEX in the run dir) instead of running the tool, to apply such a change to them.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.nat.runner import ENV_FILE, load_env_file
from vexds.evaluate.generators.staging import (CACHE, LeakError, image_present, load_mapping,
                                               map_label, require_docker, tool_view)
from vexds.store import progstore

log = logging.getLogger("owasp_sbomvex.runner")

HERE = Path(__file__).resolve().parent
FOUNDRY_SECRETS = ("ANTHROPIC_FOUNDRY_RESOURCE", "ANTHROPIC_FOUNDRY_API_KEY")
NETWORK = "vexds-owasp"
#: The log line of the rule-based fallback (MultiAgentVexPipeline.cs), written only when the
#: rule-based VEX replaces the LLM's: after an aborted LLM workflow, or agent output that
#: failed the tool's own CycloneDX check on every attempt. "LLM Endpoint Notice" is not one:
#: it marks one failed attempt, and a patched tool retries after it (a later attempt can pass).
FALLBACK_MARKERS = ("Synthesizing CycloneDX 1.6 VEX verdicts from collected",)
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([^\s;#]+)")


def manifest_sbom(requirements: str) -> dict:
    """A CycloneDX 1.6 SBOM with one library component per pinned `name==version` line."""
    comps = []
    for line in requirements.splitlines():
        m = _REQ.match(line)
        if m:
            name, ver = m.group(1).lower(), m.group(2)
            comps.append({"type": "library", "bom-ref": f"pkg:pypi/{name}@{ver}",
                          "name": name, "version": ver, "purl": f"pkg:pypi/{name}@{ver}",
                          "scope": "required"})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "app"}},
            "components": comps}


def seed_library(dataset: Path, sample: dict) -> str | None:
    """The seed's vulnerable library as a normalised PyPI name, from the seed.json next to the
    sample's program (`library.purl`, e.g. pkg:pypi/PyYAML -> pyyaml)."""
    seed_json = progstore.seed_dir_of((Path(dataset) / sample["repo_path"]).resolve()) / "seed.json"
    try:
        purl = json.loads(seed_json.read_text())["library"]["purl"]
    except (OSError, KeyError, ValueError):
        return None
    return pep503(purl.split("/")[-1].split("@")[0])


def pep503(name: str) -> str:
    """A PyPI name normalised as PEP 503 does (PyYAML, pdfminer.six -> pyyaml, pdfminer-six)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def osv_aliases(vuln_id: str) -> list[str] | None:
    """OSV's aliases of one record (CVE-, GHSA-, PYSEC-), cached in <tool cache>/osv-aliases;
    [] for an id OSV does not know (404, cached), None when OSV could not be asked (not cached)."""
    path = CACHE / "osv-aliases" / f"{vuln_id}.json"
    if not path.is_file():
        try:
            doc = json.loads(urllib.request.urlopen(
                f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=30).read())
            aliases = doc.get("aliases") or []
        except urllib.error.HTTPError as e:
            if e.code != 404:
                return None
            aliases = []
        except Exception:                               # offline
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(aliases))
    return json.loads(path.read_text())


def cve_aliases(cve_id: str) -> set[str]:
    """The CVE and its OSV aliases (GHSA-/PYSEC-), as OSV files them under the CVE id."""
    return {cve_id, *(osv_aliases(cve_id) or [])}


def target_ids(cve_id: str, vex: dict) -> set[str]:
    """The ids that name the target CVE in this VEX: the CVE's own aliases, plus every entry
    id whose OSV record lists the CVE as an alias. The tool writes the GHSA/PYSEC id it got
    from OSV's package query, and OSV does not always file a record under the CVE id itself
    (CVE-2026-45369: no record by that id, but GHSA-33p6-5jxp-p3x4 lists it), so the lookup
    by the CVE alone can miss the tool's answer and score a not_found."""
    ids = cve_aliases(cve_id)
    for v in vex.get("vulnerabilities") or []:
        vid = v.get("id")
        if vid and vid not in ids and cve_id in (osv_aliases(vid) or []):
            ids |= {vid, *(osv_aliases(vid) or [])}
    return ids


def vex_label(vex: dict, ids: set[str]) -> tuple[str, dict | None]:
    """Label 'state' or 'not_affected/<justification>' of the first VEX entry about `ids`."""
    for v in vex.get("vulnerabilities") or []:
        if v.get("id") not in ids:
            continue
        a = v.get("analysis") or {}
        state = (a.get("state") or "").lower()
        just = (a.get("justification") or "").lower()
        if state == "not_affected" and just:
            return f"not_affected/{just}", v
        return state or "missing_state", v
    return "not_found", None


class OwaspSbomVexRunner:
    """OWASP SBOM-VEX per sample (generators.base.GeneratorRunner): Claude via a LiteLLM proxy,
    or, when the entry has `llm.base_url`, an OpenAI-compatible server the tool talks to
    directly (the local vLLM of the nat3 Gemma entries: `docker_network` + `llm.base_url`,
    key `EMPTY`), with no proxy and no secret.

    Native mode, for a host without Docker (Panther's GPU nodes): in direct mode,
    `VEXDS_OWASP_DLL` (the tool built from the same `source_commit` with `dotnet publish`)
    runs it as `$VEXDS_DOTNET <dll> analyse ...` instead of `docker run`, same arguments and
    environment; `VEXDS_OWASP_BASE_URL` overrides the entry's `llm.base_url` (the server on
    the same node, e.g. http://127.0.0.1:8000/v1)."""

    def __init__(self, spec, dataset: Path):
        self.spec = spec
        self.dataset = Path(dataset)
        raw = spec.raw
        self.image = raw["image"]
        llm = raw.get("llm") or {}
        self.base_url = llm.get("base_url")            # set: direct mode, no proxy
        self.native_dll = os.environ.get("VEXDS_OWASP_DLL") if self.base_url else None
        self.dotnet = os.environ.get("VEXDS_DOTNET", "dotnet")
        if self.base_url and os.environ.get("VEXDS_OWASP_BASE_URL"):
            self.base_url = os.environ["VEXDS_OWASP_BASE_URL"]
        self.network = raw.get("docker_network", NETWORK)
        self.proxy_image = raw.get("proxy_image")
        self.model = llm.get("model") or raw["model"]
        self.timeout = int(raw.get("timeout", 1800))
        self.sbom_scope = raw.get("sbom", "closure")      # closure | library (#155 defect #11)
        self.reuse = os.environ.get("VEXDS_OWASP_REUSE") == "1"   # re-read stored runs, run nothing
        self.run_dir = (self.dataset / "agent_runs" / spec.name).resolve()
        self.proxy = f"vexds-litellm-{spec.name}"
        self.mapping = load_mapping("owasp_sbomvex")
        # The proxy's key, fresh per run: the proxy refuses to start without one, and the
        # tool sends it as its OpenAI key. Passed by name only, like the Foundry key.
        self.proxy_key = "sk-" + secrets.token_hex(24)

    def build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.base_url:
            env["OPENAI_API_KEY"] = "EMPTY"
            return env
        env.update(load_env_file(ENV_FILE))
        if env.get("ANTHROPIC_FOUNDRY_RESOURCE"):
            env["FOUNDRY_ANTHROPIC_BASE"] = (
                f"https://{env['ANTHROPIC_FOUNDRY_RESOURCE']}.services.ai.azure.com/anthropic")
        env["LITELLM_MASTER_KEY"] = env["OPENAI_API_KEY"] = self.proxy_key
        return env

    def preflight(self) -> None:
        if self.reuse:
            return                  # re-reads stored runs: no tool, no model, no Docker
        if self.native_dll:
            if not Path(self.native_dll).is_file():
                raise SystemExit(f"{self.spec.name}: VEXDS_OWASP_DLL={self.native_dll} does not exist")
            if subprocess.run([self.dotnet, "--list-runtimes"], capture_output=True).returncode != 0:
                raise SystemExit(f"{self.spec.name}: {self.dotnet} does not run (VEXDS_DOTNET)")
            return
        require_docker(self.spec.name)
        problems = []
        for img in (self.image,) if self.base_url else (self.image, self.proxy_image):
            if not image_present(img):
                problems.append(f"image {img} missing: see src/vexds/evaluate/generators/README.md (Images)")
        if self.base_url:
            if subprocess.run(["docker", "network", "inspect", self.network],
                              capture_output=True).returncode != 0:
                problems.append(f"docker network {self.network} missing: start the model server "
                                "first (generators/nat3/README.md)")
        else:
            env = self.build_env()
            for name in FOUNDRY_SECRETS:
                if not env.get(name):
                    problems.append(f"{name} not set (configs/nat/.env or environment)")
        if problems:
            raise SystemExit(f"{self.spec.name} preflight failed:\n  - " + "\n  - ".join(problems))

    def setup(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        if self.base_url:
            return
        if subprocess.run(["docker", "network", "inspect", NETWORK],
                          capture_output=True).returncode != 0:
            subprocess.run(["docker", "network", "create", NETWORK], check=True,
                           capture_output=True)
        cfg = self.run_dir / "litellm.yaml"
        cfg.write_text(
            "model_list:\n"
            f"  - model_name: {self.model}\n"
            "    litellm_params:\n"
            f"      model: anthropic/{self.model}\n"
            "      api_base: os.environ/FOUNDRY_ANTHROPIC_BASE\n"
            "      api_key: os.environ/ANTHROPIC_FOUNDRY_API_KEY\n"
            "litellm_settings:\n"
            "  drop_params: true\n")
        subprocess.run(["docker", "rm", "-f", self.proxy], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", self.proxy, "--network", NETWORK,
                        "-e", "ANTHROPIC_FOUNDRY_API_KEY", "-e", "FOUNDRY_ANTHROPIC_BASE",
                        "-e", "LITELLM_MASTER_KEY",
                        "-v", f"{cfg}:/app/litellm.yaml:ro", self.proxy_image,
                        "--config", "/app/litellm.yaml", "--port", "4000"],
                       check=True, capture_output=True, text=True, env=self.build_env())
        probe = ("import urllib.request;"
                 "urllib.request.urlopen('http://localhost:4000/health/liveliness', timeout=3)")
        for _ in range(60):
            if subprocess.run(["docker", "exec", self.proxy, "python", "-c", probe],
                              capture_output=True).returncode == 0:
                return
            time.sleep(2)
        logs = subprocess.run(["docker", "logs", "--tail", "30", self.proxy],
                              capture_output=True, text=True)
        raise SystemExit(f"LiteLLM proxy did not come up:\n{logs.stdout}{logs.stderr}")

    def teardown(self) -> None:
        if not self.base_url:
            subprocess.run(["docker", "rm", "-f", self.proxy], capture_output=True)

    def score(self, sample: dict, prepared) -> ScoreResult:
        sid = sample["sample_id"]
        sdir = self.run_dir / sid
        io = sdir / "io"
        io.mkdir(parents=True, exist_ok=True)
        t0 = time.monotonic()
        out = io / "out.vex.json"
        if self.reuse:
            # Re-read a run this generator already made (its owasp.log and out.vex.json in
            # the run dir), with no tool and no model call: how a changed reading (e.g. a
            # fallback scored as the tool's answer) is applied to runs already made.
            log_file = sdir / "owasp.log"
            if not log_file.is_file():
                return ScoreResult(None, None, None, None, rc=6, elapsed=0.0,
                                   raw_blob={"error": f"reuse: no stored run in {sdir}"})
            log_text = log_file.read_text()
            rc = 0 if out.is_file() else 1
            sbom_file = io / "sbom.json"
            sbom = json.loads(sbom_file.read_text()) if sbom_file.is_file() else {"components": []}
        else:
            try:
                work = tool_view(sample, self.dataset, prepared.stage_dir, sdir / "work")
            except LeakError as e:
                return ScoreResult(None, None, None, None, rc=5, elapsed=time.monotonic() - t0,
                                   raw_blob={"error": str(e)})
            # The pinned closure first: a transitive project's requirements.txt names only its
            # path dependency (./deps/<M>).
            manifest = next((work / f for f in ("requirements.lock", "requirements.txt")
                             if (work / f).is_file()), None)
            sbom = manifest_sbom(manifest.read_text() if manifest else "")
            if self.sbom_scope == "library":
                # #155 defect #11: the tool cuts its prompt after a fixed length, so with the whole
                # pinned closure the vulnerable library can be cut off. Keep only its component, as
                # a user checking one CVE would; its version is the pin the manifest declares.
                lib = seed_library(self.dataset, sample)
                sbom["components"] = [c for c in sbom["components"] if lib and pep503(c["name"]) == lib]
            (io / "sbom.json").write_text(json.dumps(sbom, indent=2))
            out = io / "out.vex.json"
            out.unlink(missing_ok=True)
            env, cwd = self.build_env(), None
            if self.native_dll:
                # Run inside the view with --workspace ., so the paths the tool quotes are the same
                # relative ones as under /work in the container (no dataset path reaches the prompt);
                # the SBOM and the output stay outside the workspace, as in the container.
                home = sdir / "home"
                home.mkdir(exist_ok=True)
                env.update({"VLLM_BASE_URL": self.base_url, "LLM_MODEL": self.model,
                            "QDRANT_URL": "http://127.0.0.1:9", "HOME": str(home),
                            "DOTNET_CLI_TELEMETRY_OPTOUT": "1"})
                argv = [self.dotnet, self.native_dll, "analyse", "--sbom", str(io / "sbom.json"),
                        "--output", str(out), "--workspace", "."]
                cwd = work
            else:
                argv = ["docker", "run", "--rm", "--name", f"vexds-owasp-{self.spec.name}-{sid}",
                        "--network", self.network if self.base_url else NETWORK,
                        "--user", f"{os.getuid()}:{os.getgid()}",
                        "-e", f"VLLM_BASE_URL={self.base_url or f'http://{self.proxy}:4000/v1'}",
                        "-e", f"LLM_MODEL={self.model}", "-e", "OPENAI_API_KEY",
                        "-e", "QDRANT_URL=http://127.0.0.1:9", "-e", "HOME=/tmp",
                        "-v", f"{work}:/work:ro", "-v", f"{io}:/io",
                        self.image, "analyse", "--sbom", "/io/sbom.json",
                        "--output", "/io/out.vex.json", "--workspace", "/work"]
            try:
                cp = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout,
                                    env=env, cwd=cwd)
                log_text, rc = cp.stdout + cp.stderr, cp.returncode
            except subprocess.TimeoutExpired:
                if not self.native_dll:
                    subprocess.run(["docker", "rm", "-f", f"vexds-owasp-{self.spec.name}-{sid}"],
                                   capture_output=True)
                log_text, rc = "timeout", -1
            (sdir / "owasp.log").write_text(log_text)
        elapsed = time.monotonic() - t0
        blob = {"image": self.native_dll or self.image, "model": self.model,
                "base_url": self.base_url, "rc": rc, "run_dir": str(sdir),
                "elapsed_s": round(elapsed, 1), "sbom_components": len(sbom["components"])}
        fallback = [m for m in FALLBACK_MARKERS if m in log_text]
        if fallback:
            # The tool's own rule-based VEX replaced the LLM's (its output failed the tool's
            # check, or the LLM errored): that VEX is what a user of the tool gets, so it is
            # scored as the tool's answer and marked, never dropped (Jawed, 2026-11-25). Dropping
            # it graded each version on a different set of samples.
            blob["fallback"] = fallback[0]
            blob["log_tail"] = log_text[-800:]
        if self.reuse:
            blob["reused"] = True
        if rc != 0 or not out.is_file():
            blob["error"] = f"no VEX written (rc={rc})"
            blob["log_tail"] = log_text[-800:]
            return ScoreResult(None, None, None, None, rc=rc or 1, elapsed=elapsed, raw_blob=blob)
        vex = json.loads(out.read_text())
        ids = target_ids(sample["cve_id"], vex)
        label, entry = vex_label(vex, ids)
        status, just = map_label(self.mapping, label)
        blob.update({"matched_ids": sorted(ids), "entry": entry})
        return ScoreResult(status_raw=label, label_raw=label, mapped_status=status,
                           mapped_justification=just, rc=0, elapsed=elapsed, raw_blob=blob)
