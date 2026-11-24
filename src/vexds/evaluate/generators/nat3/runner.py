#!/usr/bin/env python3
r"""Runner for NVIDIA's vulnerability-analysis 3.0.0 (registry `tool: nat3`).

One sample = one clean image (nat3.images), flattened to a rootfs, scanned for leaks,
then analysed by a fresh `vuln-analysis:3.0.0` container started for that sample
alone, with a fresh work dir: no stage cache, image cache, HOME or output survives
from one sample to the next, so no verdict can leak from a parent to its mutants
(the CVE research is therefore repeated per sample; that is the price).

The blueprint is the entry's `image` (3.0.0 by default; an entry with `blueprint_source:`
names the repo + commit its image was built from, checked through the image label
COMMIT_LABEL; one with `blueprint_patch:` also names the vexds patch applied on top,
checked through PATCH_LABEL) and its base config the entry's `blueprint_config` (config.yml by default).
A config whose VEX categorizer answers in the CISA vocabulary (`vocabulary: cisa`, PR #218)
is mapped by map_cisa; the 3.0.0 CycloneDX-style labels by nat3_cisa_mapping.json.

The model backend is the registry entry's `llm:` block, applied to every NAT role
(the blueprint's NVIDIA defaults when absent). Secrets stay in configs/nat/.env and
reach the container as environment variables only; the generated NAT config names
the variables, never their values. An entry's `env:` passes non-secret settings by value
(the *-searxng entries point Tavily at the local shim, tavily_shim.py, with a dummy key per
sample), and `requires_containers:` names services preflight wants running.

Per sample, under <dataset>/nat3_runs/<run_id>/<opaque>/: input.json, the NAT log,
the four Markdown reports and the VEX JSON (outputs/), usage.jsonl (one line per
LiteLLM call). <run_id>/manifest.json maps each opaque id to its sample (host only).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.nat.runner import ENV_FILE, load_env_file
from vexds.evaluate.generators.nat3 import images
from vexds.paths import REPO_ROOT, RESOURCES
from vexds.store import db as dbmod

log = logging.getLogger("nat3.runner")

#: The blueprint's configs inside its image; a registry entry picks one with
#: `blueprint_config:` (default config.yml, the 3.0.0 runs).
BLUEPRINT_CONFIG_DIR = "/workspace/src/vuln_analysis/configs"
BLUEPRINT_CONFIG = f"{BLUEPRINT_CONFIG_DIR}/config.yml"
#: Image label holding the blueprint commit an image was built from (see the README).
COMMIT_LABEL = "vexds.blueprint.commit"
#: Image label holding the sha256 of the vexds patch applied on top of that commit (an
#: entry's `blueprint_patch:`, e.g. configs/nat/pep503/: the pre-triage PEP 503 name fix).
PATCH_LABEL = "vexds.blueprint.patch"
RUN_TIMEOUT = int(os.environ.get("VEXDS_NAT3_TIMEOUT", "3600"))
#: 3.0.0's own mapping to the CISA vocabulary (labels + exploitability verdict). The 2.x
#: rows keep cisa_mapping.json; see the decision page's Mapping section.
NAT3_MAPPING_PATH = RESOURCES / "nat3_cisa_mapping.json"

#: Mounted as sitecustomize into the NAT container. It gives LiteLLM its own retries
#: (with backoff, so a rate-limited endpoint is waited for rather than failed) and
#: appends one JSON line per LiteLLM call (model, prompt and completion tokens) to
#: $NAT3_USAGE_FILE. LiteLLM calls the logger with keyword arguments.
USAGE_HOOK = r'''
import json, os
if os.environ.get("NAT3_USAGE_FILE"):
    try:
        import litellm
        from litellm.integrations.custom_logger import CustomLogger

        litellm.num_retries = int(os.environ.get("NAT3_LITELLM_RETRIES", "8"))

        class _Usage(CustomLogger):
            def _write(self, kwargs, response_obj):
                u = getattr(response_obj, "usage", None)
                if u is None:
                    return
                rec = {"model": kwargs.get("model"),
                       "prompt_tokens": getattr(u, "prompt_tokens", None),
                       "completion_tokens": getattr(u, "completion_tokens", None)}
                with open(os.environ["NAT3_USAGE_FILE"], "a") as f:
                    f.write(json.dumps(rec) + "\n")

            def log_success_event(self, kwargs, response_obj, start_time, end_time):
                self._write(kwargs, response_obj)

            async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
                self._write(kwargs, response_obj)

        litellm.callbacks = [*(litellm.callbacks or []), _Usage()]
    except Exception:
        pass
'''

#: NAT's own retry wrapper (RetryMixin) on every role we replace: a hosted endpoint's
#: rate limit must cost time, not a sample.
RETRY = {"do_auto_retry": True, "num_retries": 10,
         "retry_on_status_codes": [429, 500, 502, 503, 504, 529],
         "retry_on_errors": ["RateLimit", "Rate limit", "Too Many Requests", "overloaded",
                             "Service Unavailable", "Internal Server Error"]}


def nat3_config(base: dict, llm: dict | None, run_tag: str) -> dict:
    """The NAT config for a run: the blueprint's, with every LLM role on `llm` (when
    given), the stage-cache namespaces made run-specific, and outputs under /work."""
    cfg = json.loads(json.dumps(base))
    if llm:
        for name, role in list(cfg["llms"].items()):
            new = {"_type": llm.get("provider", "litellm"),
                   "model_name": llm["model"],
                   "base_url": "${NAT3_LLM_BASE_URL}",
                   # a local endpoint (vLLM) takes no key, but LiteLLM wants one
                   "api_key": ("${" + llm["api_key_env"] + "}" if llm.get("api_key_env")
                               else "EMPTY"),
                   "max_tokens": min(int(role.get("max_tokens", 4096)),
                                     int(llm.get("max_tokens_cap", 32000))),
                   **RETRY}
            if not llm.get("drop_sampling", True):
                for k in ("temperature", "top_p"):
                    if k in role:
                        new[k] = role[k]
            cfg["llms"][name] = new
    wf = cfg["workflow"]
    wf["cache_namespace"] = f"vexds-{run_tag}"
    wf["cache_stage_namespaces"] = {k: f"vexds-{run_tag}-{k}"
                                    for k in (wf.get("cache_stage_namespaces") or {})}
    wf["output_dir"] = "/work/outputs"
    return cfg


def map_verdict(mapping: dict, status: str | None, label: str | None,
                verdict: str | None = None) -> tuple[str, str | None]:
    """3.0.0's (status, justification, exploitability verdict) -> the scored vocabulary,
    through nat3_cisa_mapping.json: its verdict rules first, then the label. Unknown -> Off."""
    if not status:
        return "Off", "Off"
    label = mapping["cyclonedx_aliases"].get(label or "", label)
    if status == "affected" and label in (None, "vulnerable"):
        return "affected", None
    # NAT copies the verdict from its report's Markdown table, so it is matched by prefix
    # ("NOT APPLICABLE (package absent)" is still NOT APPLICABLE).
    verdict = " ".join((verdict or "").upper().split())
    for rule in mapping["verdict_rules"]:
        if ((rule["label"], rule["status"]) == (label, status)
                and verdict.startswith(rule["exploitability_verdict"])):
            return rule["status"], rule["justification"]
    entry = mapping["label_to_cisa"].get(label or "")
    if entry is None or entry.get("status") != status:
        return "Off", "Off"
    return entry["status"], entry["justification"]


#: CISA's not_affected justifications. A blueprint run with `vocabulary: cisa` (PR #218)
#: or the CISA categorizer prompts (recategorize) answer in them directly.
CISA_JUSTIFICATIONS = frozenset({
    "component_not_present", "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"})
#: The mapping id stored with a row whose answer was already in the CISA vocabulary.
CISA_MAPPING_ID = "cisa-direct@2026-11-15"


def map_cisa(status: str | None, label: str | None) -> tuple[str, str | None]:
    """A CISA-vocabulary (status, justification) -> the scored vocabulary. Unknown -> Off.
    `affected` takes the justification "none"; `fixed` and `under_investigation` (the
    abstention) have no scored counterpart and map to Off."""
    label = (label or "").strip().strip("`").lower()
    if status == "affected":
        return ("affected", None) if label in ("", "none") else ("Off", "Off")
    if status == "not_affected" and label in CISA_JUSTIFICATIONS:
        return "not_affected", label
    return "Off", "Off"


def blueprint_config_path(raw: dict) -> str:
    """The base config inside the image: the entry's `blueprint_config` (a file name in
    the blueprint's configs dir), config.yml when absent."""
    return f"{BLUEPRINT_CONFIG_DIR}/{raw.get('blueprint_config', 'config.yml')}"


def vocabulary_of(cfg: dict) -> str:
    """The VEX categorizer's label vocabulary in a NAT config: `cisa` (PR #218's option)
    or the blueprint default `cyclonedx`."""
    return ((cfg.get("functions") or {}).get("vex_categorizer") or {}).get(
        "vocabulary", "cyclonedx")


def load_mapping() -> dict:
    m = json.loads(NAT3_MAPPING_PATH.read_text())
    if not m.get("frozen"):
        raise SystemExit(f"CISA mapping {NAT3_MAPPING_PATH} not frozen; refusing to score")
    return m


def mapping_id(mapping: dict) -> str:
    """Which mapping scored a row, stored in its raw_output so a remap is traceable."""
    return f"{NAT3_MAPPING_PATH.name}@{mapping['frozen_at']}"


def parse_workflow_result(log_text: str) -> dict | None:
    """The PipelineResult NAT prints after `Workflow Result:` (ANSI colours stripped)."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", log_text)
    i = text.rfind("Workflow Result:")
    if i < 0:
        return None
    for line in text[i:].splitlines()[1:]:
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                return None
    return None


def usage_totals(path: Path) -> dict:
    calls = prompt = completion = 0
    if Path(path).is_file():
        for line in Path(path).read_text().splitlines():
            rec = json.loads(line)
            calls += 1
            prompt += rec.get("prompt_tokens") or 0
            completion += rec.get("completion_tokens") or 0
    return {"llm_calls": calls, "prompt_tokens": prompt, "completion_tokens": completion}


@dataclass
class PreparedTarget:
    sample_id: str
    opaque: str
    image_tag: str
    image_digest: str
    work: Path
    host_input_path: Path
    container_input_relpath: str = "input.json"


class Nat3Runner:
    """GeneratorRunner for `tool: nat3` (see vexds.evaluate.generators.base)."""

    def __init__(self, spec, dataset: Path, run_id: str | None = None):
        self.spec = spec
        self.dataset = Path(dataset)
        self.image = spec.raw.get("image", "vuln-analysis:3.0.0")
        self.llm = spec.raw.get("llm")
        self.vocabulary = "cyclonedx"          # set from the run's config in setup()
        self.run_id = run_id or os.environ.get("VEXDS_NAT3_RUN_ID") or (
            _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-"
            + secrets.token_hex(3))
        self.run_dir = self.dataset / "nat3_runs" / self.run_id
        self._cisa: dict | None = None
        self._conn = None

    # ── environment ───────────────────────────────────────────────────────────

    def _secret_names(self) -> list[str]:
        names = list(self.spec.raw.get("secrets") or [])
        if self.llm and self.llm.get("api_key_env"):
            names.append(self.llm["api_key_env"])
        return sorted(set(names))

    def build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.update(load_env_file(ENV_FILE))
        if self.llm and self.llm.get("base_url"):
            env["NAT3_LLM_BASE_URL"] = re.sub(r"\$\{(\w+)\}", lambda m: env.get(m.group(1), ""),
                                              self.llm["base_url"])
        return env

    # ── GeneratorRunner protocol ──────────────────────────────────────────────

    def preflight(self) -> None:
        problems = []
        src = self.spec.raw.get("blueprint_source")
        where = (f"{src['repo']} at {src['commit']}" if src
                 else f"the blueprint tag {self.spec.raw.get('blueprint_tag', '3.0.0')}")
        cp = subprocess.run(["docker", "image", "inspect", "-f",
                             '{{index .Config.Labels "' + COMMIT_LABEL + '"}}', self.image],
                            capture_output=True, text=True)
        if cp.returncode != 0:
            problems.append(f"image {self.image} missing: build it from {where} "
                            "(see src/vexds/evaluate/generators/nat3/README.md)")
        elif src and cp.stdout.strip() != src["commit"]:
            problems.append(f"image {self.image} has {COMMIT_LABEL}={cp.stdout.strip()!r}, "
                            f"not {src['commit']}: rebuild it from {where} (README)")
        if cp.returncode == 0:
            problems += self._patch_problems()
        env = self.build_env()
        for name in self._secret_names():
            if not env.get(name):
                problems.append(f"{name} not set (configs/nat/.env or environment)")
        for name in self.spec.raw.get("requires_containers") or []:   # e.g. SearXNG + shim
            cp = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                                capture_output=True, text=True)
            if cp.stdout.strip() != "true":
                problems.append(f"container {name} is not running: start it (README, web search)")
        if not (self.dataset / "vexds.db").is_file():
            problems.append(f"no vexds.db in {self.dataset}")
        if problems:
            raise SystemExit("nat3 preflight failed:\n  - " + "\n  - ".join(problems))

    def _patch_problems(self) -> list[str]:
        """An entry with `blueprint_patch: {file, sha256}` runs an image built with exactly
        that patch: the file must still hash to `sha256` (a changed patch is a new entry)
        and the image's PATCH_LABEL must say the same."""
        patch = self.spec.raw.get("blueprint_patch")
        if not patch:
            return []
        problems = []
        path = REPO_ROOT / patch["file"]
        have = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        if have != patch["sha256"]:
            problems.append(f"{patch['file']} has sha256 {have}, the entry says "
                            f"{patch['sha256']}: a changed patch needs a new entry")
        cp = subprocess.run(["docker", "image", "inspect", "-f",
                             '{{index .Config.Labels "' + PATCH_LABEL + '"}}', self.image],
                            capture_output=True, text=True)
        if cp.stdout.strip() != patch["sha256"]:
            problems.append(f"image {self.image} has {PATCH_LABEL}={cp.stdout.strip()!r}, not "
                            f"{patch['sha256']}: rebuild it with {patch['file']} (README)")
        return problems

    def setup(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        base = yaml.safe_load(subprocess.run(
            ["docker", "run", "--rm", "--entrypoint", "cat", self.image,
             blueprint_config_path(self.spec.raw)],
            capture_output=True, text=True, check=True).stdout)
        cfg = nat3_config(base, self.llm, self.run_id.lower())
        self.vocabulary = vocabulary_of(cfg)
        (self.run_dir / "nat-config.yml").write_text(yaml.safe_dump(cfg, sort_keys=False))
        (self.run_dir / "hooks").mkdir(exist_ok=True)
        (self.run_dir / "hooks" / "sitecustomize.py").write_text(USAGE_HOOK)
        self._conn = dbmod.connect(self.dataset / "vexds.db")
        log.info("nat3 run %s -> %s", self.run_id, self.run_dir)

    def teardown(self) -> None:
        if self._conn is not None:
            self._conn.close()

    def _manifest_add(self, opaque: str, sample_id: str) -> None:
        path = self.run_dir / "manifest.json"
        doc = json.loads(path.read_text()) if path.is_file() else {
            "run_id": self.run_id, "generator": self.spec.name,
            "generator_version": self.spec.generator_version, "samples": {}}
        doc["samples"][opaque] = sample_id
        path.write_text(json.dumps(doc, indent=1))

    def prepare(self, sample: dict) -> PreparedTarget:
        """Build the sample's clean image, flatten and scan it, write NAT's input."""
        img = images.build_image(self.dataset, sample)
        work = self.run_dir / img.opaque
        if work.exists():
            shutil.rmtree(work)
        (work / "outputs").mkdir(parents=True)
        rootfs, cfg = images.export_rootfs(img.tag, work / "target")
        seed_id = images.seed_id_of(self._conn, sample["sample_id"]) if self._conn else None
        problems = images.scan_rootfs(rootfs, cfg, img.tag, images.leak_tokens(sample, seed_id))
        if problems:
            raise SystemExit(f"{sample['sample_id']}: image leaks the label, refusing to run:\n  "
                             + "\n  ".join(problems))
        repo, tag = img.tag.rsplit(":", 1)
        vuln = {"vuln_id": sample["cve_id"]}
        package, _system = images.biv.purl_to_pkg(sample["library_purl"])
        if package:
            vuln["package_hint"] = package
        if sample.get("library_version"):
            vuln["version_hint"] = sample["library_version"]
        nat_input = {"vulns": [vuln], "image_name": repo, "image_tag": tag,
                     "filesystem_path": "/work/rootfs",
                     "image_config_path": "/work/config.json",
                     "skip_web_research": bool(self.spec.raw.get("skip_web_research", True)),
                     "output_dir": "/work/outputs", "cache": False}
        inp = work / "input.json"
        inp.write_text(json.dumps(nat_input, indent=1))
        self._manifest_add(img.opaque, sample["sample_id"])
        return PreparedTarget(sample_id=sample["sample_id"], opaque=img.opaque,
                              image_tag=img.tag, image_digest=img.digest, work=work,
                              host_input_path=inp)

    def container_name(self, opaque: str) -> str:
        # The run id keeps two runs on the same sample (e.g. two models side by side) apart.
        return f"vexds-nat3-{self.run_id.lower()}-{opaque}"

    def docker_argv(self, t: PreparedTarget) -> list[str]:
        envs = ["HOME=/work/home", "NAT3_USAGE_FILE=/work/usage.jsonl",
                "PYTHONPATH=/hooks",
                "VULN_ANALYSIS_STAGE_CACHE=/work/cache/stages",
                "VULN_ANALYSIS_IMAGE_CACHE=/work/cache/images"]
        # The entry's `env:` holds settings, not secrets, so they go by value; `{opaque}` and
        # `{nonce}` make one value per sample run (the search shim's per-sample cap key).
        nonce = secrets.token_hex(4)
        envs += [f"{k}={str(v).format(opaque=t.opaque, nonce=nonce)}"
                 for k, v in sorted((self.spec.raw.get("env") or {}).items())]
        names = [n for n in self._secret_names() + (["NAT3_LLM_BASE_URL"] if self.llm else [])
                 if n not in (self.spec.raw.get("env") or {})]
        argv = ["docker", "run", "--rm", "--name", self.container_name(t.opaque),
                "--user", f"{os.getuid()}:{os.getgid()}"]
        for e in envs:
            argv += ["-e", e]
        for n in names:                      # values come from the process env, never argv
            argv += ["-e", n]
        if self.spec.raw.get("docker_network"):  # a local model server's Docker network
            argv += ["--network", self.spec.raw["docker_network"]]
        argv += ["-v", f"{t.work}:/work",
                 "-v", f"{t.work / 'target' / 'rootfs'}:/work/rootfs:ro",
                 "-v", f"{t.work / 'target' / 'config.json'}:/work/config.json:ro",
                 "-v", f"{self.run_dir / 'nat-config.yml'}:/nat/config.yml:ro",
                 "-v", f"{self.run_dir / 'hooks'}:/hooks:ro",
                 "--entrypoint", "nat", self.image,
                 "run", "--config_file", "/nat/config.yml", "--input_file", "/work/input.json"]
        return argv

    def _mapping(self) -> dict:
        if self._cisa is None:
            self._cisa = load_mapping()
        return self._cisa

    def score(self, sample: dict, prepared: PreparedTarget) -> ScoreResult:
        t = prepared
        for d in ("home", "cache"):
            (t.work / d).mkdir(exist_ok=True)
        t0 = time.monotonic()
        try:
            cp = subprocess.run(self.docker_argv(t), env=self.build_env(), capture_output=True,
                                text=True, timeout=RUN_TIMEOUT)
            rc, out = cp.returncode, (cp.stdout or "") + (cp.stderr or "")
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", self.container_name(t.opaque)],
                           capture_output=True)
            rc, out = -1, f"timeout after {RUN_TIMEOUT}s"
        elapsed = time.monotonic() - t0
        (t.work / "nat-run.log").write_text(out)
        shutil.rmtree(t.work / "target" / "rootfs", ignore_errors=True)   # ~150 MB each

        result = parse_workflow_result(out) or {}
        vex = {}
        for f in sorted((t.work / "outputs" / "vex_results").glob("*.json")):
            vex = json.loads(f.read_text())
        status, label = vex.get("status"), vex.get("justification")
        stages = {}
        for r in result.get("results") or []:
            for stage in ("cve_researcher", "exploitability_analyzer", "vex_categorizer"):
                s = r.get(stage) or {}
                stages[stage] = {k: s.get(k) for k in ("success", "llm_call_count",
                                                       "tool_call_count", "error")}
        ca = result.get("container_analyzer") or {}
        stages["container_analyzer"] = {k: ca.get(k) for k in ("success", "llm_call_count",
                                                               "tool_call_count", "error")}
        raw_blob = {
            "returncode": rc, "elapsed_s": round(elapsed, 1),
            "run_id": self.run_id, "opaque": t.opaque, "run_dir": str(t.work),
            "image_tag": t.image_tag, "image_digest": t.image_digest,
            "nat_status": status, "nat_label": label,
            "exploitability_verdict": vex.get("exploitability_verdict"),
            "vocabulary": self.vocabulary,
            "mapping": (CISA_MAPPING_ID if self.vocabulary == "cisa"
                        else mapping_id(self._mapping())),
            "confidence": vex.get("confidence"), "reasoning": vex.get("reasoning"),
            "outcome": result.get("outcome"), "stages": stages,
            "usage": usage_totals(t.work / "usage.jsonl"),
            "nat_version": self.spec.generator_version,
            "generator_model": self.spec.generator_model,
            "blueprint_tag": self.spec.raw.get("blueprint_tag"),
            "blueprint_source": self.spec.raw.get("blueprint_source"),
            "blueprint_patch": self.spec.raw.get("blueprint_patch"),
            "blueprint_config": blueprint_config_path(self.spec.raw),
            "log_tail": out[-4000:],
        }
        if rc == 0 and not status:
            rc = 3   # NAT finished without a VEX result: a run failure, retried, not a verdict
        if rc != 0:
            return ScoreResult(status, label, None, None, rc, elapsed, raw_blob)
        if self.vocabulary == "cisa":        # NAT already answered in CISA's vocabulary
            mapped_status, mapped_just = map_cisa(status, label)
        else:
            mapped_status, mapped_just = map_verdict(self._mapping(), status, label,
                                                     vex.get("exploitability_verdict"))
        return ScoreResult(status, label, mapped_status, mapped_just, rc, elapsed, raw_blob)
