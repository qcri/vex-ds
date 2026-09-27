#!/usr/bin/env python3
r"""Dockerized NAT runner — self-contained inside vex-ds (no Benchmark-POC).

Ports the ~150 lines of NAT harness that used to live in the author's external
Benchmark-POC checkout (run_nat / parse_nat_output / cache clearing) so RQ2/RQ3
scoring depends only on this repo + a Docker daemon.

Execution model (the NVIDIA-documented one): the blueprint runs *inside* its own
container. We bring the compose stack up once per scoring run, then `docker
compose exec` a `nat run` per sample. The dataset's staged workspace
(<dataset>/nat_workspace) is bind-mounted into the container at
/workspace/data/vexds via the vex-ds compose override, so the `file://` git repos
the input builder emits resolve inside the container. `.tmp/output.json` is
readable back on the host through the blueprint's own `./:/workspace` mount.

The LLM/embedder are chosen entirely by the generator's registry `env` block
(e.g. GLM base + model), merged over the secrets in generators/nat/.env
(NVIDIA_API_KEY = your GLM key, NVD_API_KEY, SERPAPI_API_KEY). Nothing about the
model is hard-coded here.

CLI (standalone, for debugging):
    python generators/nat/runner.py --generator nat-glm up
    python generators/nat/runner.py --generator nat-glm --dataset datasets/rq1_llm_synth_final \
        run --input data/vexds/_inputs/<sid>.json
    python generators/nat/runner.py --generator nat-glm plan   # print commands, run nothing
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import yaml

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.evaluate.generators.registry import GeneratorSpec, load_generator  # noqa: E402
from vexds.evaluate.generators.nat import layout  # noqa: E402
from vexds.evaluate.generators.base import ScoreResult  # noqa: E402

log = logging.getLogger("nat.runner")

# Pre-registered, frozen NAT-vocabulary -> CISA mapping (NAT-specific).
from vexds.paths import CONFIGS, RESOURCES, THIRD_PARTY  # noqa: E402
CISA_MAPPING_PATH = RESOURCES / "cisa_mapping.json"

# Blueprint (the NVIDIA vulnerability-analysis submodule) + our compose override.
DEFAULT_BLUEPRINT = Path(
    os.environ.get("VEXDS_NAT_BLUEPRINT", str(THIRD_PARTY / "nat-vuln-analysis"))
)
OVERRIDE_COMPOSE = CONFIGS / "nat" / "docker-compose.vexds.yml"
ENV_FILE = CONFIGS / "nat" / ".env"
SERVICE = "vuln-analysis"
NAT_CONFIG = "configs/config.yml"
NAT_RUN_TIMEOUT = int(os.environ.get("VEXDS_NAT_TIMEOUT", "3600"))


# ── Output parsing (ported verbatim from Benchmark-POC run_nat.parse_nat_output) ─


def parse_nat_output(nat_output_path: Path, log_text: str = "") -> tuple[str | None, str | None]:
    """Return (status, label) from NAT's output.json, falling back to stdout JSON."""
    data = None
    if nat_output_path.exists():
        try:
            data = json.loads(nat_output_path.read_text())
        except (json.JSONDecodeError, KeyError):
            pass
    if data is None and log_text:
        for line in log_text.splitlines():
            line = line.strip()
            if line.startswith("{") and '"output"' in line:
                try:
                    data = json.loads(line)
                    break
                except json.JSONDecodeError:
                    depth, end = 0, 0
                    for i, c in enumerate(line):
                        if c == "{":
                            depth += 1
                        elif c == "}":
                            depth -= 1
                        if depth == 0 and i > 0:
                            end = i + 1
                            break
                    if end:
                        try:
                            data = json.loads(line[:end])
                            break
                        except json.JSONDecodeError:
                            continue
    if data:
        outputs = data.get("output", [])
        if outputs:
            j = outputs[0].get("justification", {})
            return j.get("status"), j.get("label")
    return None, None


# ── .env parsing (dependency-free; mirrors Benchmark-POC load_env_file) ────────


def load_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        env[key.strip()] = val.strip().strip('"').strip("'")
    return env


class NatDockerRunner:
    """Brings up the NAT compose stack and scores samples via `docker compose exec`."""

    def __init__(self, spec: GeneratorSpec, dataset: Path,
                 blueprint_dir: Path | None = None):
        self.spec = spec
        self.dataset = Path(dataset)
        self.blueprint = Path(blueprint_dir or DEFAULT_BLUEPRINT)
        self.base_compose = self.blueprint / "docker-compose.yml"
        self.workspace = layout.workspace_dir(self.dataset)
        self.tmp_output = self.blueprint / ".tmp" / "output.json"
        # Which config `nat run` uses; a non-nim LLM provider triggers a patched
        # copy (see prepare_config), otherwise the blueprint config is used as-is.
        self.config_relpath = NAT_CONFIG
        self._cisa: dict | None = None

    # ── environment ───────────────────────────────────────────────────────────

    def build_env(self) -> dict[str, str]:
        """os.environ  <  generators/nat/.env (secrets)  <  registry env (wiring).

        Also exports VEXDS_NAT_WORKSPACE so the compose override can interpolate
        the bind-mount source. The registry env wins over the .env so a stale
        base URL in .env can never override the chosen generator."""
        env = dict(os.environ)
        env.update(load_env_file(ENV_FILE))
        env.update(self.spec.env)
        env["VEXDS_NAT_WORKSPACE"] = str(self.workspace.resolve())
        # The blueprint compose hard-requires SERPAPI_API_KEY to be non-empty even
        # to start. When Internet Search is disabled the tool never runs, so a
        # placeholder is enough to satisfy compose without needing a real key.
        if self._serpapi_disabled() and not env.get("SERPAPI_API_KEY"):
            env["SERPAPI_API_KEY"] = "disabled-internet-search-not-used"
        return env

    def _serpapi_disabled(self) -> bool:
        return "Internet Search" in (self.spec.raw.get("disable_tools") or [])

    # ── compose plumbing ──────────────────────────────────────────────────────

    def _compose_argv(self, *args: str) -> list[str]:
        return [
            "docker", "compose",
            "-f", str(self.base_compose),
            "-f", str(OVERRIDE_COMPOSE),
            *args,
        ]

    def _run(self, argv: list[str], *, timeout: int | None = None,
             capture: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(
            argv, cwd=str(self.blueprint), env=self.build_env(),
            capture_output=capture, text=True, timeout=timeout,
        )

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def preflight(self) -> None:
        problems = []
        if not self.blueprint.is_dir():
            problems.append(
                f"blueprint dir missing: {self.blueprint}\n"
                f"    -> add the submodule (Phase 0): git submodule add "
                f"https://github.com/NVIDIA-AI-Blueprints/vulnerability-analysis "
                f"generators/nat/vuln-analysis")
        elif not self.base_compose.exists():
            problems.append(f"no docker-compose.yml under {self.blueprint} "
                            f"(submodule not initialized? run `git submodule update --init`)")
        if not OVERRIDE_COMPOSE.exists():
            problems.append(f"missing compose override: {OVERRIDE_COMPOSE}")
        if not self.workspace.is_dir():
            problems.append(
                f"no staged workspace at {self.workspace}\n"
                f"    -> build inputs first: python experiments/build_inputs_vexds.py "
                f"--dataset {self.dataset}")
        env = load_env_file(ENV_FILE)
        # NVIDIA_API_KEY drives the embedder; NVD/SERPAPI drive intel tools; and a
        # non-nim LLM provider additionally needs OPENAI_API_KEY for the GLM LLM.
        required = ["NVIDIA_API_KEY", "NVD_API_KEY"]
        if not self._serpapi_disabled():
            required.append("SERPAPI_API_KEY")
        if self.spec.raw.get("llm_provider") not in (None, "nim"):
            required.insert(0, "OPENAI_API_KEY")
        roles = {
            "OPENAI_API_KEY": "the GLM LLM (openai provider)",
            "NVIDIA_API_KEY": "the NVIDIA cloud embedder",
            "NVD_API_KEY": "NVD CVE enrichment",
            "SERPAPI_API_KEY": "the Internet Search tool",
        }
        for key in required:
            if not env.get(key) and not os.environ.get(key):
                problems.append(f"{key} not set (generators/nat/.env or environment) "
                                f"— NAT needs it for {roles.get(key, 'the workflow')}")
        if problems:
            raise SystemExit("NAT runner preflight failed:\n  - " + "\n  - ".join(problems))

    def ensure_up(self, build: bool = True) -> None:
        args = ["up", "-d"]
        if build:
            args.append("--build")
        log.info("bringing up NAT stack: docker compose %s", " ".join(args))
        cp = self._run(self._compose_argv(*args), timeout=1800)
        if cp.returncode != 0:
            raise SystemExit(f"`docker compose up` failed:\n{cp.stdout}\n{cp.stderr}")
        self.config_relpath = self.prepare_config()

    def prepare_config(self) -> str:
        """Return the container-relative `nat run --config_file` path.

        Generates a patched copy of the pinned blueprint config when the generator
        needs it, else returns the blueprint config unchanged. Two patches:

        1. LLM provider (`llm_provider: openai`): the blueprint reads a single
           NVIDIA_API_KEY for both LLM and embedder, which collide when they need
           different keys, so we switch `default_llm` to the given provider (auth
           via OPENAI_API_KEY) and leave the embedder on nim (NVIDIA_API_KEY).
        2. Disabled tools (`disable_tools`): drop named agent tools from the
           cve_agent_executor tool_names AND the functions block — e.g. dropping
           "Internet Search" removes the SerpAPI dependency entirely.
        """
        provider = self.spec.raw.get("llm_provider")
        disable = list(self.spec.raw.get("disable_tools") or [])
        patch_llm = bool(provider and provider != "nim")
        if not patch_llm and not disable:
            return NAT_CONFIG

        cfg = yaml.safe_load((self.blueprint / NAT_CONFIG).read_text())

        if patch_llm:
            llm = (cfg.get("llms") or {}).get("default_llm", {})
            keep = {k: v for k, v in llm.items()
                    if k not in ("_type", "base_url", "model_name", "api_key")}
            cfg.setdefault("llms", {})["default_llm"] = {
                "_type": provider,
                "model_name": "${DEFAULT_MODEL_NAME:-glm-4.6}",
                "base_url": "${OPENAI_BASE_URL:-https://api.z.ai/api/paas/v4}",
                "api_key": "${OPENAI_API_KEY}",
                **keep,
            }

        if disable:
            funcs = cfg.get("functions") or {}
            agent = funcs.get("cve_agent_executor", {})
            names = agent.get("tool_names") or []
            agent["tool_names"] = [t for t in names if t not in disable]
            for t in disable:                 # drop the now-unreferenced tool defs
                funcs.pop(t, None)
            log.info("disabled tools: %s -> agent tools now %s",
                     disable, agent["tool_names"])

        self.workspace.mkdir(parents=True, exist_ok=True)
        host = self.workspace / "_config.vexds.yml"
        host.write_text(yaml.safe_dump(cfg, sort_keys=False))
        if patch_llm:
            log.info("patched LLM -> _type: %s (embedder stays nim); config: %s", provider, host)
        return "data/vexds/_config.vexds.yml"

    def down(self, volumes: bool = False) -> None:
        args = ["down"] + (["-v"] if volumes else [])
        self._run(self._compose_argv(*args), timeout=300)

    # ── caches ────────────────────────────────────────────────────────────────

    def clear_tmp(self) -> None:
        """Remove stale .tmp so we always read THIS sample's output.json."""
        tmp = self.blueprint / ".tmp"
        if tmp.exists():
            for item in tmp.iterdir():
                shutil.rmtree(item, ignore_errors=True) if item.is_dir() else item.unlink(missing_ok=True)

    def reset_volumes(self) -> None:
        """Best-effort wipe of the nginx external-API + LLM caches (opt-in fresh run)."""
        self.down(volumes=True)

    # ── scoring ───────────────────────────────────────────────────────────────

    def run_one(self, container_input_relpath: str,
                timeout: int = NAT_RUN_TIMEOUT) -> tuple[int, float, str]:
        """`docker compose exec -T vuln-analysis nat run ...` for one sample."""
        self.clear_tmp()
        argv = self._compose_argv(
            "exec", "-T", SERVICE,
            "nat", "run",
            f"--config_file={self.config_relpath}",
            f"--input_file={container_input_relpath}",
        )
        t0 = time.monotonic()
        try:
            cp = self._run(argv, timeout=timeout)
        except subprocess.TimeoutExpired:
            elapsed = time.monotonic() - t0
            log.warning("NAT timed out after %ss for %s", timeout, container_input_relpath)
            return -1, elapsed, f"timeout after {timeout}s"
        elapsed = time.monotonic() - t0
        return cp.returncode, elapsed, (cp.stdout or "") + (cp.stderr or "")

    def read_output(self, log_text: str = "") -> tuple[str | None, str | None]:
        return parse_nat_output(self.tmp_output, log_text)

    def copy_artifacts(self, sample_id: str, dest_root: Path) -> None:
        """Preserve this sample's output.json + markdown reports before the next run."""
        tmp = self.blueprint / ".tmp"
        dest = Path(dest_root) / sample_id
        dest.mkdir(parents=True, exist_ok=True)
        out = tmp / "output.json"
        if out.exists():
            shutil.copy2(out, dest / "output.json")
        md_root = tmp / "vulnerability_markdown_reports"
        if md_root.exists():
            for md in md_root.rglob("*.md"):
                shutil.copy2(md, dest / md.name)

    # ── CISA mapping (NAT vocab -> scored vocab) ──────────────────────────────

    def _cisa_mapping(self) -> dict:
        if self._cisa is None:
            m = json.loads(CISA_MAPPING_PATH.read_text())
            if not m.get("frozen"):
                raise SystemExit(f"CISA mapping {CISA_MAPPING_PATH} not frozen; refusing to score")
            self._cisa = m
        return self._cisa

    @staticmethod
    def _apply_cisa(mapping: dict, nat_status: str | None,
                    nat_label: str | None) -> tuple[str, str | None]:
        """(nat_status, nat_label) -> (mapped_status, mapped_justification).

        Maps on NAT's final `label` (finer signal). Unknown label OR missing
        output -> 'Off' (out-of-vocab), COUNTED not dropped. 'affected' carries no
        justification."""
        if nat_label is None:
            st = (mapping["status_map"].get((nat_status or "").upper(), "Off")
                  if nat_status else "Off")
            if st == "affected":
                return "affected", None
            if st == "not_affected":
                return "not_affected", "Off"
            return "Off", "Off"
        entry = mapping["label_to_cisa"].get(nat_label)
        if entry is None:
            return "Off", "Off"
        return entry["status"], entry["justification"]

    # ── GeneratorRunner protocol ──────────────────────────────────────────────

    def setup(self) -> None:
        self.ensure_up()

    def teardown(self) -> None:
        pass   # leave the stack up (cache-first reruns reuse it); `make nat-down` to stop

    def score(self, sample: dict, prepared) -> ScoreResult:
        sid = sample["sample_id"]
        rc, elapsed, out_log = self.run_one(prepared.container_input_relpath)
        nat_status, nat_label = self.read_output(out_log)
        self.copy_artifacts(sid, self.dataset / "nat_runs")
        raw_blob = {
            "returncode": rc,
            "elapsed_s": round(elapsed, 1),
            "nat_status": nat_status,
            "nat_label": nat_label,
            "input_file": str(prepared.host_input_path),
            "container_input": prepared.container_input_relpath,
            "nat_version": self.spec.generator_version,
            "generator_model": self.spec.generator_model,
            "log_tail": out_log[-4000:] if out_log else "",
        }
        if rc != 0:
            return ScoreResult(nat_status, nat_label, None, None, rc, elapsed, raw_blob)
        mapped_status, mapped_just = self._apply_cisa(
            self._cisa_mapping(), nat_status, nat_label)
        return ScoreResult(nat_status, nat_label, mapped_status, mapped_just,
                           rc, elapsed, raw_blob)

    # ── dry run ───────────────────────────────────────────────────────────────

    def plan(self) -> list[str]:
        """The exact commands a real run would issue (for --dry-run / docs)."""
        provider = self.spec.raw.get("llm_provider") or "nim"
        cfg = "data/vexds/_config.vexds.yml (generated: default_llm -> %s)" % provider \
            if provider != "nim" else NAT_CONFIG
        llm_base = self.spec.env.get("OPENAI_BASE_URL") or self.spec.env.get("NVIDIA_API_BASE")
        return [
            f"cwd: {self.blueprint}",
            f"LLM  : {self.spec.env.get('DEFAULT_MODEL_NAME')} via {llm_base}  "
            f"(provider={provider}, key=OPENAI_API_KEY)" if provider != "nim"
            else f"LLM  : {self.spec.env.get('DEFAULT_MODEL_NAME')} (nim, key=NVIDIA_API_KEY)",
            f"embed: {self.spec.env.get('EMBEDDER_MODEL_NAME')} via "
            f"{self.spec.env.get('NIM_EMBED_BASE_URL')}  (key=NVIDIA_API_KEY)",
            f"VEXDS_NAT_WORKSPACE={self.workspace.resolve()}",
            " ".join(self._compose_argv("up", "-d", "--build")),
            " ".join(self._compose_argv(
                "exec", "-T", SERVICE, "nat", "run",
                f"--config_file={cfg}",
                "--input_file=data/vexds/_inputs/<sample_id>.json")),
            f"parse: {self.tmp_output}",
        ]


def _cli() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generator", default=None, help="registry key (default: registry 'default')")
    ap.add_argument("--dataset", type=Path, default=REPO_ROOT / "datasets" / "rq1_llm_synth_final")
    ap.add_argument("--blueprint", type=Path, default=None)
    ap.add_argument("cmd", choices=["plan", "preflight", "up", "down", "run"])
    ap.add_argument("--input", help="container input relpath for `run` "
                                    "(e.g. data/vexds/_inputs/<sid>.json)")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(name)s :: %(message)s")

    spec = load_generator(args.generator)
    if spec.tool != "nat":
        raise SystemExit(f"generator {spec.name!r} is tool={spec.tool!r}, not 'nat'")
    runner = NatDockerRunner(spec, args.dataset, blueprint_dir=args.blueprint)

    if args.cmd == "plan":
        print(f"generator: {spec.name}  (model={spec.generator_model}, ver={spec.generator_version})")
        for line in runner.plan():
            print("  " + line)
    elif args.cmd == "preflight":
        runner.preflight()
        print("preflight OK")
    elif args.cmd == "up":
        runner.preflight()
        runner.ensure_up()
        print("NAT stack up")
    elif args.cmd == "down":
        runner.down()
        print("NAT stack down")
    elif args.cmd == "run":
        if not args.input:
            raise SystemExit("run needs --input <container relpath>")
        runner.preflight()
        runner.ensure_up()
        rc, elapsed, out = runner.run_one(args.input)
        status, label = runner.read_output(out)
        print(f"rc={rc} elapsed={elapsed:.1f}s  status={status} label={label}")


if __name__ == "__main__":
    _cli()
