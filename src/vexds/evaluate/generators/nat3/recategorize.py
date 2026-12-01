"""vexds nat3 recategorize: re-run only NAT 3.0.0's VEX categorizer, with a CISA prompt,
on the reports stored by earlier NAT 3.0.0 runs.

NAT's categorizer reads two reports (exploitability, container) and nothing else, so the
same evidence can be labelled again under another vocabulary without re-running the
analysis. Each stored run gets a fresh container running NVIDIA's standalone categorizer
with the documented prompt swap (`_type: custom_vex_categorizer`) on read-only copies of
its two reports. The prompt variants are configs/nat/cisa_<variant>_vex_categorizer.prompt.md
(frozen; see their .sources.md). The model backend is the --generator entry's `llm:` block,
and only stored runs of that entry's model are read, so the categorizer runs on the model
that wrote the reports.

Verdicts are stored as their own generator_verdicts rows under the --generator entry's
generator and generator_model: nat_version names the variant and the prompt's sha256,
raw_output["source_gen_verdict_id"] the row whose reports were read.
The prompt answers in the CISA vocabulary, so the only mapping is `affected` + `none` ->
affected and the abstention `under_investigation` -> Off.

Usage:
    vexds nat3 recategorize --dataset D --variant default|relaxed [--sample-id ID ...] [--dry-run]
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
import time
from pathlib import Path

import yaml

from vexds.evaluate.generators.nat3.runner import (  # noqa: F401  (CISA_JUSTIFICATIONS: re-export)
    CISA_JUSTIFICATIONS, CISA_MAPPING_ID, RUN_TIMEOUT, USAGE_HOOK, Nat3Runner, map_cisa,
    nat3_config, usage_totals)
from vexds.evaluate.generators.registry import load_registry
from vexds.paths import CONFIGS
from vexds.store import db as dbmod

log = logging.getLogger("nat3.recategorize")

SOURCE_VERSION_LIKE = "vuln-analysis 3.0.0%"
VARIANTS = ("default", "relaxed")
MAPPING_ID = CISA_MAPPING_ID

#: The source runs' vex_categorizer settings (blueprint config.yml), with the prompt swapped.
CATEGORIZER = {"llm_name": "vex_llm", "max_iterations": 10, "context_window_tokens": None,
               "loop_detection_threshold": 2, "output_subdir": "vex_results"}


def prompt_path(variant: str) -> Path:
    return CONFIGS / "nat" / f"cisa_{variant}_vex_categorizer.prompt.md"


def variant_version(variant: str, sha: str) -> str:
    """nat_version of a recategorized row. Deliberately not 'vuln-analysis 3.0.0...', so
    `vexds nat3 remap` (CycloneDX labels) never touches these rows."""
    return f"nat3 CISA categorizer {variant} / prompt sha256 {sha[:12]} / on vuln-analysis 3.0.0 reports"


def categorizer_config(llm: dict | None, prompt: str) -> dict:
    """Standalone NAT config: one vex_llm role (the source runs' settings) and the
    custom-prompt categorizer as the workflow."""
    base = {"llms": {"vex_llm": {"max_tokens": 4096}}, "workflow": {}}
    cfg = nat3_config(base, llm, "recategorize")
    return {"general": {"use_uvloop": True}, "llms": cfg["llms"],
            "workflow": {"_type": "custom_vex_categorizer", "prompt": prompt, **CATEGORIZER}}


def parse_result(log_text: str) -> dict | None:
    """The VEXCategorizerResult NAT prints after `Workflow Result:` (a JSON string, possibly
    inside a Python list repr), or the JSON NAT appends to a semantic-failure error."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", log_text)
    i = text.rfind("Workflow Result:")
    for line in (text[i:].splitlines()[1:] if i >= 0 else []) + text.splitlines()[::-1]:
        line = line.strip()
        if line.startswith("["):
            try:
                line = ast.literal_eval(line)[0]
            except (ValueError, SyntaxError, IndexError):
                continue
        if isinstance(line, str) and line.startswith("{") and '"justification"' in line:
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return None


def source_rows(conn, generator: str, generator_model: str,
                sample_ids: list[str] | None = None) -> list[tuple]:
    """Successful NAT 3.0.0 runs of this generator and model (any 3.0.0 version)."""
    rows = conn.execute(
        "SELECT gen_verdict_id, program_id, sample_id, generator, generator_model, "
        "truth_status, truth_justification, raw_output FROM generator_verdicts "
        "WHERE nat_version LIKE ? AND generator = ? AND generator_model = ? "
        "ORDER BY gen_verdict_id", (SOURCE_VERSION_LIKE, generator, generator_model)).fetchall()
    out = []
    for r in rows:
        blob = json.loads(r[7] or "{}")
        if blob.get("returncode") != 0 or (sample_ids and r[2] not in sample_ids):
            continue
        out.append((*r[:7], blob))
    return out


def done_sources(conn, version: str) -> set[int]:
    return {json.loads(raw).get("source_gen_verdict_id") for (raw,) in conn.execute(
        "SELECT raw_output FROM generator_verdicts WHERE nat_version = ?", (version,))}


def reports_of(run_dir: Path) -> tuple[Path, Path]:
    found = []
    for sub in ("exploitability_reports", "container_reports"):
        mds = sorted((run_dir / "outputs" / sub).glob("*.md"))
        if len(mds) != 1:
            raise FileNotFoundError(f"{run_dir}: expected one report in {sub}, found {len(mds)}")
        found.append(mds[0])
    return found[0], found[1]


class Recategorizer:
    def __init__(self, dataset: Path, variant: str, generator: str):
        self.dataset = Path(dataset).resolve()     # docker -v wants absolute paths
        self.variant = variant
        self.prompt = prompt_path(variant)
        self.sha = hashlib.sha256(self.prompt.read_bytes()).hexdigest()
        self.version = variant_version(variant, self.sha)
        self.spec = load_registry()[generator]
        self.nat = Nat3Runner(self.spec, self.dataset)   # env, secrets and image of the source runs
        self.run_dir = self.dataset / "nat3_recat" / f"{variant}-{self.sha[:12]}"

    def setup(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.prompt, self.run_dir / "prompt.md")
        cfg = categorizer_config(self.nat.llm, "/nat/prompt.md")
        (self.run_dir / "nat-config.yml").write_text(yaml.safe_dump(cfg, sort_keys=False))
        (self.run_dir / "hooks").mkdir(exist_ok=True)
        (self.run_dir / "hooks" / "sitecustomize.py").write_text(USAGE_HOOK)

    def container_name(self, opaque: str) -> str:
        """Per variant: the variants may run side by side on the same stored run."""
        return f"vexds-nat3-recat-{self.variant}-{opaque}"

    def docker_argv(self, name: str, work: Path, exploit: Path, container: Path) -> list[str]:
        envs = ["HOME=/work/home", "NAT3_USAGE_FILE=/work/usage.jsonl", "PYTHONPATH=/hooks"]
        names = self.nat._secret_names() + (["NAT3_LLM_BASE_URL"] if self.nat.llm else [])
        argv = ["docker", "run", "--rm", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}"]
        for e in envs:
            argv += ["-e", e]
        for n in names:                      # values come from the process env, never argv
            argv += ["-e", n]
        if self.spec.raw.get("docker_network"):  # a local model server's Docker network
            argv += ["--network", self.spec.raw["docker_network"]]
        argv += ["-v", f"{work}:/work",
                 "-v", f"{exploit}:/reports/exploitability_reports/{exploit.name}:ro",
                 "-v", f"{container}:/reports/container_reports/{container.name}:ro",
                 "-v", f"{self.run_dir / 'nat-config.yml'}:/nat/config.yml:ro",
                 "-v", f"{self.run_dir / 'prompt.md'}:/nat/prompt.md:ro",
                 "-v", f"{self.run_dir / 'hooks'}:/hooks:ro",
                 "--entrypoint", "nat", self.nat.image,
                 "run", "--config_file", "/nat/config.yml", "--input_file", "/work/input.json"]
        return argv

    def run_one(self, conn, row: tuple) -> dict:
        gid, program_id, sample_id, generator, model, truth_s, truth_j, src = row
        exploit, container = reports_of(Path(src["run_dir"]))
        work = self.run_dir / f"{src['opaque']}-{gid}"   # a sample can have several stored runs
        if work.exists():
            shutil.rmtree(work)
        (work / "home").mkdir(parents=True)
        (work / "input.json").write_text(json.dumps({
            "exploitability_report_path": f"/reports/exploitability_reports/{exploit.name}",
            "container_report_path": f"/reports/container_reports/{container.name}"}))
        name = self.container_name(src["opaque"])
        t0 = time.monotonic()
        try:
            cp = subprocess.run(self.docker_argv(name, work, exploit, container),
                                env=self.nat.build_env(), capture_output=True, text=True,
                                timeout=RUN_TIMEOUT)
            rc, out = cp.returncode, (cp.stdout or "") + (cp.stderr or "")
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            rc, out = -1, f"timeout after {RUN_TIMEOUT}s"
        elapsed = time.monotonic() - t0
        (work / "nat-run.log").write_text(out)
        res = parse_result(out) or {}
        status, label = res.get("status"), res.get("justification")
        blob = {"returncode": rc, "elapsed_s": round(elapsed, 1), "run_dir": str(work),
                "variant": self.variant, "prompt": self.prompt.name, "prompt_sha256": self.sha,
                "source_gen_verdict_id": gid, "source_nat_version": src.get("nat_version"),
                "source_generator": generator, "source_generator_model": model,
                "source_run_dir": src["run_dir"], "opaque": src["opaque"],
                "nat_status": status, "nat_label": label, "mapping": MAPPING_ID,
                "success": res.get("success"), "error": res.get("error"),
                "reasoning": res.get("reasoning"), "report_content": res.get("report_content"),
                "llm_call_count": res.get("llm_call_count"),
                "tool_call_count": res.get("tool_call_count"),
                "usage": usage_totals(work / "usage.jsonl"), "log_tail": out[-4000:]}
        if rc != 0 or not res.get("success") or not status:
            log.warning("%s: categorizer failed (rc=%s): %s", sample_id, rc,
                        res.get("error") or out[-300:].replace("\n", " "))
            return {"sample_id": sample_id, "ok": False, "elapsed": elapsed}
        mapped_s, mapped_j = map_cisa(status, label)
        dbmod.Recorder(conn, self.dataset).record_generator_verdict(
            program_id, sample_id=sample_id, generator=self.spec.generator,
            generator_model=self.spec.generator_model,
            nat_version=self.version, nat_status_raw=status, nat_justification_raw=label,
            mapped_status=mapped_s, mapped_justification=mapped_j, truth_status=truth_s,
            truth_justification=truth_j, raw_output=blob)
        log.info("%s: raw=(%s, %s) -> mapped=(%s, %s) %.1fs truth=(%s, %s)", sample_id, status,
                 label, mapped_s, mapped_j or "-", elapsed, truth_s, truth_j or "-")
        return {"sample_id": sample_id, "ok": True, "elapsed": elapsed}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--variant", choices=VARIANTS, required=True)
    ap.add_argument("--generator", default="nat3-claude-opus-4-6-noweb",
                    help="registry entry whose llm block, secrets and image to use")
    ap.add_argument("--sample-id", action="append", help="only these samples (repeatable)")
    ap.add_argument("--dry-run", action="store_true", help="list what would run, run nothing")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(name)s :: %(message)s")
    if not (args.dataset / "vexds.db").is_file():          # connect() would create one
        raise SystemExit(f"no vexds.db in {args.dataset}")
    rc = Recategorizer(args.dataset, args.variant, args.generator)
    conn = dbmod.connect(args.dataset / "vexds.db")
    done = done_sources(conn, rc.version)
    todo = [r for r in source_rows(conn, rc.spec.generator, rc.spec.generator_model,
                                   args.sample_id) if r[0] not in done]
    print(f"{args.dataset}: {rc.version}: {len(todo)} to run, {len(done)} already done")
    if args.dry_run:
        for r in todo:
            print("  ", r[2], r[7]["run_dir"])
        return 0
    rc.nat.preflight()
    rc.setup()
    failed = [r[2] for r in todo if not rc.run_one(conn, r)["ok"]]
    conn.close()
    print(f"{len(todo) - len(failed)} recorded, {len(failed)} failed"
          + (": " + " ".join(failed) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
