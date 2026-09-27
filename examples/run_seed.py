"""Generic no-API-key runner: V -> Mut -> Obf on a hand-crafted program.

Same logic as run_end_to_end.py, but parameterized by --seed/--app/--poc/--out
so any handcrafted seed (not just the PyYAML running example) can be exercised
without an LLM backend. Logs every component's verdict.

    python examples/run_seed.py \
        --seed seeds/smolagents_cve_2025_14931.yaml \
        --app  examples/handcrafted_smolagents/app.py \
        --poc  examples/handcrafted_smolagents/poc.body \
        --out  examples/output_smolagents
"""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent
sys.path.insert(0, str(REPO_ROOT / "pipeline"))

from vexds.models import VexJustification, VexStatus, load_seed
from vexds.mutate import apply_mutation
from vexds.obfuscate import apply_obfuscator, supported_obfuscators
from vexds.sandbox import open_sandbox
from vexds.verify import verify
from vexds.writer import fresh_sample_id, make_sample, write_sample


log = logging.getLogger("vexds.run_seed")


def _emit_obfuscations(*, seed, sandbox, parent_sample_id, program_source,
                       poc_body, status, justification, out_dir,
                       parent_mutation_id=None) -> int:
    n = 0
    expect_affected = status == VexStatus.affected
    for obf_id in supported_obfuscators():
        obf = apply_obfuscator(program_source, obf_id, salt=parent_sample_id)
        if obf.new_source == program_source:
            continue
        obf_verdict = verify(
            sandbox, seed, obf.new_source,
            expect_affected=expect_affected,
            justification=None if expect_affected else justification,
        )
        admitted = obf_verdict.admitted
        sample = make_sample(
            seed=seed,
            sample_id=(sid := fresh_sample_id()),
            program_source=obf.new_source,
            poc_body=poc_body,
            status=(status if admitted else VexStatus.under_investigation),
            justification=(justification if admitted else None),
            breakdown=obf_verdict,
            synth_model="handcrafted-example",
            synth_prompt_id="example",
            synth_backend="handcrafted",
            obfuscation={
                "parent_sample_id": parent_sample_id,
                "obfuscator_id": obf.obfuscator_id,
                "description": obf.description,
                "parent_mutation_id": parent_mutation_id,
                "label_preserved": admitted,
            },
            held_out=True,
        )
        path = write_sample(sample, out_dir)
        tag = obf.obfuscator_id if admitted else f"{obf.obfuscator_id} !DISAGREE"
        log.info("  -> %s   [%s of %s]", path.name, tag, parent_sample_id)
        n += 1
    return n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", required=True, type=Path)
    ap.add_argument("--app", required=True, type=Path)
    ap.add_argument("--poc", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if args.out.exists():
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True, exist_ok=True)

    seed = load_seed(args.seed)
    app_source = args.app.read_text()
    poc_body = args.poc.read_text()

    log.info("seed: %s (category=%s)", seed.seed_id, seed.category.value)
    log.info("opening sandbox for %s@%s", seed.library.purl, seed.library.version)
    with open_sandbox(seed.library.purl, seed.library.version) as sandbox:
        return _run(seed, sandbox, app_source, poc_body, args.out)


def _run(seed, sandbox, app_source, poc_body, out_dir) -> int:
    (sandbox.workdir / "poc.body").write_text(poc_body)
    written = 0

    log.info("\n[V] verifying reference program as `affected`")
    aff = verify(sandbox, seed, app_source, expect_affected=True)
    log.info("  V_spec: %s", aff.v_spec.detail)
    log.info("  V_stat: %s", aff.v_stat.detail)
    log.info("  V_dyn : %s", aff.v_dyn.detail)
    if not aff.admitted:
        log.error("affected sample did not pass V; aborting.")
        return 1
    aff_id = fresh_sample_id()
    write_sample(make_sample(
        seed=seed, sample_id=aff_id, program_source=app_source, poc_body=poc_body,
        status=VexStatus.affected, justification=None, breakdown=aff,
        synth_model="handcrafted-example", synth_prompt_id="example",
        synth_backend="handcrafted",
    ), out_dir)
    written += 1
    log.info("  -> [canonical affected] %s", aff_id)
    written += _emit_obfuscations(
        seed=seed, sandbox=sandbox, parent_sample_id=aff_id,
        program_source=app_source, poc_body=poc_body,
        status=VexStatus.affected, justification=None, out_dir=out_dir,
    )

    for spec in seed.mutations:
        log.info("\n[Mut] %s -> j=%s", spec.id, spec.target_justification.value)
        try:
            mut = apply_mutation(app_source, spec, seed)
        except (ValueError, NotImplementedError) as exc:
            log.warning("  mutation skipped: %s", exc)
            continue
        log.info("[V] verifying mutant as `not_affected`")
        na = verify(sandbox, seed, mut.new_source, expect_affected=False,
                    justification=spec.target_justification)
        log.info("  V_spec: %s", na.v_spec.detail)
        log.info("  V_stat: %s", na.v_stat.detail)
        log.info("  V_dyn : %s", na.v_dyn.detail)
        if not na.admitted:
            log.warning("  mutant not admitted; skipping its obfuscations.")
            continue
        na_id = fresh_sample_id()
        write_sample(make_sample(
            seed=seed, sample_id=na_id, program_source=mut.new_source, poc_body=poc_body,
            status=VexStatus.not_affected, justification=spec.target_justification,
            breakdown=na, synth_model="handcrafted-example", synth_prompt_id="example",
            synth_backend="handcrafted",
            mutation={"from_sample_id": aff_id, "transformation": spec.id,
                      "transformation_class": mut.transformation_class,
                      "target_justification": spec.target_justification.value},
        ), out_dir)
        written += 1
        log.info("  -> [canonical not_affected/%s] %s", spec.target_justification.value, na_id)
        written += _emit_obfuscations(
            seed=seed, sandbox=sandbox, parent_sample_id=na_id,
            program_source=mut.new_source, poc_body=poc_body,
            status=VexStatus.not_affected, justification=spec.target_justification,
            out_dir=out_dir, parent_mutation_id=spec.id,
        )

    log.info("\nwrote %d samples to %s", written, out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
