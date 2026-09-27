"""Run the V -> Mut -> Obf chain end-to-end on a hand-crafted program.

Bypasses Synth so the example is reproducible without an LLM API key.
Outputs labeled JSON samples conforming to the §4 schema under
`examples/output/`.

Pipeline per seed:
  1. Verify the hand-crafted program as `affected`  -> 1 sample
  2. Apply each declared T_Delta mutation, verify each  -> N samples
  3. For every admitted canonical sample, apply each registered
     obfuscator and re-verify it against the parent's label (the
     semantics-preserving rewrite must keep the same V verdict)
     -> M samples per canonical
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

# Make the in-tree package importable when running as a script.
import sys
THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent
sys.path.insert(0, str(REPO_ROOT / "pipeline"))

from vexds.models import VexJustification, VexStatus, load_seed
from vexds.mutate import apply_mutation
from vexds.obfuscate import apply_obfuscator, supported_obfuscators
from vexds.sandbox import open_sandbox
from vexds.verify import verify
from vexds.writer import fresh_sample_id, make_sample, write_sample


log = logging.getLogger("vexds.example")


SEED_PATH = REPO_ROOT / "seeds" / "pyyaml_cve_2020_14343.yaml"
APP_PATH = THIS_DIR / "handcrafted" / "app.py"
POC_PATH = THIS_DIR / "handcrafted" / "poc.body"
OUT_DIR = THIS_DIR / "output"


def _emit_obfuscations(
    *,
    seed,
    sandbox,
    parent_sample_id: str,
    program_source: str,
    poc_body: str,
    status: VexStatus,
    justification: VexJustification | None,
    out_dir: Path,
    parent_mutation_id: str | None = None,
) -> int:
    n = 0
    expect_affected = status == VexStatus.affected
    for obf_id in supported_obfuscators():
        obf = apply_obfuscator(program_source, obf_id, salt=parent_sample_id)
        if obf.new_source == program_source:
            continue
        # Re-verify the obfuscated program against the parent's label: a
        # semantics-preserving rewrite must keep the same V verdict.
        obf_verdict = verify(
            sandbox,
            seed,
            obf.new_source,
            expect_affected=expect_affected,
            justification=None if expect_affected else justification,
        )
        admitted = obf_verdict.admitted
        sample_id = fresh_sample_id()
        sample = make_sample(
            seed=seed,
            sample_id=sample_id,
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
                # True iff re-verification confirmed the rewrite kept the
                # parent's label (False -> recorded as a disagreement).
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
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    seed = load_seed(SEED_PATH)
    app_source = APP_PATH.read_text()
    poc_body = POC_PATH.read_text()

    log.info("seed: %s (category=%s)", seed.seed_id, seed.category.value)
    log.info("opening sandbox for %s@%s", seed.library.purl, seed.library.version)
    with open_sandbox(seed.library.purl, seed.library.version) as sandbox:
        return _run(seed, sandbox, app_source, poc_body)


def _run(seed, sandbox, app_source: str, poc_body: str) -> int:
    (sandbox.workdir / "poc.body").write_text(poc_body)

    samples_written = 0

    # --- Canonical AFFECTED sample ------------------------------------------
    log.info("\n[V] verifying reference program as `affected`")
    aff = verify(sandbox, seed, app_source, expect_affected=True)
    log.info("  V_spec: %s", aff.v_spec.detail)
    log.info("  V_stat: %s", aff.v_stat.detail)
    log.info("  V_dyn : %s", aff.v_dyn.detail)
    if not aff.admitted:
        log.error("affected sample did not pass V; aborting example.")
        return 1
    aff_id = fresh_sample_id()
    aff_sample = make_sample(
        seed=seed,
        sample_id=aff_id,
        program_source=app_source,
        poc_body=poc_body,
        status=VexStatus.affected,
        justification=None,
        breakdown=aff,
        synth_model="handcrafted-example",
        synth_prompt_id="example",
        synth_backend="handcrafted",
    )
    path = write_sample(aff_sample, OUT_DIR)
    samples_written += 1
    log.info("  -> %s   [canonical affected]", path.name)

    samples_written += _emit_obfuscations(
        seed=seed,
        sandbox=sandbox,
        parent_sample_id=aff_id,
        program_source=app_source,
        poc_body=poc_body,
        status=VexStatus.affected,
        justification=None,
        out_dir=OUT_DIR,
    )

    # --- For each mutation: NOT_AFFECTED sample + its obfuscations ----------
    for spec in seed.mutations:
        log.info("\n[Mut] %s -> j=%s", spec.id, spec.target_justification.value)
        try:
            mut = apply_mutation(app_source, spec, seed)
        except (ValueError, NotImplementedError) as exc:
            log.warning("  mutation skipped: %s", exc)
            continue
        log.info("[V] verifying mutant as `not_affected`")
        na = verify(
            sandbox,
            seed,
            mut.new_source,
            expect_affected=False,
            justification=spec.target_justification,
        )
        log.info("  V_spec: %s", na.v_spec.detail)
        log.info("  V_stat: %s", na.v_stat.detail)
        log.info("  V_dyn : %s", na.v_dyn.detail)
        if not na.admitted:
            log.warning("  mutant not admitted; skipping its obfuscations.")
            continue
        na_id = fresh_sample_id()
        na_sample = make_sample(
            seed=seed,
            sample_id=na_id,
            program_source=mut.new_source,
            poc_body=poc_body,
            status=VexStatus.not_affected,
            justification=spec.target_justification,
            breakdown=na,
            synth_model="handcrafted-example",
            synth_prompt_id="example",
            synth_backend="handcrafted",
            mutation={
                "from_sample_id": aff_id,
                "transformation": spec.id,
                "transformation_class": mut.transformation_class,
                "target_justification": spec.target_justification.value,
            },
        )
        path = write_sample(na_sample, OUT_DIR)
        samples_written += 1
        log.info("  -> %s   [canonical not_affected/%s]", path.name, spec.target_justification.value)

        samples_written += _emit_obfuscations(
            seed=seed,
            sandbox=sandbox,
            parent_sample_id=na_id,
            program_source=mut.new_source,
            poc_body=poc_body,
            status=VexStatus.not_affected,
            justification=spec.target_justification,
            out_dir=OUT_DIR,
            parent_mutation_id=spec.id,
        )

    log.info("\nwrote %d samples to %s", samples_written, OUT_DIR)
    return 0


if __name__ == "__main__":
    sys.exit(main())
