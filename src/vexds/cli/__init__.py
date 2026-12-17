r"""The `vexds` command line.

    vexds build --seeds-dir <dir> --out datasets/<name>   # build a dataset
    vexds run --seed <seed.yaml> --out <out-dir>          # one seed, direct path
    vexds relabel | score | report | nat | db | replay    # see `vexds --help`

The module-backed commands are registered from vexds.cli.commands.
`vexds run` does one pass over a seed:

A pass over a seed produces:
  1. Synth         -> app.py, then poc.py given that app (two calls), kappa_0
  2. Verify        V = V_spec /\ V_stat /\ V_dyn  as `affected`
  3. Emit sample-A (status=affected)
  4. For each mutation in seed.mutations:
     4a. Mut(P_0, t) -> P', sigma', j'
     4b. Verify P' as `not_affected` with the target justification
     4c. Emit one sample per mutation (status=not_affected on admission;
         status=under_investigation otherwise, with the delta vector)
  5. For each admitted canonical sample:
     5a. For each obf in supported_obfuscators():
         Re-verify the obfuscated program against the parent's label and
         emit one held-out sample (admitted if V confirms the label was
         preserved, else recorded as a disagreement)
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click

from vexds.store import db as dbmod
from vexds.store import progstore
from vexds.store import rejection as rejmod
from vexds.store import replay as replaymod
from vexds.spec.models import VexJustification, VexStatus, load_seed
from vexds.build.mutate import apply_mutation
from vexds.build.run import (_archive_program, _refuse_variant, blame, fixed_run_record,
                             parent_output, parent_sink_calls, patched_sandbox,
                             uninstalled_sandbox, vcnp_installed, verify_twin)
from vexds.build.obfuscate import ObfuscationRefused, apply_obfuscator, supported_obfuscators
from vexds.sandbox import open_sandbox
from vexds.build.prompt import TARGET_APP, TARGET_POC
from vexds.build.synth import synthesize
from vexds.verify import verify
from vexds.verify.gate import apply_fixed_reading, fixed_run
from vexds.verify.probes import library_reach_missing
from vexds.build.writer import fresh_sample_id, make_sample, write_sample


log = logging.getLogger("vexds")


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s :: %(message)s",
    )


@click.group()
@click.version_option(package_name="vexds")
def main() -> None:
    """VEX-DS: build VEX-labelled vulnerability datasets and evaluate VEX tools on them."""


@main.command()
@click.option("--seed", "seed_path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--out", "out_dir", type=click.Path(path_type=Path), required=True)
@click.option("--db/--no-db", "use_db", default=True,
              help="Index every generated program in <out>/vexds.db (default on).")
@click.option("--verbose/--quiet", default=False)
def run(seed_path: Path, out_dir: Path, use_db: bool, verbose: bool) -> None:
    """Run one vertical slice pass on a single seed."""
    _setup_logging(verbose)
    seed = load_seed(seed_path)
    log.info("loaded seed %s", seed.seed_id)
    # As `vexds build`: library_reach is decisive unless the probe catalogue
    # excepts the seed, so a seed that does not say where to look is refused here,
    # before any sandbox or model call (#42 review).
    missing = library_reach_missing(seed)
    if missing:
        raise click.UsageError(
            f"cannot measure library reach for {seed.seed_id}: set {', '.join(missing)}, "
            "or list it under `exceptions: library_reach:` in resources/probes.yaml")

    recorder = None
    if use_db:
        conn = dbmod.connect(Path(out_dir) / "vexds.db")
        recorder = dbmod.Recorder(conn, out_dir)

    log.info("opening sandbox for %s@%s", seed.library.purl, seed.library.version)
    with open_sandbox(
        seed.library.purl,
        seed.library.version,
        python_version=seed.library.python_version,
        extra_reqs=seed.library.extra_reqs,
    ) as sandbox:
        _run_pipeline(seed, sandbox, out_dir, recorder)


def _archive(recorder, run_id, step, program_dir: Path, **kw):
    """Write a program into its lineage folder (a D_rej one with its rejection.json);
    index it when a DB is open. The same as `vexds build` (build/run.py)."""
    return _archive_program(recorder, run_id, step, program_dir, **kw)


def _run_pipeline(seed, sandbox, out_dir: Path, recorder=None) -> None:
    # Same dataset layout as `vexds build` (store/progstore.py): one folder per
    # seed, one lineage-named folder per program in its store. The parent is
    # archived once V has decided, in D or (rejected) D_rej.
    seed_dir = out_dir / seed.seed_id
    log.info("running Synth: app, then PoC given that app")
    app = synthesize(seed, TARGET_APP)
    poc = synthesize(seed, TARGET_POC, given=app)
    synth = app.with_poc(poc)
    log.info("synth model=%s app_py=%d bytes poc_py=%d bytes",
             synth.model, len(synth.app_py), len(synth.poc_py))

    # The PoC script goes where V_dyn looks for it.
    (sandbox.workdir / "poc.py").write_text(synth.poc_py)

    run_id = None
    progstore.write_shared(seed_dir, seed, poc_py=synth.poc_py)
    if recorder is not None:
        run_id = recorder.start_run(seed, synth_model=synth.model, synth_backend=synth.backend)

    log.info("verifying as `affected`")
    aff_verdict = verify(sandbox, seed, synth.app_py, expect_affected=True, baseline=True)
    rejected = rejected_detail = None
    if aff_verdict.admitted:
        # The fixed run (#34), as in `vexds build`: a parent that still fires with
        # the library at its fixed version is rejected (#42 review).
        reading = fixed_run(sandbox, seed)
        if not apply_fixed_reading(aff_verdict, reading):
            # Blamed on the seed: the effect also fires on the fixed release, or there is
            # no fixed-version reading (2026-12-13).
            cause = rejmod.FIXED_RUN if reading.measured else rejmod.FIXED_RUN_UNAVAILABLE
            rejected = rejmod.record(rejmod.SYNTH_REJECTED, cause, rejmod.BLAMED_BY_CAUSE[cause])
            # Why there is no reading goes to rejection.json's detail, as in `vexds build`
            # (no fix, an install that failed, the app failing the harmless input).
            rejected_detail = fixed_run_record(reading).get("fixed_run_reason")
    else:
        # Rejected by V: its first failed check, blamed as `vexds build` blames an attempt.
        rejected = rejmod.record(rejmod.SYNTH_REJECTED,
                                 rejmod.synth_cause(dbmod.verdict_summary(aff_verdict)),
                                 rejmod.blamed(blame(aff_verdict)))
    synth_store = progstore.store_of(aff_verdict.admitted, held_out=False)
    synth_dir = progstore.store_path(seed_dir, synth_store, progstore.lineage_name("synth"))
    synth_pid = _archive(
        recorder, run_id, "synth", synth_dir, seed=seed, source=synth.app_py,
        poc_py=synth.poc_py, expect_affected=True, store=synth_store,
        rejection=rejected, detail=rejected_detail,
    )
    if recorder is not None:
        log.info("recorded run %s, synth program %s", run_id, synth_pid)
    log.info("V_spec: %s", aff_verdict.v_spec.detail)
    log.info("V_stat: %s", aff_verdict.v_stat.detail)
    log.info("V_dyn : %s", aff_verdict.v_dyn.detail)

    if not aff_verdict.admitted:
        log.error("affected sample REJECTED; aborting before mutation")
        sample_id = fresh_sample_id()
        sample = make_sample(
            seed=seed,
            sample_id=sample_id,
            program_source=synth.app_py,
            poc_py=synth.poc_py,
            status=VexStatus.under_investigation,
            justification=None,
            breakdown=aff_verdict,
            synth=synth.provenance(),
        )
        path = write_sample(sample, synth_dir)
        if recorder is not None:
            vid = recorder.record_verdict(synth_pid, expect_affected=True, breakdown=aff_verdict)
            recorder.record_sample(
                sample_id, program_id=synth_pid, verdict_id=vid,
                status=VexStatus.under_investigation, justification=None,
                held_out=False, json_path=path,
            )
            recorder.finish_run(run_id, "rejected")
        log.info("wrote disagreement sample to %s", path)
        sys.exit(1)

    aff_id = fresh_sample_id()
    aff_sample = make_sample(
        seed=seed,
        sample_id=aff_id,
        program_source=synth.app_py,
        poc_py=synth.poc_py,
        status=VexStatus.affected,
        justification=None,
        breakdown=aff_verdict,
        synth=synth.provenance(),
    )
    aff_path = write_sample(aff_sample, synth_dir)
    if recorder is not None:
        vid = recorder.record_verdict(synth_pid, expect_affected=True, breakdown=aff_verdict)
        recorder.record_sample(
            aff_id, program_id=synth_pid, verdict_id=vid,
            status=VexStatus.affected, justification=None,
            held_out=False, json_path=aff_path,
        )
    log.info("admitted affected sample -> %s", aff_path)

    _emit_obfuscations(
        seed=seed,
        sandbox=sandbox,
        parent_sample_id=aff_id,
        program_source=synth.app_py,
        poc_py=synth.poc_py,
        status=VexStatus.affected,
        justification=None,
        synth=synth,
        out_dir=seed_dir,
        recorder=recorder,
        run_id=run_id,
        parent_program_id=synth_pid,
        parent_benign=parent_output(aff_verdict),
        parent_name=synth_dir.name,
    )

    # Iterate over every mutation declared in the seed.
    any_disagreement = False
    for spec in seed.mutations:
        log.info("applying mutation %s (target=%s)", spec.id, spec.target_justification.value)
        installed = None                    # the seed's installed library (VCNP only)
        try:
            if spec.target_justification == VexJustification.vulnerable_code_not_present:
                installed = vcnp_installed(sandbox, seed)
            mut = apply_mutation(synth.app_py, spec, seed,
                                 manifest=progstore.build_manifest(seed, sandbox.workdir),
                                 sink_calls=parent_sink_calls(aff_verdict), installed=installed)
        except (ValueError, NotImplementedError) as exc:     # as build/run.py: a refused form is skipped
            log.warning("mutation %s skipped: %s", spec.id, exc)
            continue
        try:
            # CNP: the image without the library; VCNP: the rewritten library files.
            if mut.uninstall:
                vsandbox = uninstalled_sandbox(sandbox, mut.uninstall)
            elif mut.library_files:
                vsandbox = patched_sandbox(sandbox, seed, mut.library_files, installed["site"])
            else:
                vsandbox = sandbox
        except ValueError as exc:
            log.warning("mutation %s skipped: %s", spec.id, exc)
            continue
        library = (mut.library_files, installed["site"]) if mut.library_files else None

        log.info("verifying mutant as `not_affected` (j=%s)", spec.target_justification.value)
        na_verdict = verify(
            vsandbox,
            seed,
            mut.new_source,
            expect_affected=False,
            justification=spec.target_justification,
            # The benign run decides for not_affected, as in `vexds build`: a mutant
            # must handle the harmless input (#42 review).
            baseline=True,
            parent_output=parent_output(aff_verdict),
            vcnp=mut.vcnp,
        )
        log.info("V_spec: %s", na_verdict.v_spec.detail)
        log.info("V_stat: %s", na_verdict.v_stat.detail)
        log.info("V_dyn : %s", na_verdict.v_dyn.detail)

        mut_store = progstore.store_of(na_verdict.admitted, held_out=False)
        mut_dir = progstore.store_path(seed_dir, mut_store,
                                       progstore.lineage_name("mutate", spec.id))
        mut_pid = _archive(
            recorder, run_id, "mutate", mut_dir, seed=seed, source=mut.new_source,
            poc_py=synth.poc_py, expect_affected=False,
            justification=spec.target_justification,
            parent_program_id=synth_pid,
            transform=spec.id, store=mut_store,
            rejection=None if na_verdict.admitted else rejmod.verified("mutate", na_verdict),
        )
        if library is not None:
            progstore.write_library(mut_dir, library[0], mut.vcnp, library[1])

        na_id = fresh_sample_id()
        na_sample = make_sample(
            seed=seed,
            sample_id=na_id,
            program_source=mut.new_source,
            poc_py=synth.poc_py,
            status=(VexStatus.not_affected if na_verdict.admitted else VexStatus.under_investigation),
            justification=(spec.target_justification if na_verdict.admitted else None),
            breakdown=na_verdict,
            synth=synth.provenance(),
            mutation={
                "from_sample_id": aff_id,
                "transformation": spec.id,
                "transformation_class": mut.transformation_class,
                "target_justification": spec.target_justification.value,
            },
        )
        na_path = write_sample(na_sample, mut_dir)
        na_status = VexStatus.not_affected if na_verdict.admitted else VexStatus.under_investigation
        if recorder is not None:
            vid = recorder.record_verdict(mut_pid, expect_affected=False, breakdown=na_verdict)
            recorder.record_sample(
                na_id, program_id=mut_pid, verdict_id=vid, status=na_status,
                justification=(spec.target_justification if na_verdict.admitted else None),
                held_out=False, json_path=na_path,
            )
        if na_verdict.admitted:
            log.info("admitted not_affected/%s -> %s", spec.target_justification.value, na_path)
            _emit_obfuscations(
                seed=seed,
                sandbox=vsandbox,
                parent_sample_id=na_id,
                program_source=mut.new_source,
                poc_py=synth.poc_py,
                status=VexStatus.not_affected,
                justification=spec.target_justification,
                synth=synth,
                out_dir=seed_dir,
                parent_mutation_id=spec.id,
                recorder=recorder,
                run_id=run_id,
                parent_program_id=mut_pid,
                parent_benign=parent_output(aff_verdict),
                parent_name=mut_dir.name,
                vcnp=mut.vcnp,
                library=library,
            )
        else:
            log.warning(
                "mutant did not pass oracle, written as under_investigation -> %s",
                na_path,
            )
            any_disagreement = True

    if recorder is not None:
        recorder.finish_run(run_id, "disagreement" if any_disagreement else "ok")

    if any_disagreement:
        sys.exit(2)


def _emit_obfuscations(
    *,
    seed,
    sandbox,
    parent_sample_id: str,
    program_source: str,
    poc_py: str | None,
    status: VexStatus,
    justification: VexJustification | None,
    synth,
    out_dir: Path,
    parent_mutation_id: str | None = None,
    recorder=None,
    run_id: str | None = None,
    parent_program_id: str | None = None,
    parent_name: str = "synth",
    vcnp: dict | None = None,
    library=None,
    parent_benign: str | None = None,
) -> None:
    """Produce a held-out obfuscated variant per registered obfuscator,
    written to <out_dir>/<store>/<parent_name>.obf-<obfuscator id>/.

    The obfuscated sample carries the parent's label/justification, but V
    is re-run on the obfuscated source to *confirm* the semantics-preserving
    rewrite kept that label: each admitted variant gets its own
    fresh witness, and a rewrite that accidentally changed behavior is
    recorded as a disagreement (under_investigation) instead of being
    admitted on faith.

    As in `vexds build` (2026-11-25-full-runs-and-vstat-rule): each variant gets the
    harmless run in its source's roles, its benign answer compared with
    `parent_benign`, and an affected one also the fixed run.
    """
    expect_affected = status == VexStatus.affected
    refuse = dict(seed=seed, parent_name=parent_name, poc_py=poc_py,
                  expect_affected=expect_affected, justification=justification,
                  parent_program_id=parent_program_id)
    for obf_id in supported_obfuscators():
        try:
            obf = apply_obfuscator(program_source, obf_id, salt=parent_sample_id)
        except ObfuscationRefused as exc:
            log.warning("obfuscator %s refused for %s: %s", obf_id, parent_sample_id, exc)
            _refuse_variant(recorder, run_id, out_dir, obf_id=obf_id, source=exc.new_source,
                            reason=str(exc)[:600], **refuse)
            continue
        except Exception as exc:
            log.warning("obfuscator %s skipped for %s: %s", obf_id, parent_sample_id, exc)
            continue
        if obf.new_source == program_source:
            log.debug("obfuscator %s was a no-op for %s; skipping", obf_id, parent_sample_id)
            continue
        # Re-verify the obfuscated program against the *parent's* label.
        # On an infrastructure error (verdict.infra_error) it is run once more.
        obf_verdict = verify_twin(lambda: verify(
            sandbox,
            seed,
            obf.new_source,
            expect_affected=expect_affected,
            justification=None if expect_affected else justification,
            baseline=True,
            parent_output=parent_benign,
            vcnp=vcnp,
        ), obf_id)
        # As in build/run.py `_emit_obfs` (P11): a refused rewrite (ObfuscationRefused
        # above, or an app that did not run) goes to D_rej as obf_refused; a twin whose
        # verify errored twice tested nothing and is only logged.
        if getattr(obf_verdict, "infra_error", None):
            log.warning("obfuscator %s skipped for %s: verify errored twice (%s)",
                        obf_id, parent_sample_id, obf_verdict.infra_error)
            continue
        if not obf_verdict.v_dyn.runnable:
            log.warning("obfuscator %s refused for %s: the app did not run",
                        obf_id, parent_sample_id)
            _refuse_variant(recorder, run_id, out_dir, obf_id=obf.obfuscator_id,
                            source=obf.new_source, reason="not runnable",
                            detail=obf_verdict.v_dyn.detail[:600], verdict=obf_verdict,
                            **refuse)
            continue
        if expect_affected and obf_verdict.admitted:
            apply_fixed_reading(obf_verdict, fixed_run(sandbox, seed))
        admitted = obf_verdict.admitted
        obf_store = progstore.store_of(admitted, held_out=True)
        obf_dir = progstore.store_path(out_dir, obf_store, progstore.lineage_name(
            "obfuscate", obf.obfuscator_id, parent=parent_name))
        obf_pid = _archive(
            recorder, run_id, "obfuscate", obf_dir, seed=seed, source=obf.new_source,
            poc_py=poc_py, expect_affected=expect_affected,
            justification=None if expect_affected else justification,
            parent_program_id=parent_program_id,
            transform=obf.obfuscator_id, store=obf_store,
            rejection=None if admitted else rejmod.verified("obfuscate", obf_verdict),
        )
        if library is not None:              # a VCNP mutant's rewritten library (files, site)
            progstore.write_library(obf_dir, library[0], vcnp, library[1])
        obf_sample_id = fresh_sample_id()
        obf_sample = make_sample(
            seed=seed,
            sample_id=obf_sample_id,
            program_source=obf.new_source,
            poc_py=synth.poc_py,
            status=(status if admitted else VexStatus.under_investigation),
            justification=(justification if admitted else None),
            breakdown=obf_verdict,
            synth=synth.provenance(),
            obfuscation={
                "parent_sample_id": parent_sample_id,
                "obfuscator_id": obf.obfuscator_id,
                "description": obf.description,
                "parent_mutation_id": parent_mutation_id,
                # True iff re-verification confirmed the rewrite kept the
                # parent's label; False means the rewrite changed behavior and
                # this variant is recorded as a disagreement.
                "label_preserved": admitted,
            },
            held_out=True,
        )
        path = write_sample(obf_sample, obf_dir)
        if recorder is not None:
            vid = recorder.record_verdict(obf_pid, expect_affected=expect_affected, breakdown=obf_verdict)
            recorder.record_sample(
                obf_sample_id, program_id=obf_pid, verdict_id=vid,
                status=(status if admitted else VexStatus.under_investigation),
                justification=(justification if admitted else None),
                held_out=True, json_path=path,
            )
        if admitted:
            log.info(
                "admitted held-out obfuscation %s (parent=%s) -> %s",
                obf.obfuscator_id, parent_sample_id, path,
            )
        else:
            log.warning(
                "obfuscation %s changed the label (parent=%s); recorded as disagreement -> %s",
                obf.obfuscator_id, parent_sample_id, path,
            )


@main.group()
def db() -> None:
    """Inspect the program index DB."""


def _db_conn(out_dir: Path):
    db_path = Path(out_dir) / "vexds.db"
    if not db_path.exists():
        raise click.ClickException(f"no DB at {db_path}; run the pipeline with --db first")
    return dbmod.connect(db_path)


@db.command("stats")
@click.option("--out", "out_dir", type=click.Path(path_type=Path), required=True)
def db_stats(out_dir: Path) -> None:
    """Counts of seeds / runs / programs / verdicts / samples / replays."""
    click.echo(json.dumps(dbmod.stats(_db_conn(out_dir)), indent=2))


@db.command("programs")
@click.option("--out", "out_dir", type=click.Path(path_type=Path), required=True)
@click.option("--run", "run_id", default=None, help="Filter to one run_id.")
def db_programs(out_dir: Path, run_id: str | None) -> None:
    """List stored programs (id, step, transform, admitted, path)."""
    rows = dbmod.list_programs(_db_conn(out_dir), run_id)
    for r in rows:
        adm = {1: "admitted", 0: "disagree"}.get(r["admitted"], "-")
        click.echo(f"{r['program_id']}  {r['step']:<9} {adm:<9} "
                   f"{r['transform'] or '':<22} {r['repo_path']}")
    click.echo(f"\n{len(rows)} program(s)")


@db.command("show")
@click.option("--out", "out_dir", type=click.Path(path_type=Path), required=True)
@click.argument("program_id")
def db_show(out_dir: Path, program_id: str) -> None:
    """Dump one program's row as JSON."""
    row = dbmod.get_program(_db_conn(out_dir), program_id)
    if row is None:
        raise click.ClickException(f"unknown program_id: {program_id}")
    click.echo(json.dumps(dict(row), indent=2))


@main.command()
@click.option("--out", "out_dir", type=click.Path(path_type=Path), required=True)
@click.argument("program_id")
def replay(out_dir: Path, program_id: str) -> None:
    """Rebuild and re-run a stored program in an isolated Docker harness."""
    _setup_logging(False)
    conn = _db_conn(out_dir)
    try:
        result = replaymod.replay_program(conn, program_id, base_dir=Path(out_dir))
    except replaymod.ReplayError as exc:
        raise click.ClickException(str(exc))
    click.echo(json.dumps(result, indent=2))


@main.command()
@click.option("--out", "out_dir", type=click.Path(path_type=Path), required=True,
              help="The dataset (holds vexds.db).")
@click.option("--dest", type=click.Path(path_type=Path), required=True,
              help="Directory to write the build context to (must not exist).")
@click.argument("program_or_sample_id")
def export(out_dir: Path, dest: Path, program_or_sample_id: str) -> None:
    """Write one program's self-contained Docker build context.

    The context is what `vexds replay` builds: the program's code, the seed's
    shared files, the harness driver and a Dockerfile, so the program can be
    rebuilt and re-verified outside this repo (`docker build <dest>`)."""
    conn = _db_conn(out_dir)
    pid = program_or_sample_id
    hit = conn.execute("SELECT program_id FROM samples WHERE sample_id = ?", (pid,)).fetchone()
    if hit is not None:
        pid = hit["program_id"]
    row = dbmod.get_program(conn, pid)
    if row is None:
        raise click.ClickException(f"unknown program or sample id: {program_or_sample_id}")
    if dest.exists():
        raise click.ClickException(f"{dest} already exists")
    try:
        progstore.assemble_context(
            Path(out_dir) / row["repo_path"], dest,
            expect_affected=bool(row["expect_affected"]), justification=row["justification"])
    except progstore.PreReworkProgramError as exc:
        raise click.ClickException(str(exc))
    click.echo(f"wrote the build context of {pid} ({row['repo_path']}) to {dest}")


from vexds.cli.commands import register  # noqa: E402

register(main)


if __name__ == "__main__":
    main()
