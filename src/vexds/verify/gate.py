"""The gate V = V_spec /\\ V_stat /\\ V_dyn: runs all three roles and combines the verdicts.

Split out of the former single verify.py; see vexds.verify for the full contract.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from vexds.spec.models import Seed, VSpecSpec, VexJustification, is_provided_app, is_transitive
from vexds.sandbox import Sandbox

from vexds.verify.dyn import VDynResult, v_dyn_baselined
from vexds.verify.probes import ProbeResult
from vexds.verify.spec import (VSpecResult, _purl_project, cnp_call_only, cnp_import_module,
                               resolve_wrapper_file, staged_app_files, v_spec, v_spec_files,
                               v_spec_mutant_files, v_spec_through_m, wrapper_package)
from vexds.verify.stat import REACH_ENGINES, VStatResult, _sandbox_site_packages, rule_label, v_stat


# --------------------------------------------------------------------------
# Composite verdict
# --------------------------------------------------------------------------


@dataclass
class VerdictBreakdown:
    v_spec: VSpecResult
    v_stat: VStatResult
    v_dyn: VDynResult
    # Whether V_stat is REQUIRED for admission (default True -> the hard gate).
    # Set False by `verify()` when the seed's `v_stat.mode == "advisory"`, i.e. a
    # provided program (2026-11-25): admission rests on V_spec ∧ V_dyn and V_stat
    # is recorded but not gating.
    v_stat_required: bool = True
    # Set when the verdict is NOT a judgement of the program but a failure of the
    # machinery that should have judged it (the container timed out, printed no
    # verdict, or could not run). Such a verdict says nothing about the app or the
    # PoC, so the retry loop retries the same pair and never regenerates either
    # (PR #33 review). None for every real verdict.
    infra_error: str | None = None

    @property
    def admitted(self) -> bool:
        # Independent conjunction V_spec ∧ V_stat ∧ V_dyn -- for BOTH direct and
        # transitive seeds. The transitive V_stat uses the c.loc-BOUNDARY CodeQL
        # query over the full closure (app + local wrapper M + L), which proves
        # reachability to the library's vulnerable ENTRY API for every class
        # (SSRF / cmd-inj / SSTI / deserialization). With that query V_stat passes
        # on its own for a faithful transitive fixture, so both gates are hard,
        # matching the boundary result (hard-gate overlap = every admitted seed
        # passed BOTH V_dyn and V_stat).
        #
        # EXCEPTION (v_stat_required=False, v_stat.mode="advisory"): a provided
        # program, a real project whose code we did not write; admission rests on
        # V_spec ∧ V_dyn, and V_stat is still run and recorded, just not gating.
        # A synthesized program is always hard (2026-11-25-full-runs-and-vstat-rule).
        v_stat_ok = self.v_stat.ok or not self.v_stat_required
        return self.v_spec.ok and v_stat_ok and self.v_dyn.ok


#: The port-bind wait the container envelopes were sized for (VDynSpec's default).
DEFAULT_START_WAIT_S = 8.0


def start_wait_extra_s(seed: Seed) -> float:
    """Seconds a launch of this seed's app may wait for its port beyond the default,
    added to the container envelopes once per launch, so a seed that sets a longer
    `v_dyn.start_timeout_seconds` is not killed by Docker before its runs end, and a
    seed on the default keeps its old envelope exactly (#104 review)."""
    return max(0.0, float(seed.verification.v_dyn.start_timeout_seconds) - DEFAULT_START_WAIT_S)


def _v_stat_on(src_path, app_files: dict[str, str] | None, spec, **kwargs):
    """`v_stat` on app.py, or on a clean copy of a staged app's files (so the PoC
    and the harness's own files cannot make it alert)."""
    if not app_files:
        return v_stat(src_path, spec, **kwargs)
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory(prefix="vexds-vstat-app-") as tmp:
        for rel, text in app_files.items():
            dst = Path(tmp) / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(text, encoding="utf-8")
        return v_stat(Path(tmp), spec, **kwargs)


def _verify_docker(
    sandbox: Sandbox,
    seed: Seed,
    source: str,
    *,
    expect_affected: bool,
    justification: VexJustification | None,
    baseline: bool = False,
    parent_output: str | None = None,
    vcnp: dict | None = None,
) -> VerdictBreakdown:
    """Docker backend: stage the candidate and run the *whole* oracle inside a
    throwaway per-CVE container via run_harness.py (the exact driver replay.py
    uses), then reconstruct the VerdictBreakdown from its JSON verdict.

    The verdict is the same code path as the host backend (run_harness.py imports
    and calls this module's `verify` inside the container), so admit/reject is
    identical; only the *isolation* differs -- canary on a per-container tmpfs,
    port in the container's own netns, teardown by container exit.
    """
    from vexds.sandbox import docker as dockersandbox
    from vexds.store.progstore import RUN_HARNESS, build_harness_spec

    wd = sandbox.workdir

    # The PoC script (poc.py) is already in the workdir, which the container mounts
    # as /app; nothing about it needs staging here.
    (wd / "app.py").write_text(source)
    (wd / "seed.json").write_text(seed.model_dump_json())
    (wd / "run_harness.py").write_text(RUN_HARNESS)
    harness = build_harness_spec(
        seed,
        expect_affected=expect_affected,
        justification=None if expect_affected else justification,
        baseline=baseline,
        parent_output=parent_output,
        vcnp=vcnp,
    )
    (wd / "harness.json").write_text(json.dumps(harness, indent=2))

    rule = rule_label(seed.verification.v_stat.engine, seed.verification.v_stat.bandit_rule,
                      seed.cve.location.fq_call)
    # The reachability V_stat (CodeQL, then Pysa) builds a CodeQL database (over the
    # whole install closure for a transitive seed) and a Pyre project, which need far
    # more scratch space, memory and wall-clock than Bandit. Widen the container
    # envelope for those seeds only; a Bandit seed keeps the original 2g / 128m / +60s.
    is_reach = seed.verification.v_stat.engine in REACH_ENGINES
    v = dockersandbox.run_verify_container(
        sandbox.docker_image or "",
        wd,
        # The baseline is a second launch of the app inside the same container; each
        # launch may wait longer than the default for its port (#104 review).
        run_timeout_s=(seed.verification.v_dyn.timeout_seconds
                       + (900 if is_reach else 60)
                       + (seed.verification.v_dyn.timeout_seconds + 30 if baseline else 0)
                       + start_wait_extra_s(seed) * (2 if baseline else 1)),
        **dockersandbox.isolation_limits(seed.verification.v_stat.engine),
    )

    if "docker_error" in v or v.get("parse_error"):
        detail = (
            f"docker verify failed: {v.get('docker_error', 'parse error')}"
            f" (exit={v.get('exit_code')}); stderr: {v.get('stderr', '')!r}"
        )
        fail = VerdictBreakdown(
            v_spec=VSpecResult(ok=False, location_calls_found=0, detail=detail),
            v_stat=VStatResult(ok=False, rule=rule, issues_for_rule=0, raw={}, detail=detail),
            v_dyn=VDynResult(
                ok=False, location_reached=False, side_effect_observed=False,
                runnable=False, server_exit_code=v.get("exit_code"),
                duration_s=0.0, detail=detail,
            ),
            v_stat_required=(seed.verification.v_stat.mode == "hard"),
            infra_error=None if _is_oom_kill(v) else detail[:200],
        )
        return fail

    return breakdown_from_container(
        v, rule=rule, v_stat_required=(seed.verification.v_stat.mode == "hard"))


def _is_oom_kill(v: dict) -> bool:
    """The container was killed for memory (exit 137 = SIGKILL). That is the
    program's doing -- an app that eats the container's memory -- so it stays a
    real, blameable failure instead of an infrastructure error."""
    return v.get("exit_code") == 137


def breakdown_from_container(
    v: dict, *, rule: str, v_stat_required: bool
) -> VerdictBreakdown:
    """Rebuild a VerdictBreakdown from run_harness.py's one JSON line.

    THE receiving half of the container hop; `store/progstore.RUN_HARNESS` is
    the sending half. Anything the two disagree about is silently lost, which
    is exactly how `library_file_reached` came to be a constant False on the
    only backend there is: the runner computed it, the sender never wrote it,
    and this reader never asked. Extracted from `_verify_docker` so the hop can
    be tested without Docker -- see tests/unit/test_vdyn_probes.py.
    """
    return VerdictBreakdown(
        v_spec=VSpecResult(
            ok=bool(v.get("v_spec_ok")),
            location_calls_found=int(v.get("v_spec_calls_found", 0)),
            detail=v.get("v_spec_detail", ""),
            via=tuple(v.get("v_spec_via") or ()),
        ),
        v_stat=VStatResult(
            ok=bool(v.get("v_stat_ok")),
            rule=rule,
            issues_for_rule=int(v.get("v_stat_issues", 0)),
            raw=dict(v.get("v_stat_raw") or {}),
            detail=v.get("v_stat_detail", ""),
        ),
        v_dyn=VDynResult(
            ok=bool(v.get("v_dyn_ok")),
            location_reached=bool(v.get("location_reached")),
            side_effect_observed=bool(v.get("side_effect_observed")),
            runnable=bool(v.get("runnable")),
            server_exit_code=v.get("exit_code"),
            duration_s=float(v.get("duration_s", 0.0) or 0.0),
            detail=v.get("v_dyn_detail", ""),
            # Needed by the transitive admission profile; container emits it.
            library_function_reached=bool(v.get("library_function_reached")),
            # Was silently dropped here (and not serialised the other side), so
            # every recorded value on the Docker path -- the only backend -- was
            # a constant False. Measurement-only, but the library_reach probe
            # reports it, so it has to survive the hop.
            library_file_reached=bool(v.get("library_file_reached")),
            probes=[ProbeResult.from_dict(p) for p in (v.get("probes") or [])],
            # SYNTH's retry feedback reads it (#80); a harness from before it has none.
            app_output=dict(v.get("app_output") or {}),
        ),
        v_stat_required=v_stat_required,
    )


def verify(
    sandbox: Sandbox,
    seed: Seed,
    source: str,
    *,
    expect_affected: bool,
    justification: VexJustification | None = None,
    baseline: bool = False,
    parent_output: str | None = None,
    vcnp: dict | None = None,
) -> VerdictBreakdown:
    """Run V_spec, V_stat, V_dyn and return the conjunction.

    `baseline=True` adds the benign run (V_dyn fires the PoC once more with
    `--benign`; probes `benign_no_effect`, `benign_handled`, `benign_answer`):
    for an affected parent being admitted, and for a not_affected mutant, with
    `parent_output` = the parent's answer to the same benign input. Leave it off
    for obfuscations, which preserve a parent that was already checked.

    `justification` parameterizes V_spec (and V_stat's expected polarity)
    when the proposed label is not_affected; it is ignored when
    `expect_affected=True`.

    `vcnp` is a VCNP mutant's record (`verify.vcnp.VCNP_KEYS`: the dummies in the
    installed library). V_spec then checks the library first, then the app
    (`verify.vcnp.check_installed`), and V_dyn's runner finds the feature-off
    raises in the library functions it names.

    On the docker backend the three oracles run *inside* a per-CVE container
    (see `_verify_docker`); on the default host backend they run in-process /
    as host subprocesses, exactly as before.
    """
    if is_transitive(seed) and not seed.cve.location.reach_via:
        # Cathrine's rule on #37: the build names the wrapper first (`build.run.run_seed`).
        raise ValueError(f"{seed.seed_id}: a transitive seed is verified only once its wrapper "
                         "is named (reach_via is empty)")
    if getattr(sandbox, "backend", "host") == "docker":
        return _verify_docker(
            sandbox, seed, source,
            expect_affected=expect_affected, justification=justification,
            baseline=baseline, parent_output=parent_output, vcnp=vcnp,
        )
    src_path = sandbox.workdir / "app.py"
    src_path.write_text(source)
    location = seed.cve.location
    # Transitive seed knobs (both empty/False for every direct-dep seed, so the
    # calls below reduce to their previous form exactly): reach_via is the V_spec
    # wrapper alias; a transitive+codeql seed additionally builds the CodeQL DB
    # over the sandbox's full installed closure so a cross-package taint path is
    # findable.
    reach_via = tuple(location.reach_via)
    stat_source_root = (
        _sandbox_site_packages(sandbox)
        if is_transitive(seed) and seed.verification.v_stat.engine in REACH_ENGINES
        else None
    )
    # V_spec source selection. A transitive seed's M is installed in site-packages
    # (`app.deps`, handoff/2026-11-05-transitive-m-as-dependency): a not_affected
    # mutant rewrites app.py's call to M, and M never changes, so the postcondition
    # is checked on app.py with `reach_via` (the wrapper call is the location).
    # Only when M sits in the workdir (a closure staged without `app.deps`, the old
    # layout) does a mutant edit M's file, checked by the direct fq_call (reach_via
    # cleared). Affected samples and direct seeds check app.py.
    provided = is_provided_app(seed)
    spec_source, spec_reach_via = source, reach_via
    # A real app's M is always a pip package (wrapper_package), never a folder of the
    # app's to mutate: titiler-eopf's own `titiler/` is not M.
    if is_transitive(seed) and not expect_affected and not provided:
        wrapper = resolve_wrapper_file(seed, sandbox.workdir)
        if wrapper is not None:
            spec_source, spec_reach_via = wrapper[1], ()
    # The manifest a component_not_present mutant must still declare L in (the
    # transitive lock in the workdir, else the direct seed's requirements.txt);
    # v_spec ignores it for every other justification.
    from vexds.store.progstore import build_manifest
    spec_kwargs = dict(
        expect_present=expect_affected,
        justification=justification if not expect_affected else None,
        reach_via=spec_reach_via,
        cwes=tuple(seed.cve.cwe),
        manifest=build_manifest(seed, sandbox.workdir),
        library=_purl_project(seed.library.purl),
        # The import a CNP mutant guards: L's, or a transitive app's import of M
        # when M is a dependency outside the workdir (no wrapper file found above).
        location_module=(cnp_import_module(location) if spec_reach_via and is_transitive(seed)
                         else location.module),
    )
    # V_spec of the affected parent: one check per case (#101 review). Whether L is
    # reached through a wrapper M (`is_transitive`) and, for a direct seed, who wrote
    # the app (`is_provided_app`) decide it:
    #   A  synthesized, direct  app.py calls fq_call
    #   C  provided, direct     any of the app's own files calls fq_call (titiler-multidim)
    #   T  transitive           the app's own files, M left out, call the wrapper, and never
    #                           call fq_call or import L: SYNTH's app.py next to its M folder,
    #                           or a real app (titiler-eopf: titiler/eopf/main.py calls
    #                           TilerFactory) with M a pip package. M is a dependency, not
    #                           the product: V_dyn shows L is reached
    #                           (handoff/2026-11-05-transitive-m-as-dependency).
    # Mutants are checked on app.py (A, and T with M installed: app.py's call to M), or
    # on M's mutated file when M sits in the workdir (old layout). A real app's call
    # need not be in app.py (#63 point 5): its mutants (#109), direct or transitive, are
    # checked over all of its files, which the caller staged in the workdir mutated,
    # all or nothing (`v_spec_mutant_files`); V_stat reads the same files.
    mutant_files = staged_app_files(sandbox.workdir) if provided and not expect_affected else None
    app_files = (staged_app_files(sandbox.workdir)
                 if provided and expect_affected and not is_transitive(seed) else mutant_files)
    if mutant_files is not None:
        if justification == VexJustification.component_not_present:
            # The call-only guard, when M imports without L (#109): every call is in it.
            # A direct app always guards L's import (`build.run.cnp_calls_only`).
            spec_kwargs["cnp_call_only"] = (is_transitive(seed) and cnp_call_only(
                mutant_files, seed.verification.v_spec.affected_must_contain_call_to, spec_reach_via,
                spec_kwargs["location_module"]))
        spec_res = v_spec_mutant_files(mutant_files, seed.verification.v_spec, **spec_kwargs)
    elif not expect_affected:
        spec_res = v_spec(spec_source, seed.verification.v_spec, **spec_kwargs)
    elif is_transitive(seed):                                                    # T
        spec_res = v_spec_through_m(staged_app_files(sandbox.workdir),
                                    wrapper_package(reach_via, sandbox.workdir),
                                    location.fq_call, reach_via,
                                    library=(location.module or "").split(".")[0] or None)
    elif app_files:                                                              # C
        spec_res = v_spec_files(app_files, seed.verification.v_spec, **spec_kwargs)
    else:                                                                        # A
        spec_res = v_spec(spec_source, seed.verification.v_spec, **spec_kwargs)
    vcnp_check = (vcnp is not None and not expect_affected
                  and justification == VexJustification.vulnerable_code_not_present)
    if vcnp_check:
        # The app is the parent's and still calls fq_call, so the app-side absence
        # check does not apply; the library check (which also counts the calls to
        # fq_call) is V_spec. The calls are in `spec_source`: app.py for a direct
        # seed, the wrapper M for a transitive one whose M is in the workdir (app.py
        # calls M, not fq_call), or app.py's call to the wrapper when M is a
        # dependency (`spec_reach_via`); for a real app, in any of its files (#109).
        from vexds.verify.vcnp import check_installed
        site = _sandbox_site_packages(sandbox)
        lib_ok, lib_detail = (check_installed(vcnp, mutant_files or spec_source, site, spec_reach_via)
                              if site is not None
                              else (False, "library: no site-packages in this sandbox"))
        spec_res = VSpecResult(ok=lib_ok, location_calls_found=spec_res.location_calls_found,
                               detail=lib_detail)
    stat_venv = (seed.verification.v_stat.engine in REACH_ENGINES
                 and getattr(sandbox, "venv_dir", None) is not None)
    # A transitive seed's V_stat stages app.py, the app's own packages beside it (the
    # mutated files of a real app among them) and the installed closure itself
    # (`stat._stage_transitive_source_root`); it takes app.py's path, not a copy of
    # the files (dtale's VCNIEP mutant, 2026-11-10).
    stat_res = _v_stat_on(
        src_path, app_files if stat_source_root is None else None,
        seed.verification.v_stat,
        expect_alert=expect_affected or vcnp_check,
        justification=justification if not expect_affected and not vcnp_check else None,
        fq_call=seed.cve.location.fq_call,
        source_root=stat_source_root,
        module=seed.cve.location.module,
        cwe=seed.cve.cwe,
        # Pysa resolves the sink with the app's interpreter and reads the installed
        # library from its site-packages.
        site_packages=_sandbox_site_packages(sandbox) if stat_venv else None,
        python=sandbox.python if stat_venv else None,
    )
    dyn_res = v_dyn_baselined(
        sandbox, seed, expect_reached=expect_affected, baseline=baseline,
        parent_output=parent_output,
        justification=justification.value if justification and not expect_affected else None,
        feature_off_defs=(list(vcnp["dummies"]) if vcnp_check else None))
    return VerdictBreakdown(
        v_spec=spec_res, v_stat=stat_res, v_dyn=dyn_res,
        v_stat_required=(seed.verification.v_stat.mode == "hard"),
    )


# --------------------------------------------------------------------------
# The fixed run (#34): the same app and PoC, the library at its fixed version
# --------------------------------------------------------------------------

#: In-container driver for the fixed run: V_dyn only (V_spec and V_stat read the
#: code, which does not change with the library version), with the fixed run's
#: probe as a follow-up, then the harmless input (`poc.py --benign`, V_dyn's own
#: benign run) for its `benign_handled` reading; printed as one JSON line.
FIXED_DRIVER_FILE = "run_fixed.py"
FIXED_DRIVER = '''\
"""Auto-generated in-container driver for the fixed run. Do not edit by hand."""
import json
from pathlib import Path

from vexds.sandbox import Sandbox
from vexds.spec.models import Seed
from vexds.verify.dyn import _benign_run, v_dyn
from vexds.verify.probes import FIXED_PROBE, HANDLED_PROBE, fixed_probes_for

seed = Seed.model_validate_json(Path("seed.json").read_text())
sandbox = Sandbox(library_purl=seed.library.purl, library_version=seed.library.version,
                  venv_dir=Path("/usr/local"), workdir=Path("/app"))
run = v_dyn(sandbox, seed, expect_reached=True, followup=fixed_probes_for())
readings, _ = _benign_run(sandbox, seed, expect_affected=True, parent_output=None)
handled = next((r for r in readings if r.name == HANDLED_PROBE), None)
print(json.dumps({"fixed": run.probe(FIXED_PROBE).to_dict(), "detail": run.detail[:400],
                  "harmless": handled.to_dict() if handled is not None else None}))
'''


def _fixed_seed(seed: Seed, fixed: str) -> Seed:
    """The seed as the fixed image installs it: the library at `fixed` (a release, or a
    commit ref `git+<repo>@<hash>`), and for a staged app closure, the library pin
    flipped to it (installed after the lock). The app and the PoC are the parent's."""
    from vexds.sandbox import library_requirement
    library = seed.library.model_copy(update={"version": fixed})
    update: dict = {"library": library}
    if seed.app is not None:
        pin = library_requirement(_purl_project(seed.library.purl), fixed)
        update["app"] = seed.app.model_copy(update={"library_pin": pin})
    return seed.model_copy(update=update)


#: Why a fixed run gave no reading: the start of its probe's evidence.reason, and the
#: kind the build summary and `vexds report paper` count it under.
NO_FIXED_VERSION = "no fixed version"
FIXED_NOT_DOCKER = "the fixed run needs the docker backend"
FIXED_IMAGE_FAILED = "the fixed image did not build"
FIXED_NO_READING = "the fixed run gave no reading"
FIXED_APP_FAILS = "the app fails on the fixed version (harmless input)"
UNAVAILABLE_KINDS = (
    (NO_FIXED_VERSION, "no fixed version"),
    (FIXED_APP_FAILS, "app fails on the fixed version"),
    (FIXED_IMAGE_FAILED, "image did not build"),
    (FIXED_NO_READING, "no reading"),
    ("the app did not run", "no reading"),        # NoEffectProbe, unmeasured in the fixed container
    (FIXED_NOT_DOCKER, "not docker"),
)


def unavailable_kind(reason: str | None) -> str:
    """The kind of an unavailable fixed run's reason: "no fixed version", "app fails on
    the fixed version", "image did not build", "no reading", "not docker", else
    "unknown" (no reason recorded)."""
    for prefix, kind in UNAVAILABLE_KINDS:
        if (reason or "").startswith(prefix):
            return kind
    return "unknown"


def with_harmless(reading: ProbeResult, harmless: ProbeResult | dict | None) -> ProbeResult:
    """The fixed run's reading, judged with the harmless input's `benign_handled` on the
    fixed version (Jawed, 2026-12-10). The PoC run's own `app_ran` only says the process
    started: with linuxfabrik-lib at 5.0.0 the handler raised TypeError, the PoC saw a
    dropped connection, and "no effect" read as a pass.

    - the PoC's effect fired on the fixed version: the reading as it is, a rejection
      (`fixed_run`), whatever the harmless input did there: the effect on the fixed
      release means the sample does not test its CVE (Jawed, 2026-12-13);
    - harmless input handled: the reading as it is (no effect passes, even if the
      PoC's own request raised: a fix may block the attack by raising);
    - harmless input measured and NOT handled, no effect: unavailable, FIXED_APP_FAILS,
      never a pass (the gate rejects it as `fixed_run_unavailable`, 2026-12-13);
    - no harmless reading (unmeasured, a PoC without --benign, an older container):
      the reading as it is, with the harmless check recorded as not measured.

    The harmless reading goes into `evidence["harmless"]` either way.
    """
    if isinstance(harmless, dict):
        harmless = ProbeResult.from_dict(harmless)
    if harmless is None:
        rec = {"measured": False, "reason": "no harmless reading"}
    else:
        ev = harmless.evidence or {}
        rec = {"measured": harmless.measured, "triggered": harmless.triggered,
               **{k: ev[k] for k in ("errors", "statuses", "exit_code", "reason") if k in ev}}
    reading.evidence["harmless"] = rec
    effect = reading.measured and not reading.triggered
    if not effect and harmless is not None and harmless.measured and not harmless.triggered:
        return ProbeResult(reading.name, reading.family, False, reading.role, measured=False,
                           evidence={**reading.evidence, "reason": FIXED_APP_FAILS,
                                     "poc_reading": {"measured": reading.measured,
                                                     "triggered": reading.triggered}})
    return reading


def fixed_run_summary(parents: list[tuple[str, str | None, str | None]]) -> dict:
    """The fixed run's outcomes over the parents that reached it (SYNTH admitted them),
    from (seed_id, fixed_run state, reason): `checked` parents, of which `clean` passed,
    `fires` were rejected for the effect, and `no_fixed_run` had no reading, by kind of
    reason and by seed. Since 2026-12-13 those are rejected too (`fixed_run_unavailable`);
    in a build made before, they were admitted. Counts are per row, not per seed id: one
    seed can have a parent in several `report paper --part` inputs (PR #183 review);
    `seeds` gives each seed's distinct reasons, joined with "; "."""
    ran = [(sid, state, reason) for sid, state, reason in parents
           if state in ("clean", "fires", "unavailable")]
    missing = [(sid, reason) for sid, state, reason in ran if state == "unavailable"]
    by_kind: dict[str, int] = {}
    seeds: dict[str, list[str]] = {}
    for sid, reason in missing:
        by_kind[unavailable_kind(reason)] = by_kind.get(unavailable_kind(reason), 0) + 1
        why = seeds.setdefault(sid, [])
        if reason not in why:
            why.append(reason)
    return {"checked": len(ran), "clean": sum(1 for _, st, _ in ran if st == "clean"),
            "fires": sum(1 for _, st, _ in ran if st == "fires"), "no_fixed_run": len(missing),
            "by_reason": dict(sorted(by_kind.items())),
            "seeds": {sid: why[0] if len(why := seeds[sid]) == 1 else "; ".join(map(str, why))
                      for sid in sorted(seeds)}}


def fixed_run(sandbox: Sandbox, seed: Seed) -> ProbeResult:
    """Fire the parent's PoC at the same app with the library at
    `seed.library.fixed_version` (or, when the fix never reached PyPI, at
    `library.fixed_commit`), in a second container, and read `fixed_no_effect`.
    The evidence's `fixed_version` is what was installed: the release, or
    `git+<repo>@<hash>`.

    Unmeasured (state `unavailable`; `apply_fixed_reading` rejects it, 2026-12-13) when
    there is no fixed version, the sandbox is not Docker (the host backend, tests only),
    the fixed image does not build, the container gives no reading, or the app fails
    the harmless input on the fixed version (`with_harmless`; the container runs
    `poc.py --benign` after the PoC). The run uses a copy of the workdir, so the
    parent's own captures are untouched.
    """
    import shutil
    import tempfile
    from pathlib import Path

    from vexds.sandbox import docker as dockersandbox
    from vexds.verify.probes import fixed_probes_for

    probe = fixed_probes_for()[0]

    def unavailable(reason: str, **evidence) -> ProbeResult:
        return probe.result(False, measured=False, reason=reason, **evidence)

    fixed = seed.library.fixed_install
    if not fixed:
        return unavailable(NO_FIXED_VERSION)
    if getattr(sandbox, "backend", "host") != "docker":
        return unavailable(FIXED_NOT_DOCKER)
    fseed = _fixed_seed(seed, fixed)
    try:
        if fseed.app is not None:
            image = dockersandbox.ensure_app_image(
                fseed.app, python_version=seed.library.python_version)
        else:
            image = dockersandbox.ensure_cve_image(
                seed.library.purl, fixed, extra_reqs=seed.library.extra_reqs,
                python_version=seed.library.python_version)
    except Exception as exc:  # noqa: BLE001 - a failed build is "unavailable", not a crash
        return unavailable(f"{FIXED_IMAGE_FAILED}: {type(exc).__name__}",
                           fixed_version=fixed)

    wd = Path(tempfile.mkdtemp(prefix="vexds-fixed-"))
    try:
        shutil.copytree(sandbox.workdir, wd, dirs_exist_ok=True)
        (wd / "seed.json").write_text(fseed.model_dump_json())
        (wd / FIXED_DRIVER_FILE).write_text(FIXED_DRIVER)
        out = dockersandbox.run_verify_container(
            image, wd, driver=FIXED_DRIVER_FILE,
            # two runs: the PoC's and the harmless input's
            run_timeout_s=2 * (seed.verification.v_dyn.timeout_seconds + start_wait_extra_s(seed)) + 60)
    finally:
        shutil.rmtree(wd, ignore_errors=True)
    if "fixed" not in out:
        return unavailable(FIXED_NO_READING, fixed_version=fixed,
                           error=str(out.get("docker_error") or "")[:200],
                           stderr=str(out.get("stderr") or "")[-300:])
    reading = ProbeResult.from_dict(out["fixed"])
    reading.evidence["fixed_version"] = fixed
    return with_harmless(reading, out.get("harmless"))


def apply_fixed_reading(verdict: VerdictBreakdown, reading: ProbeResult) -> bool:
    """Append the fixed run's reading to an admitted parent's (or its obfuscated
    variant's) verdict, and reject it when the reading is not a pass: a measured
    failure (the effect fired on the fixed version: rej_cause `fixed_run`), and,
    since 2026-12-13 (Jawed), no reading at all, whatever the reason (no fixed
    version, the app fails the harmless input on it, the image did not build, no
    reading, the host backend: rej_cause `fixed_run_unavailable`). A sample whose
    CVE is not shown to go away on the fixed version is not admitted. Returns
    whether it is still admitted."""
    verdict.v_dyn.probes.append(reading)
    state = "?" if not reading.measured else reading.triggered
    verdict.v_dyn.detail += f"; fixed run: {reading.name}={state}({reading.role})"
    if reading.measured and not reading.triggered:
        verdict.v_dyn.ok = False
        verdict.v_dyn.detail += (
            f"; REJECTED: the effect also fires with the library at "
            f"{reading.evidence.get('fixed_version')}, so the sample does not test its CVE")
    elif not reading.measured:
        verdict.v_dyn.ok = False
        verdict.v_dyn.detail += (
            f"; REJECTED: no fixed-version reading ({reading.evidence.get('reason') or 'no reason'}), "
            f"so the sample is not shown to test its CVE")
    return verdict.admitted
