"""Load resources/probes.yaml and resolve a seed to the probes that apply.

Two layers, kept apart on purpose:

* **The catalogue** -- `resources/probes.yaml` -- names every probe that
  exists, its family (what it looks at), the channel it observes, and which Python class implements
  it. It ships versioned with the code because it defines the oracle, exactly
  like `xi_cwe.yaml` and `cwe_categories.yaml` beside it.

* **The selection** -- `probes_for(seed)` -- decides which of them apply to one
  seed and in what role.

## How selection works in this phase, and why

The original design proposed CWE profiles as
the primary mechanism with a per-seed list as an override. That is inverted
here: explicit per-seed selection is primary and CWE profiles are a later
defaulting layer. It keeps the "is the profile key CWE, category or exploit
kind?" question open instead of letting it block, and it makes parity provable
rather than argued -- every seed states exactly the probe it already had.

But `spec/models.py` is frozen while the seed YAML is split into app/poc/
verifier files, so there is nowhere to put an explicit list yet. Until then
the selection is DERIVED from the field that already encodes it:

    verification.v_dyn.witness: filesystem   -> fs_region         (decides_both)
                                             -> fs_marker         (recorded)
    verification.v_dyn.witness: ssrf_canary  -> ssrf_canary_hit   (decides_both)
    verification.v_dyn.witness: file_read    -> file_read_canary  (decides_both)
    always                                   -> library_reach     (decides_affected)
      unless the seed is listed in the catalogue's
      `exceptions: library_reach:`           -> library_reach     (recorded)
    always                                   -> runnable          (decides_not_affected)

The benign run's probes (`benign_probes_for`) take their roles from BENIGN_ROLES,
per direction, with a not_affected mutant's justification overriding some of them
(JUSTIFICATION_BENIGN_ROLES). One override also depends on the seed: a VCCA
mutant's `vulnerable_function_reached` decides only when the seed lists
`vulnerable_functions` and the catalogue does not except its library_reach
(`vcca_reach_role`).

The filesystem row changed on 2026-09-30 (wiki/decisions/2026-09-30-synth-
targets.md, decision 5): the witness is now a dedicated watched
directory, and the old named marker is recorded only. Programs whose PoC still
writes the old marker are therefore no longer admitted; that was accepted
(decision 13). `_select` below is the ONE function the seed-file split has to touch: when
`verification.v_dyn.probes` lands, read it there and fall back to the witness
map for seeds that have not been migrated.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Iterable

import yaml

from vexds.paths import RESOURCES
from vexds.verify.probes.base import (
    ROLE_DECIDES_AFFECTED,
    ROLE_DECIDES_BOTH,
    ROLE_DECIDES_NOT_AFFECTED,
    ROLE_RECORDED,
    Probe,
)
from vexds.verify.probes.fs import DirNewFileProbe, FileExistsProbe, FileReadCanaryProbe
from vexds.verify.probes.generic import (
    AppAuditProbe,
    AppStartedProbe,
    LibraryNotReachedProbe,
    LibraryReachProbe,
    PocClientProbe,
    PocDeliveredProbe,
    VulnerableFunctionReachedProbe,
)
from vexds.verify.probes.net import CanaryHttpHitProbe, canary_port
from vexds.verify.probes.rerun import (
    ComponentAbsentProbe, NoEffectProbe, RequestHandledProbe, SameAnswerProbe, SinkArgsProbe,
    PocSinkArgsProbe, SinkArgsConstantProbe)
from vexds.verify.probes.feature_off import FeatureOffHandledProbe, FeatureOffReachedProbe

CATALOGUE_FILE = "probes.yaml"

#: The benign run's probes (decision 18 of wiki/decisions/2026-09-30-synth-targets.md,
#: extended 2026-10-13). The run happens in dyn.v_dyn_baselined; the roles live here.
BASELINE_PROBE = "benign_no_effect"
#: The same reading in verdicts recorded before 2026-10-13.
LEGACY_BASELINE_PROBE = "benign_baseline"
HANDLED_PROBE = "benign_handled"
ANSWER_PROBE = "benign_answer"
#: The sink's arguments in the benign run (D5): the value VCCA and IMAE use.
SINK_ARGS_PROBE = "benign_sink_args"
#: Whether the library is installed in the run's image (CNP's evidence).
COMPONENT_PROBE = "component_absent"
VCNP = "vulnerable_code_not_present"
#: The feature-off mutations' probes (wiki/decisions/2026-10-21-feature-off-expected-
#: error.md): the attack reached the deliberate raise (PoC run); the harmless run
#: raised nothing but it. Decisive for the dead guard, CNP and VCNP, recorded otherwise.
FEATURE_OFF_REACH_PROBE = "feature_off_reached"
FEATURE_OFF_HANDLED_PROBE = "feature_off_handled"
VCNIEP = "vulnerable_code_not_in_execute_path"
CNP = "component_not_present"
FEATURE_OFF = frozenset({VCNIEP, CNP, VCNP})
VCCA = "vulnerable_code_cannot_be_controlled_by_adversary"
#: VCCA's runtime check (#109): the PoC run's sink arguments (recorded), and the benign
#: run's comparison with them (decisive for VCCA). Both only on a VCCA mutant.
POC_SINK_ARGS_PROBE = "poc_sink_args"
SINK_CONSTANT_PROBE = "sink_args_constant"
#: The library's vulnerable function did not run: decisive for the dead guard and CNP
#: (#109), on those mutants only.
LIBRARY_NOT_REACHED_PROBE = "library_not_reached"
NOT_REACHED = frozenset({VCNIEP, CNP})
#: One of the seed's `vulnerable_functions` ran in the benign run (#136, P5): a VCCA
#: mutant's constant must still reach the vulnerable code, not only the entry point
#: (pyyaml's constant reached `load`, never `FullConstructor.construct_python_*`).
VULN_REACHED_PROBE = "vulnerable_function_reached"

#: The benign run's roles, per direction. `benign_handled` decides both ways: a
#: parent or a mutant that crashes on a harmless input is rejected, so it takes
#: `decides_affected` on the affected side and `decides_not_affected` on the
#: not_affected side. The others are recorded only: flip a role here to make one
#: decisive (`v_dyn_baselined` recomputes the verdict).
BENIGN_ROLES: dict[str, tuple[str, str]] = {
    #                (affected parent,   not_affected mutant)
    BASELINE_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
    HANDLED_PROBE: (ROLE_DECIDES_AFFECTED, ROLE_DECIDES_NOT_AFFECTED),
    ANSWER_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
    SINK_ARGS_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
    COMPONENT_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
    FEATURE_OFF_HANDLED_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
    SINK_CONSTANT_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
    VULN_REACHED_PROBE: (ROLE_RECORDED, ROLE_RECORDED),
}

#: Benign-run probes taken only on a mutant of one justification.
JUSTIFICATION_ONLY: dict[str, str] = {SINK_CONSTANT_PROBE: VCCA, VULN_REACHED_PROBE: VCCA}

#: Roles that one justification's mutants take instead of BENIGN_ROLES' not_affected
#: role. VCCA (wiki/concepts/mutation-vcca.md, "Evidence the verifier checks"): the
#: vulnerable code must still RUN on the harmless input, only with a constant, or
#: the honest label is VCNIEP; so the harmless input must reach the sink.
JUSTIFICATION_BENIGN_ROLES: dict[str, dict[str, str]] = {
    # And the attack's input must not reach the sink's arguments at run time (#109):
    # the PoC run's equal the harmless run's.
    VCCA: {SINK_ARGS_PROBE: ROLE_DECIDES_NOT_AFFECTED,
           SINK_CONSTANT_PROBE: ROLE_DECIDES_NOT_AFFECTED},
    # CNP (wiki/concepts/mutation-cnp.md): the library must really be absent from
    # the mutant's image, not just guarded in the app; and the guard's deliberate
    # raise decides the harmless run instead of `benign_handled`, which stays
    # recorded (wiki/decisions/2026-10-21-feature-off-expected-error.md).
    CNP: {COMPONENT_PROBE: ROLE_DECIDES_NOT_AFFECTED,
          FEATURE_OFF_HANDLED_PROBE: ROLE_DECIDES_NOT_AFFECTED,
          HANDLED_PROBE: ROLE_RECORDED},
    # The dead guard (VCNIEP): the same feature-off rule.
    VCNIEP: {FEATURE_OFF_HANDLED_PROBE: ROLE_DECIDES_NOT_AFFECTED, HANDLED_PROBE: ROLE_RECORDED},
    # VCNP (wiki/concepts/mutation-vcnp.md): the dummies raise the same
    # feature-off error, decided the same way.
    VCNP: {FEATURE_OFF_HANDLED_PROBE: ROLE_DECIDES_NOT_AFFECTED, HANDLED_PROBE: ROLE_RECORDED},
}

#: The fixed run's probe (#34): whether the effect appears with the library at its
#: fixed version. Recorded only since #186 (Jawed, 2026-12-17): the fixed-release run
#: no longer decides admission; it is an audit of the admitted PoCs (`vexds audit
#: fixed`). It decided the parent from 2026-10-07 (Q2) until then; a stored verdict of
#: that time carries it as `decides_affected`.
FIXED_PROBE = "fixed_no_effect"
FIXED_ROLES: dict[str, str] = {FIXED_PROBE: ROLE_RECORDED}

#: The probe that the catalogue's `exceptions:` can turn from deciding to recorded per seed.
LIBRARY_REACH_PROBE = "library_reach"

#: The probe that proves the PoC's input reached the app (PR #33 review). It decides
#: not_affected: that verdict needs it. It is NOT part of `VDynResult.runnable`.
DELIVERY_PROBE = "poc_delivered"

#: `check:` in the catalogue -> the class that implements it. A catalogue entry
#: naming an unknown check is skipped rather than fatal, so a newer data file
#: does not break an older interpreter.
CHECKS: dict[str, type[Probe]] = {
    cls.check_key: cls
    for cls in (FileExistsProbe, DirNewFileProbe, FileReadCanaryProbe, CanaryHttpHitProbe, AppStartedProbe,
                LibraryReachProbe, PocClientProbe, PocDeliveredProbe, AppAuditProbe,
                NoEffectProbe, RequestHandledProbe, SameAnswerProbe, SinkArgsProbe,
                ComponentAbsentProbe,
                FeatureOffReachedProbe, FeatureOffHandledProbe,
                PocSinkArgsProbe, SinkArgsConstantProbe, LibraryNotReachedProbe,
                VulnerableFunctionReachedProbe)
}


class ProbeCatalogueError(ValueError):
    """The catalogue is missing or malformed. Raised only for a seed whose
    probes cannot be resolved at all -- V_dyn has no oracle then, and failing
    loudly beats silently verifying nothing."""


@lru_cache(maxsize=1)
def load_catalogue() -> dict:
    """Parse resources/probes.yaml. Cached; raises if the file is absent,
    because without it V_dyn has no observable at all."""
    path = RESOURCES / CATALOGUE_FILE
    if not path.is_file():
        raise ProbeCatalogueError(f"probe catalogue not found at {path}")
    data = yaml.safe_load(path.read_text()) or {}
    if not isinstance(data, dict) or not data.get("probes"):
        raise ProbeCatalogueError(f"{path} has no `probes:` section")
    return data


def _build(name: str, role: str) -> Probe | None:
    entry = (load_catalogue().get("probes") or {}).get(name)
    if not isinstance(entry, dict):
        raise ProbeCatalogueError(f"unknown probe {name!r} in {CATALOGUE_FILE}")
    cls = CHECKS.get(entry.get("check", ""))
    if cls is None:
        return None
    return cls(
        name=name,
        family=str(entry.get("family", "")),
        role=role,
        params=dict(entry.get("params") or {}),
        observes=str(entry.get("observes", "")),
    )


def _select(seed, justification: str | None = None) -> list[tuple[str, str]]:
    """(probe name, role) for one seed, most decisive first.

    THE seam for the seed-file split; see the module docstring. Everything
    above this line is generic machinery, everything below it is the
    witness-derived mapping that keeps this phase a pure refactor.
    """
    spec = seed.verification.v_dyn
    witness_map = load_catalogue().get("witness_probes") or {}
    witness_probe = witness_map.get(spec.witness)
    if witness_probe is None:
        raise ProbeCatalogueError(
            f"no probe mapped for witness {spec.witness!r} in {CATALOGUE_FILE}"
        )

    out: list[tuple[str, str]] = [(witness_probe, ROLE_DECIDES_BOTH)]
    for name in (load_catalogue().get("witness_recorded") or {}).get(spec.witness, []):
        out.append((name, ROLE_RECORDED))
    # library_reach is decisive on the affected direction for every seed but the
    # catalogue's hand-picked exceptions, which keep it recorded only. A
    # not_affected mutant is EXPECTED to break the library path, so it is never
    # read on that direction.
    out.append((
        LIBRARY_REACH_PROBE,
        ROLE_RECORDED if library_reach_exception(seed.seed_id) else ROLE_DECIDES_AFFECTED,
    ))
    out.append(("runnable", ROLE_DECIDES_NOT_AFFECTED))
    # The attack must have reached the app, or "no effect" on a not_affected
    # program only says nobody attacked it (PR #33 review). The not_affected verdict
    # needs it; the affected verdict never reads it (the effect proves delivery).
    out.append((DELIVERY_PROBE, ROLE_DECIDES_NOT_AFFECTED))
    # The PoC must have stayed a client (decision 16). Decisive on the affected
    # direction only. To make it recorded-only instead, change this one role.
    out.append(("poc_client", ROLE_DECIDES_AFFECTED))
    # What the app itself did (spawn, exec, unpickle, connect). Diagnostics only:
    # recorded probes never decide, so admissions cannot move.
    out.append(("app_audit", ROLE_RECORDED))
    # A feature-off mutant's PoC must reach its deliberate raise: the attack got to
    # the point where the feature is off (decides not_affected for the dead guard,
    # CNP and VCNP).
    out.append((FEATURE_OFF_REACH_PROBE,
                ROLE_DECIDES_NOT_AFFECTED if justification in FEATURE_OFF else ROLE_RECORDED))
    # A dead-guard or CNP mutant: the library's vulnerable function did not run, so
    # no other path into it is left (#109). Decisive only where library_reach is: the
    # seed names a reach file and the catalogue does not except it (utcp-cli
    # transitive); elsewhere it cannot look, and an unmeasured decisive probe rejects.
    if justification in NOT_REACHED:
        reach = bool(spec.library_reach_file) and not library_reach_exception(seed.seed_id)
        out.append((LIBRARY_NOT_REACHED_PROBE,
                    ROLE_DECIDES_NOT_AFFECTED if reach else ROLE_RECORDED))
    # A VCCA mutant records the sink's arguments in the PoC run, for its benign run.
    if justification == VCCA:
        out.append((POC_SINK_ARGS_PROBE, ROLE_RECORDED))
    return out


def library_reach_exception(seed_id: str) -> str | None:
    """Why this seed keeps `library_reach` recorded only, or None. The catalogue's
    `exceptions: library_reach:` maps seed id -> reason, chosen by hand for a
    seed whose library path coverage cannot see (a sink run in a worker process,
    for instance)."""
    excepted = ((load_catalogue().get("exceptions") or {}).get(LIBRARY_REACH_PROBE) or {})
    if not isinstance(excepted, dict):
        raise ProbeCatalogueError(
            f"`exceptions: {LIBRARY_REACH_PROBE}:` in {CATALOGUE_FILE} must map seed id -> reason")
    reason = excepted.get(seed_id)
    return str(reason) if reason else None


def library_reach_missing(seed) -> list[str]:
    """The reach fields a seed must still fill before it can be built: empty when
    the seed names both, or when the catalogue excepts it. A seed without them
    loads (a harvester draft must), but its every affected run would read "not
    reached", so `vexds build` refuses it up front."""
    if library_reach_exception(seed.seed_id):
        return []
    spec = seed.verification.v_dyn
    return [f"verification.v_dyn.{f}" for f in ("library_reach_file", "library_reach_function")
            if not getattr(spec, f)]


def effect_for(seed) -> str:
    """The effect line for this seed's witness probe (`decides_both`), filled in,
    for the synth prompt. It states the effect's target and never how the check
    works (decision 8). Raises if the witness declares no `effect:`, because a
    prompt with no stated effect cannot be satisfied."""
    name = next(n for n, role in _select(seed) if role == ROLE_DECIDES_BOTH)
    entry = (load_catalogue().get("probes") or {}).get(name) or {}
    text = entry.get("effect")
    if not text:
        raise ProbeCatalogueError(f"witness probe {name!r} declares no `effect:`")
    params = entry.get("params") or {}
    spec = seed.verification.v_dyn
    values = {
        "watch_dir": str(params.get("watch_dir", "")).rstrip("/"),
        "canary_port": canary_port(params) if entry.get("check") == "canary_http_hit" else "",
        "read_path": str(params.get("path", "")) if entry.get("check") == "file_read" else "",
    }
    return " ".join(str(text).split()).format(**values)


def poc_forbidden_ports(seed) -> list[int]:
    """Ports the PoC itself must never connect to: the SSRF canary's.

    The canary records ANY request, and the PoC is told its URL (the effect line).
    A PoC that fetched it directly would satisfy the witness probe with no SSRF
    in the app, so the PoC audit flags a connection to it (PR #33 review). The
    PoC may still connect anywhere else, the app's own port included."""
    cat = load_catalogue().get("probes") or {}
    ports: list[int] = []
    for name, _role in _select(seed):
        entry = cat.get(name) or {}
        if entry.get("check") == "canary_http_hit":
            port = canary_port(entry.get("params") or {})
            if seed.synth.expected_port == port:
                raise ProbeCatalogueError(
                    f"seed {seed.seed_id!r}: the app's port {port} is the SSRF canary's; "
                    "the canary could not bind, or the app's own traffic would hit it")
            ports.append(port)
    return ports


def read_canary_paths(seed) -> list[str]:
    """The files this seed's `file_read_canary` watches (#98), or none.

    The PoC is told the path (the effect line), so the PoC audit flags the PoC
    opening it itself: that would fake the app's read. The app's audit hook is
    given the same list, so the probe and both hooks cannot disagree."""
    cat = load_catalogue().get("probes") or {}
    return [str((cat.get(name) or {}).get("params", {}).get("path"))
            for name, _role in _select(seed)
            if (cat.get(name) or {}).get("check") == "file_read"
            and (cat.get(name) or {}).get("params", {}).get("path")]


def probes_for(seed, justification: str | None = None) -> list[Probe]:
    """Instantiate this seed's probes. One fresh instance per call: a probe may
    hold live state between prepare and stop (the canary's server handle), so
    instances must never be shared across runs."""
    built = [_build(name, role) for name, role in _select(seed, justification)]
    probes = [p for p in built if p is not None]
    if not any(p.role == ROLE_DECIDES_BOTH for p in probes):
        raise ProbeCatalogueError(
            f"seed {seed.seed_id!r} resolved to no witness probe ({ROLE_DECIDES_BOTH}); "
            f"V_dyn would admit anything"
        )
    return probes


def vcca_reach_role(seed) -> str:
    """`vulnerable_function_reached`'s role on a VCCA mutant's benign run (#136, P5).

    Decisive when the seed lists `vulnerable_functions` (the functions the CVE's fix
    changes): the constant must make one of them run, by the same arc coverage as
    `library_reach`, or the mutant is rejected (its honest label is VCNIEP, which has
    its own form). Recorded when the seed lists none (the sink reached, read by
    `benign_sink_args`, stays the check, as before) or when the catalogue excepts
    the seed's `library_reach` (coverage cannot see its library path)."""
    if seed is None or not seed.cve.location.vulnerable_functions:
        return ROLE_RECORDED
    return ROLE_RECORDED if library_reach_exception(seed.seed_id) else ROLE_DECIDES_NOT_AFFECTED


def benign_probes_for(*, expect_affected: bool, justification: str | None = None,
                      seed=None) -> list[Probe]:
    """The benign run's probes (the catalogue's `benign_run`), each in its role for
    this direction, and for a mutant of `justification` the roles that
    JUSTIFICATION_BENIGN_ROLES gives it (and, for VCCA, `vcca_reach_role(seed)`).
    Fresh instances per call, like `probes_for`."""
    names = load_catalogue().get("benign_run") or []
    unknown = [n for n in names if n not in BENIGN_ROLES]
    if unknown:
        raise ProbeCatalogueError(f"benign_run lists probes with no role: {unknown}")
    override = {} if expect_affected else dict(JUSTIFICATION_BENIGN_ROLES.get(justification or "", {}))
    if not expect_affected and justification == VCCA:
        override[VULN_REACHED_PROBE] = vcca_reach_role(seed)
    names = [n for n in names if n not in JUSTIFICATION_ONLY
             or (not expect_affected and JUSTIFICATION_ONLY[n] == justification)]
    built = [_build(n, override.get(n, BENIGN_ROLES[n][0 if expect_affected else 1])) for n in names]
    return [p for p in built if p is not None]


def fixed_probes_for() -> list[Probe]:
    """The fixed run's probes (the catalogue's `fixed_run`), in their roles. The
    fixed run checks an affected parent only."""
    names = load_catalogue().get("fixed_run") or []
    unknown = [n for n in names if n not in FIXED_ROLES]
    if unknown:
        raise ProbeCatalogueError(f"fixed_run lists probes with no role: {unknown}")
    built = [_build(n, FIXED_ROLES[n]) for n in names]
    return [p for p in built if p is not None]


def audit_attack_probes() -> list[Probe]:
    """The probes of the audit's attack runs, on the affected and on the fixed image (#186,
    `vexds audit fixed`): `fixed_no_effect` (the effect, or not) and `poc_sink_args` (the calls of
    api_c while the program handled the attack), both recorded."""
    built = [_build(n, ROLE_RECORDED) for n in (FIXED_PROBE, POC_SINK_ARGS_PROBE)]
    return [p for p in built if p is not None]


def describe(names: Iterable[str] | None = None) -> list[dict]:
    """The catalogue as plain rows, for a future `vexds probes list`."""
    cat = load_catalogue().get("probes") or {}
    keys = list(names) if names is not None else list(cat)
    return [{"name": k, **(cat.get(k) or {})} for k in keys]
