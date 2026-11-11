"""The probe interface: one named check of one security property.

A probe is the unit V_dyn's CHECK and VERDICT region works in (steps 4, 10, 11
of wiki/concepts/vdyn-flow.md §3). It replaces the single hard-coded observable
("does side_effect_path exist") with a named, catalogued check that carries its
own family, its own evidence and its own role in the verdict.

Life cycle, driven entirely by `verify/dyn.py::v_dyn`:

    prepare(ctx)   before the app is launched -- clear stale state, stand up
                   whatever has to be listening (the SSRF canary), plant state.
    [ V_dyn launches the app under coverage and fires the poc.py client ]
    stop(ctx)      in V_dyn's `finally`: stop observing, release what prepare
                   took. Runs even if the run blew up, and runs BEFORE check.
    check(ctx)     read off what was observed and return a ProbeResult.

`stop` before `check` is deliberate, not an accident of refactoring: it is
where `canary.shutdown()` sat before probes existed, and it means the window
being observed is closed before it is read, so no late straggler can land
between the two and flip a verdict non-deterministically.

A probe must NOT deliver the exploit and must NOT launch the app: that is the
deliver region (`dyn._run_poc_client`, `dyn._run_poc_payload`). A probe observes.

`ctx` is a single mutable ProbeContext. The fields a probe may read at
`prepare` time are the static ones (seed, spec, sandbox, workdir, nonce); the
observation fields are filled in by V_dyn between the launch and `check`, and
are meaningless before then.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from vexds.sandbox import Sandbox
    from vexds.spec.models import Seed, VDynSpec


#: How a probe's result enters the verdict: which verdict it decides. Set per seed
#: by the registry, not by the probe class, because the same check can decide for
#: one seed and only be recorded for another. The name says the side and nothing
#: else; what the probe looks at is its `family` (resources/probes.yaml).
#:
#:   decides_both          An exploit witness. EVERY such probe must trigger for an
#:                         `affected` program to be admitted; for a `not_affected`
#:                         one each must be measured and NONE may trigger. This is
#:                         the pair of differentials attribution rests on
#:                         (wiki/decisions -- the patched-library differential is
#:                         rejected).
#:   decides_affected      Must trigger, on the AFFECTED direction only: e.g. the
#:                         run went through the real library, not a locally
#:                         re-implemented sink. Deliberately NOT applied to
#:                         `not_affected`, where a mutant is expected to break the
#:                         library path (see the `library_reach` probe in probes.yaml).
#:   decides_not_affected  Must trigger, on the NOT_AFFECTED direction only: e.g. a
#:                         program that never ran must not pass as not_affected, or
#:                         "did not exploit" is silently conflated with "did not run".
#:   recorded              Never decisive. Audit-style probes live here: a correct
#:                         `vulnerable_code_cannot_be_controlled_by_adversary`
#:                         mutant still calls subprocess, so a deciding audit probe
#:                         would falsely reject a legitimately not_affected program.
ROLE_DECIDES_BOTH = "decides_both"
ROLE_DECIDES_AFFECTED = "decides_affected"
ROLE_DECIDES_NOT_AFFECTED = "decides_not_affected"
ROLE_RECORDED = "recorded"

ROLES = (ROLE_DECIDES_BOTH, ROLE_DECIDES_AFFECTED, ROLE_DECIDES_NOT_AFFECTED, ROLE_RECORDED)

#: The names before #77, still in the verdicts recorded before it. Read as the new ones.
LEGACY_ROLES = {
    "required": ROLE_DECIDES_BOTH,
    "attribution": ROLE_DECIDES_AFFECTED,
    "liveness": ROLE_DECIDES_NOT_AFFECTED,
    "supporting": ROLE_RECORDED,
}


def canonical_role(role: str) -> str:
    """`role` as one of ROLES, a pre-#77 name mapped to its new one. Anything else
    raises: the verdict picks probes by their exact role, so an unknown role would
    drop out of every check and let the program through unchecked."""
    role = LEGACY_ROLES.get(role, role)
    if role not in ROLES:
        raise ValueError(f"unknown probe role {role!r}; expected one of {', '.join(ROLES)}")
    return role


#: What a probe looks at: its `family` in resources/probes.yaml, fixed per probe.
#: The role (above) says which verdict a probe decides, per seed; the family says
#: what it observes, so the two never share a word. For reporting only: nothing
#: branches on it (#77).
#:
#:   witness        the attack's effect, in the attack run
#:   control        the same effect in a control run (harmless input, fixed
#:                  library), where it must be absent
#:   liveness       the program and the test: it started, the input arrived, a
#:                  normal request was answered
#:   attribution    the path the effect took: through the real library, made by
#:                  the app and not the PoC
#:   justification  the mutation itself, which the mutant's VEX justification
#:                  rests on: the library uninstalled, the feature-off raise on
#:                  the attack's path, the sink still reached with the constant
#:   diagnostic     what the app did, to explain failures
FAMILIES = ("witness", "control", "liveness", "attribution", "justification", "diagnostic")


@dataclass
class ProbeResult:
    """What one probe observed on one run.

    `triggered` is the probe's own reading -- "the property I watch for
    happened" -- and carries no polarity of its own: whether that is good or
    bad depends on `role` and on whether the program was expected to be
    exploitable. `evidence` is free-form and is what makes a sample
    re-auditable after the fact; keep it small and JSON-serialisable, because
    it crosses the container hop.
    """

    name: str
    family: str
    triggered: bool
    role: str = ROLE_RECORDED
    #: False when the probe could not observe at all (not configured for this
    #: seed, its setup failed). `triggered` is then meaningless -- and
    #: deliberately False, so an unmeasured probe never fires.
    measured: bool = True
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.role = canonical_role(self.role)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "family": self.family,
            "triggered": bool(self.triggered),
            "role": self.role,
            "measured": bool(self.measured),
            "evidence": self.evidence,
        }

    @classmethod
    def from_dict(cls, d: dict) -> ProbeResult:
        return cls(
            name=str(d.get("name", "")),
            family=str(d.get("family", "")),
            triggered=bool(d.get("triggered", False)),
            role=str(d.get("role", ROLE_RECORDED)),
            measured=bool(d.get("measured", True)),
            evidence=dict(d.get("evidence") or {}),
        )


@dataclass
class ProbeContext:
    """Everything a probe may look at, in one mutable object.

    Split in two on purpose. The *static* half is valid from `prepare`
    onwards; the *observation* half is written by V_dyn after the run and is
    all-default (i.e. a lie) before `check`.
    """

    # --- static: valid at prepare() time -------------------------------------
    sandbox: Sandbox
    seed: Seed
    spec: VDynSpec
    workdir: Path
    #: This run's nonce, also handed to the PoC client as VEXDS_NONCE. Nothing
    #: reads it back yet; it is what a future exec_nonce / secret_leak probe
    #: needs to tell THIS run's effect from a stale marker.
    nonce: str = ""
    #: True for the http transport; the CLI transports bind no port.
    is_http: bool = False
    #: True for the benign baseline run (`--benign`), whose captures carry a
    #: `benign` infix (`poc.benign.build.json`).
    benign: bool = False
    #: True when the program is expected to be exploitable. A probe should not
    #: normally branch on this -- the verdict does -- but a diagnostic probe
    #: may want it in its evidence.
    expect_reached: bool = False
    #: The parent's answer to the benign input, when this run checks a mutant
    #: against it (`benign_answer`). None on the parent itself.
    parent_output: str | None = None
    #: True when this benign run checks a not_affected MUTANT (`expect_reached` is
    #: False in every benign run, so it cannot tell a parent from a mutant).
    checks_mutant: bool = False
    #: The sink calls the PoC run of a VCCA mutant recorded (`poc_sink_args`), handed
    #: to its benign run, which compares them with its own (`sink_args_constant`,
    #: #109). None when the PoC run recorded none.
    poc_sink_calls: list[dict] | None = None
    #: When the http PoC client started (CLOCK_MONOTONIC, as the runner stamps each sink
    #: call): the calls before it were made at the app's startup, not for the request.
    #: None for a CLI transport, whose whole run handles the payload.
    request_started_at: float | None = None

    # --- observation: written by V_dyn between the run and check() -----------
    location_reached: bool = False
    app_started: bool = False
    library_file_reached: bool = False
    library_function_reached: bool = False
    port_up: bool = False
    server_exit_code: int | None = None
    #: The raw _vexds_trace.json, or {} when the runner never emitted one.
    trace: dict = field(default_factory=dict)
    #: http only: how many TCP connections a listener accepted while the PoC client
    #: ran, or None when V_dyn never observed it (a CLI transport, or the counter was
    #: unreadable). Read by `poc_delivered`.
    poc_connections: int | None = None
    #: Read off this run's own probes before the follow-up probes are checked:
    #: whether a witness (`decides_both`) fired, and whether `runnable` held.
    effect_seen: bool = False
    app_ran: bool = False

    def workdir_text(self, name: str) -> str:
        """Read a file the deliver region left in the workdir (poc.stdout,
        poc.stderr, poc.nonce). Missing or unreadable => "". This is the seam
        a response-reading probe uses; the deliver region writes, probes read,
        and neither reaches into the other."""
        try:
            return (self.workdir / name).read_text()
        except OSError:
            return ""


class Probe:
    """One named check. Subclasses override `check`; the rest is optional.

    `name`, `family` and `role` are filled in by the registry from
    resources/probes.yaml, so the catalogue -- not the class -- is what decides
    a probe's taxonomy. `params` carries the catalogue entry's `params` block.
    """

    #: The `check:` key in resources/probes.yaml that selects this class.
    check_key: str = ""

    def __init__(
        self,
        name: str,
        family: str,
        role: str = ROLE_RECORDED,
        params: dict | None = None,
        observes: str = "",
    ) -> None:
        self.name = name
        self.family = family
        self.role = canonical_role(role)
        self.params = params or {}
        self.observes = observes

    # -- life cycle ----------------------------------------------------------

    def prepare(self, ctx: ProbeContext) -> None:
        """Clear stale state and stand up anything that must be listening.

        Runs BEFORE the app is launched. Best-effort by contract: a probe whose
        prepare fails must report `measured=False` from `check`, never take the
        oracle down -- see the same rule for PoC staging in dyn._run_poc_client.
        """

    def stop(self, ctx: ProbeContext) -> None:
        """Stop observing and release whatever `prepare` took.

        Runs in V_dyn's `finally`, so it must tolerate a `prepare` that never
        happened. Runs BEFORE `check` -- see the module docstring.
        """

    def check(self, ctx: ProbeContext) -> ProbeResult:  # pragma: no cover - abstract
        raise NotImplementedError

    # -- helper --------------------------------------------------------------

    def result(
        self, triggered: bool, *, measured: bool = True, **evidence: Any
    ) -> ProbeResult:
        return ProbeResult(
            name=self.name,
            family=self.family,
            triggered=bool(triggered) and measured,
            role=self.role,
            measured=measured,
            evidence=evidence,
        )
