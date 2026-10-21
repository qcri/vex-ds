"""V_dyn probes: named checks of one security property each.

Replaces V_dyn's single hard-coded observable with a catalogue
(`resources/probes.yaml`) plus a registry that resolves a seed to the probes
that apply and the role each plays in the verdict. Design and the decisions
behind it: wiki/decisions/2026-09-29-vdyn-rework.md.
"""

from __future__ import annotations

from vexds.verify.probes.base import (
    ROLE_ATTRIBUTION,
    ROLE_LIVENESS,
    ROLE_REQUIRED,
    ROLE_SUPPORTING,
    ROLES,
    Probe,
    ProbeContext,
    ProbeResult,
)
from vexds.verify.probes.fs import DirNewFileProbe, FileExistsProbe
from vexds.verify.probes.generic import (
    APP_AUDIT_FILE,
    POC_TRACE_FILE,
    AppAuditProbe,
    AppStartedProbe,
    LibraryReachProbe,
    PocClientProbe,
    PocDeliveredProbe,
    tcp_passive_opens,
)
from vexds.verify.probes.net import CanaryHttpHitProbe, canary_port, start_ssrf_canary
from vexds.verify.probes.rerun import (
    ComponentAbsentProbe, NoEffectProbe, RequestHandledProbe, SameAnswerProbe, SinkArgsProbe)
from vexds.verify.probes.feature_off import FeatureOffHandledProbe, FeatureOffReachedProbe
from vexds.verify.probes.vcnp import DummyReachedProbe, HandledButDummyProbe
from vexds.verify.probes.registry import (
    ANSWER_PROBE,
    SINK_ARGS_PROBE,
    COMPONENT_PROBE,
    BASELINE_PROBE,
    BENIGN_ROLES,
    CHECKS,
    DELIVERY_PROBE,
    FIXED_PROBE,
    FIXED_ROLES,
    HANDLED_PROBE,
    JUSTIFICATION_BENIGN_ROLES,
    LEGACY_BASELINE_PROBE,
    LIBRARY_REACH_PROBE,
    ProbeCatalogueError,
    describe,
    effect_for,
    library_reach_exception,
    library_reach_missing,
    load_catalogue,
    benign_probes_for,
    fixed_probes_for,
    poc_forbidden_ports,
    probes_for,
    VCNP_HANDLED_PROBE,
    VCNP_REACH_PROBE,
    FEATURE_OFF,
    FEATURE_OFF_HANDLED_PROBE,
    FEATURE_OFF_REACH_PROBE,
)

__all__ = [
    "Probe",
    "ProbeContext",
    "ProbeResult",
    "ROLES",
    "ROLE_REQUIRED",
    "ROLE_ATTRIBUTION",
    "ROLE_LIVENESS",
    "ROLE_SUPPORTING",
    "FileExistsProbe",
    "DirNewFileProbe",
    "CanaryHttpHitProbe",
    "start_ssrf_canary",
    "canary_port",
    "AppStartedProbe",
    "LibraryReachProbe",
    "PocClientProbe",
    "PocDeliveredProbe",
    "tcp_passive_opens",
    "AppAuditProbe",
    "APP_AUDIT_FILE",
    "POC_TRACE_FILE",
    "NoEffectProbe",
    "RequestHandledProbe",
    "SameAnswerProbe",
    "SinkArgsProbe",
    "ANSWER_PROBE",
    "SINK_ARGS_PROBE",
    "COMPONENT_PROBE",
    "ComponentAbsentProbe",
    "DummyReachedProbe",
    "HandledButDummyProbe",
    "FeatureOffHandledProbe",
    "FeatureOffReachedProbe",
    "FEATURE_OFF",
    "FEATURE_OFF_HANDLED_PROBE",
    "FEATURE_OFF_REACH_PROBE",
    "VCNP_HANDLED_PROBE",
    "VCNP_REACH_PROBE",
    "BASELINE_PROBE",
    "BENIGN_ROLES",
    "HANDLED_PROBE",
    "JUSTIFICATION_BENIGN_ROLES",
    "LEGACY_BASELINE_PROBE",
    "benign_probes_for",
    "FIXED_PROBE",
    "FIXED_ROLES",
    "fixed_probes_for",
    "CHECKS",
    "DELIVERY_PROBE",
    "LIBRARY_REACH_PROBE",
    "library_reach_exception",
    "library_reach_missing",
    "ProbeCatalogueError",
    "describe",
    "effect_for",
    "load_catalogue",
    "poc_forbidden_ports",
    "probes_for",
]
