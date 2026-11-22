#!/usr/bin/env python3
"""Generator-runner protocol + factory — the seam that lets run_rq2 score ANY
VEX generator through one uniform loop.

Every generator (NAT-in-Docker, the single-shot LLM baseline, a static scanner…)
implements the same tiny interface; `make_runner` dispatches on the registry
`tool` field. run_rq2 handles the shared work (cache check, staging, recording);
the runner only turns one staged sample into a (status, justification) verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass
class ScoreResult:
    """One generator's verdict for one sample, already mapped to VEX/CISA vocab.

    status_raw/label_raw are the tool's NATIVE output (NAT's TRUE/vulnerable, the
    LLM's raw JSON, a scanner's finding) kept for auditing; mapped_status +
    mapped_justification are in the scored vocabulary (affected/not_affected +
    the CISA five or 'Off'). rc != 0 marks a RUN failure (not a verdict) so the
    driver leaves it uncached to retry.
    """
    status_raw: str | None
    label_raw: str | None
    mapped_status: str | None
    mapped_justification: str | None
    rc: int
    elapsed: float
    raw_blob: dict = field(default_factory=dict)


@runtime_checkable
class GeneratorRunner(Protocol):
    """What run_rq2 needs from any generator. prepared is a
    build_inputs_vexds.PreparedInput (staged clean code + input message)."""

    def preflight(self) -> None: ...
    def setup(self) -> None: ...                       # bring up / warm (NAT: compose up; LLM: no-op)
    def score(self, sample: dict, prepared) -> ScoreResult: ...
    def teardown(self) -> None: ...                    # release (NAT: optional down; LLM: no-op)


def make_runner(spec, dataset):
    """Resolve a GeneratorRunner from the registry `tool` field."""
    tool = spec.tool
    if tool == "nat":
        from vexds.evaluate.generators.nat.runner import NatDockerRunner
        return NatDockerRunner(spec, dataset)
    if tool == "nat3":
        from vexds.evaluate.generators.nat3.runner import Nat3Runner
        return Nat3Runner(spec, dataset)
    if tool == "llm_oneshot":
        from vexds.evaluate.generators.llm_oneshot.runner import OneShotLLMRunner
        return OneShotLLMRunner(spec, dataset)
    if tool == "osv_scanner":
        from vexds.evaluate.generators.osv_scanner.runner import OsvScannerRunner
        return OsvScannerRunner(spec, dataset)
    if tool == "trivy":
        from vexds.evaluate.generators.trivy.runner import TrivyRunner
        return TrivyRunner(spec, dataset)
    if tool == "depscan":
        from vexds.evaluate.generators.depscan.runner import DepScanRunner
        return DepScanRunner(spec, dataset)
    if tool == "agent_cli":
        from vexds.evaluate.generators.agent_cli.runner import AgentCliRunner
        return AgentCliRunner(spec, dataset)
    if tool == "owasp_sbomvex":
        from vexds.evaluate.generators.owasp_sbomvex.runner import OwaspSbomVexRunner
        return OwaspSbomVexRunner(spec, dataset)
    raise SystemExit(
        f"unknown generator tool {tool!r} (registry entry {spec.name!r}); "
        f"known tools: nat, nat3, llm_oneshot, osv_scanner, trivy, depscan, agent_cli, owasp_sbomvex")
