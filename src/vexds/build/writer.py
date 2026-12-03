"""Sample serializer. Converts in-memory pipeline outputs into the on-disk
JSON sample schema described in paper §4.

The schema separates `witness` (the artifact that justifies the label nu)
from `evidence` (cross-check observations from the other oracles, recorded
for auditability but not part of kappa).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from pathlib import Path

from vexds.spec.models import (
    Evidence,
    Sample,
    Seed,
    VexJustification,
    VexStatus,
    Witness,
    is_provided_app,
    poc_role,
)
from vexds.spec.cwe import labels as cwe_labels
from vexds.sandbox.docker import effective_pyver
from vexds.verify import VerdictBreakdown
from vexds.verify.stat import engine_verdicts
from vexds.verify.probes.registry import COMPONENT_PROBE


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


# Per justification: the built mutation forms (resources/mutation_profiles.yaml)
# and the property their samples have (paper Table 2). A rule describes what its
# forms do, so tests/unit/test_witness_rules.py fails when a justification's
# built forms change, until the rule here is checked against the new ones (#96).
STRUCT_RULES: dict[VexJustification, tuple[frozenset[str], str]] = {
    VexJustification.component_not_present: (
        frozenset({"uninstall_from_image"}),
        "the manifest declares the library, and the library is not installed in the image",
    ),
    VexJustification.vulnerable_code_not_present: (
        frozenset({"dummy_function"}),
        "every function in vulnerable_functions has a body that only raises in the "
        "installed library, and the manifest still declares the library",
    ),
    VexJustification.vulnerable_code_not_in_execute_path: (
        frozenset({"dead_guard"}),
        "every call to the vulnerability location is dominated by a statically-false predicate",
    ),
    VexJustification.vulnerable_code_cannot_be_controlled_by_adversary: (
        frozenset({"constant_arg"}),
        "every adversary-controllable argument to the vulnerability location is a constant "
        "literal (non-tainted configuration arguments are left as they are)",
    ),
    VexJustification.inline_mitigations_already_exist: (
        frozenset({"insert_sanitizer"}),
        "every external taint path to the vulnerability location traverses a sanitizer in Xi_cwe",
    ),
}


# A transitive mutant whose M is a dependency rewrites the app's call to the wrapper,
# and M is unchanged (#108): these rules then name the wrapper call V_spec checked
# (`VSpecResult.via`), not fq_call, which only M calls (#99 point 3). VCNP's and CNP's
# rules are about the library and the image, so they stay.
WRAPPER_RULES: dict[VexJustification, str] = {
    VexJustification.vulnerable_code_not_in_execute_path:
        "every call from the app to the wrapper ({via}), the only route to the vulnerability "
        "location, is dominated by a statically-false predicate",
    VexJustification.vulnerable_code_cannot_be_controlled_by_adversary:
        "every adversary-controllable argument of the app's calls to the wrapper ({via}), the "
        "only route to the vulnerability location, is a constant literal (non-tainted "
        "configuration arguments are left as they are)",
}


def _struct_rule_for_justification(
    justification: VexJustification | None,
    via: tuple[str, ...] = (),
) -> str:
    """Structural-property rule string for the witness, dispatched per
    justification (STRUCT_RULES, or WRAPPER_RULES when V_spec counted the
    calls to the wrappers `via`). Each not_affected justification
    leaves the program in a different shape; the witness must reflect
    that shape, not a one-size-fits-all rule.
    """
    if justification is None:
        return "no structural check performed"
    if via and justification in WRAPPER_RULES:
        return WRAPPER_RULES[justification].format(via=", ".join(f"`{w}`" for w in via))
    if justification in STRUCT_RULES:
        return STRUCT_RULES[justification][1]
    return f"unknown justification {justification.value}"


# V_stat engine versions, as pinned in docker/harness.Dockerfile (bandit comes
# from the vexds dependency floor in pyproject.toml).
VSTAT_TOOL_VERSIONS = {"bandit": "1.7.x", "codeql": "2.25.6", "pysa": "0.9.25"}
#: What each engine name ran before #78, alone: a dataset migrated from vexds 0.2 was
#: built then ("semgrep" was a sink-presence pattern, "codeql" VstatTaint.ql).
VSTAT_TOOL_VERSIONS_BEFORE_78 = {"bandit": "1.7.x", "semgrep": "1.161.0", "codeql": "2.25.6"}


#: The not_affected witness's checkers (#99 point 1), as in provenance.verifier_versions.
VSPEC_TOOL = {"name": "V_spec", "version": "libcst 1.1.x"}
VDYN_TOOL = {"name": "vexds-dyn", "version": "0.1.0"}


def vstat_tool(engine: str, *, before_78: bool = False) -> dict:
    """The witness `tool` entry for the V_stat engine a seed ran. A "codeql" or
    "semgrep" seed runs CodeQL and Pysa (#78); `before_78` gives the engine as it ran
    before that (`vexds migrate-layout`)."""
    from vexds.verify.stat import REACH_ENGINES
    if before_78:
        return {"name": engine, "version": VSTAT_TOOL_VERSIONS_BEFORE_78.get(engine, "unknown")}
    if engine in REACH_ENGINES:
        return {"name": "codeql+pysa",
                "version": f"codeql {VSTAT_TOOL_VERSIONS['codeql']}, pysa {VSTAT_TOOL_VERSIONS['pysa']}"}
    return {"name": engine, "version": VSTAT_TOOL_VERSIONS.get(engine, "unknown")}


def _build_witness(
    status: VexStatus,
    breakdown: VerdictBreakdown,
    *,
    location_symbol: str,
    justification: VexJustification | None,
    vstat_engine: str = "bandit",
) -> Witness:
    """Construct the kappa witness per paper §2.2.

    Only two label states get a meaningful, type-distinct witness:
      - affected       -> positive execution trace (kind=execution_trace)
      - not_affected   -> static-analysis evidence
                          (kind=static_analysis_evidence) with a
                          structural property tied to the specific
                          justification (Table 1)

    For other statuses (fixed, under_investigation), we emit a
    static-analysis-evidence-shaped witness as a placeholder so the
    type stays uniform; admission for those statuses is recorded in
    provenance.admission, not in the witness. The witness `result`
    field is not a substitute for the admission verdict.
    """
    if status == VexStatus.affected:
        return Witness(
            kind="execution_trace",
            tool={"name": "coverage.py", "version": "7.x"},
            query={"location": location_symbol},
            result="reach_observed" if breakdown.v_dyn.side_effect_observed else "no_reach",
            struct=None,
        )
    # not_affected (and fixed / under_investigation placeholders): the witness is the
    # check that establishes struct.rule, V_spec, and for component_not_present also
    # V_dyn's `component_absent` probe (the library is not in the image). V_stat's
    # outcome is evidence: it is expected to alert when the call stays (#99 point 1).
    checks = {"V_spec": breakdown.v_spec.ok}
    tool = dict(VSPEC_TOOL)
    if justification == VexJustification.component_not_present:
        absent = next((p for p in breakdown.v_dyn.probes if p.name == COMPONENT_PROBE), None)
        checks[f"V_dyn:{COMPONENT_PROBE}"] = absent is not None and absent.measured and absent.triggered
        tool = {"name": "V_spec+V_dyn",
                "version": f"{VSPEC_TOOL['version']}, {VDYN_TOOL['name']} {VDYN_TOOL['version']}"}
    return Witness(
        kind="static_analysis_evidence",
        tool=tool,
        query={"justification": justification.value if justification else None,
               "checks": list(checks)},
        result="holds" if all(checks.values()) else "violated",
        struct={
            "rule": _struct_rule_for_justification(justification, breakdown.v_spec.via),
            "location_calls_found": breakdown.v_spec.location_calls_found,
            # What location_calls_found counts: the app's calls to these wrappers (#99 point 3).
            **({"via": list(breakdown.v_spec.via)} if breakdown.v_spec.via else {}),
        },
    )


def _build_evidence(breakdown: VerdictBreakdown, *, poc_py: str | None,
                    vstat_engine: str = "bandit") -> Evidence:
    """Cross-check observations from all three oracles, recorded for audit."""
    return Evidence(
        v_dyn_runs=[
            {
                **({"input_uri": _sha(poc_py)} if poc_py is not None else {}),
                "location_reached": breakdown.v_dyn.location_reached,
                "side_effect_observed": breakdown.v_dyn.side_effect_observed,
                "runnable": breakdown.v_dyn.runnable,
                "duration_s": round(breakdown.v_dyn.duration_s, 3),
                # The resolved probe set and each probe's reading, so a sample
                # stays re-auditable against the oracle that actually judged it
                # (suggestion page Q4).
                "probes": [p.to_dict() for p in breakdown.v_dyn.probes],
            }
        ],
        v_stat_alerts=[
            {"tool": vstat_tool(vstat_engine), "rule": breakdown.v_stat.rule,
             "result": "no_alert" if breakdown.v_stat.issues_for_rule == 0 else "alert",
             "count": breakdown.v_stat.issues_for_rule,
             **({"engines": e} if (e := engine_verdicts(breakdown.v_stat.raw)) else {})}
        ],
        v_spec_findings={
            "detail": breakdown.v_spec.detail,
            "location_calls_found": breakdown.v_spec.location_calls_found,
            **({"via": list(breakdown.v_spec.via)} if breakdown.v_spec.via else {}),
        },
    )


def _disagreement_vector(breakdown: VerdictBreakdown) -> list[str]:
    """Return the names of oracles that *disagreed* (i.e. returned False).

    Empty list means full agreement. Element of {V_dyn, V_stat, V_spec}.
    """
    return [
        name
        for name, ok in (
            ("V_dyn", breakdown.v_dyn.ok),
            ("V_stat", breakdown.v_stat.ok),
            ("V_spec", breakdown.v_spec.ok),
        )
        if not ok
    ]


def _purl_pkg_name(purl: str) -> str:
    # pkg:pypi/<name> -> <name>
    if "/" in purl:
        return purl.rsplit("/", 1)[-1]
    return purl


def _weakness_labels(cwes: list[str]) -> dict:
    """{"weaknesses": [...], "weakness_catalog": {...}} for the sample's cve block.
    The catalogue ships with the package; a missing one is a broken install, so
    it raises instead of writing samples without labels."""
    try:
        lab = cwe_labels(cwes)
    except FileNotFoundError as e:
        raise RuntimeError(f"{e.filename} is missing: rebuild it with `vexds seed import-cwe`") from e
    return {"weaknesses": lab["weaknesses"], "weakness_catalog": lab["catalog"]}


def make_sample(
    *,
    seed: Seed,
    sample_id: str,
    program_source: str,
    poc_py: str | None,
    status: VexStatus,
    justification: VexJustification | None,
    breakdown: VerdictBreakdown,
    synth: dict[str, dict],
    mutation: dict | None = None,
    obfuscation: dict | None = None,
    held_out: bool = False,
    origin: str | None = None,
) -> Sample:
    """`synth` is the per-target provenance map (see Provenance.synth); `poc_py` is
    the PoC script, whose hash identifies it (None when the program has none).

    `origin` is how this program's code was produced (see Provenance.origin);
    left None it is derived: "mutation"/"obfuscation" from those arguments,
    else "fixture" for a staged app or a provided one (a real project, whatever its
    `synth` entry says: a --reuse-app build once recorded it as `reused`, M7 of the
    2026-12-03 paper review) and "llm" otherwise."""
    if origin is None:
        if obfuscation:
            origin = "obfuscation"
        elif mutation:
            origin = "mutation"
        elif is_provided_app(seed) or synth.get("app", {}).get("prompt_id") == "staged":
            origin = "fixture"
        else:
            origin = "llm"
    vstat_engine = seed.verification.v_stat.engine
    program = {
        "entry_point": "app.py",
        "source_archive_uri": _sha(program_source),
        "manifest": {
            "format": "pyproject.toml",
            "pinned_deps": {_purl_pkg_name(seed.library.purl): seed.library.version},
        },
        # The app's interpreter (its image is python:<that version>), not the
        # pipeline's own 3.11 (#115 review).
        "config": {"runtime": f"cpython-{effective_pyver(seed.library.python_version)}",
                   "flags": {}},
    }
    poc = (
        {
            "kind": "script",
            # F2 of the alignment review: how the script was used. `client`
            # reaches the app itself (http); `builder` prints a payload V_dyn
            # places into stdin/argv/file/env (decision 15).
            "role": poc_role(seed),
            "transport": seed.synth.poc.transport,

            "payload_uri": _sha(poc_py),
        }
        if poc_py is not None
        else None
    )
    vex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://vexds.local/vex/{sample_id}",
        "statements": [
            {
                "vulnerability": {"name": seed.cve.id},
                "products": [{"@id": f"pkg:vexds/program/{sample_id}"}],
                "status": status.value,
                **({"justification": justification.value} if justification else {}),
                "impact_statement": breakdown.v_spec.detail,
            }
        ],
    }
    witness = _build_witness(
        status,
        breakdown,
        location_symbol=seed.cve.location.fq_call,
        justification=justification,
        vstat_engine=vstat_engine,
    )
    # Every admitted sample -- canonical OR obfuscated -- carries its own
    # fresh V observations. Obf is re-verified on the obfuscated source to
    # confirm the semantics-preserving rewrite kept the parent's label
    # (paper §2.3); the `breakdown` here is therefore always the verdict on
    # *this* program, never an inherited one.
    evidence = _build_evidence(breakdown, poc_py=poc_py, vstat_engine=vstat_engine)
    delta = _disagreement_vector(breakdown)
    admission = {
        "verdict": "admitted" if breakdown.admitted else "disagreement",
        "mechanism": "verification",
        "oracle_agreement": [
            name
            for name, ok in (
                ("V_dyn", breakdown.v_dyn.ok),
                ("V_stat", breakdown.v_stat.ok),
                ("V_spec", breakdown.v_spec.ok),
            )
            if ok
        ],
    }

    vstat = vstat_tool(vstat_engine)
    provenance = {
        "origin": origin,
        "synth": synth,
        "verifier_versions": {
            "V_dyn": "vexds-dyn@0.1.0",
            "V_stat": f"{vstat['name']}@{vstat['version']}",
            "V_spec": "libcst@1.1.x",
        },
        "admission": admission,
        "disagreement": delta,
    }
    if mutation:
        provenance["mutation"] = mutation
    if obfuscation:
        provenance["obfuscation"] = obfuscation
    provenance["held_out"] = held_out

    return Sample(
        sample_id=sample_id,
        language=seed.language,
        seed={
            "library": seed.library.model_dump(),
            "cve": {
                "id": seed.cve.id,
                "cwe": seed.cve.cwe,
                # MITRE's name, Common Consequences and CAPEC patterns for each
                # CWE, with the catalogue versions (resources/cwe_catalog.json,
                # issue #19). What this run demonstrated is the witness below.
                **_weakness_labels(seed.cve.cwe),
                "location": seed.cve.location.model_dump(),
                "advisory_uri": seed.cve.advisory_uri,
            },
        },
        program=program,
        poc=poc,
        vex=vex,
        witness=witness,
        evidence=evidence,
        meta={},
        provenance=provenance,
    )


def write_sample(sample: Sample, program_dir: Path) -> Path:
    """Write the dataset record into its program folder as sample.json."""
    program_dir.mkdir(parents=True, exist_ok=True)
    path = program_dir / "sample.json"
    path.write_text(json.dumps(sample.model_dump(mode="json"), indent=2, default=str))
    return path


def fresh_sample_id() -> str:
    today = datetime.utcnow().strftime("%Y%m%d")
    return f"vexds-{today}-{uuid.uuid4().hex[:6]}"
