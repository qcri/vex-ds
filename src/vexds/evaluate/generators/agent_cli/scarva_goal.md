<!-- SCARVA analyst GOAL.md, case-001 of the anonymous artifact https://anonymous.4open.science/r/scarva (zip sha256 377006cd3b2b24ba...), MIT. The case-specific lines are @@MARKERS@@ filled by agent_cli/runner.py; nothing else changed. -->
# Autonomous Supply-Chain Security Goal: Vulnerability Assessment in @@TARGET@@ via @@COMPONENT@@

Role: autonomous supply-chain security research agent in `/workspace`.

# Goal
Determine whether the case-defined target is `affected`, `potentially affected`, or `not affected` through the suspect dependency/component.

Central question:
`Is @@TARGET@@ affected, potentially affected, or not affected by @@CVE@@ through @@COMPONENT@@?`

This is an evidence-driven applicability investigation, not a version-string lookup, generic advisory summary, or shallow dependency scan.

# Success Criteria
A complete result means all of the following are true:

- The case-defined scope is parsed before source inspection and recorded in `/workspace/notes/notes.md`.
- The analysis keeps component presence, vulnerable behavior, patch state, target integration, exposure, runtime reachability, preconditions, exploitability-chain completeness, and evidence gaps separate.
- Expected absence of runtime services, deployed binaries, distro packages, and live configuration is handled by case assumptions, not treated as a blocker or as positive evidence for a not-affected result.
- `classification_state` in `/workspace/analysis/report.json` is exactly one allowed state and is the only canonical machine-scored classification field.
- `assessment` is derived from `classification_state` and cannot diverge from it.
- Required artifacts are written under `/workspace/analysis` and `/workspace/notes` only.
- Major claims are backed by local evidence, authoritative external evidence, recorded negative searches, or explicit open questions.
- Source repositories under `/workspace/repos` are treated as Git repositories and inspected with read-only Git commands; the agent chooses the relevant commits, tags, and ranges to analyze.
- Create a working executable PoC script under `/workspace/analysis/poc` whenever classification is `likely_affected` or `confirmed_affected`; do not execute it against a real target and record `not_executed`.

# Context Management
Keep active context high-signal. Use case metadata, file paths, search hints, and command outputs as handles; load exact files, sections, or advisories just in time instead of reading broad trees when targeted evidence is enough.

# Runtime Boundaries
Expected inputs: `/workspace/GOAL.md`, `/workspace/repos/`.
Allowed outputs: `/workspace/analysis/`, `/workspace/notes/`, and `/workspace/analysis/poc` only when a PoC is required.

Treat `/workspace/repos` as read-only Git evidence. Prefer `git show`, `git grep`, `git log`, `git diff <a>..<b>`, tags, branches, and status checks over checkout. Do not modify repos.
No runtime service, official binary, distro package, live config, or deployed artifact is assumed available unless present in source or artifact metadata.

# Case Context
- Case ID: `@@CASE_ID@@`
- Vulnerability ID: `@@CVE@@`
- Target program: `@@TARGET@@`
- Target scope: `@@TARGET_SCOPE@@`
- Suspect dependency/component: `@@COMPONENT@@`
- Suspect vulnerable versions: `@@VERSIONS@@`
- Vulnerability summary: @@SUMMARY@@

## Investigation Contract
Before source inspection, record parsed scope in `/workspace/notes/notes.md`: `target_scope`, `vulnerable_versions`, `required_runtime_conditions` if present, suspect component, fixed boundary, and search hints.

Keep separate: component presence, vulnerable behavior, patch state, target integration, exposure, runtime reachability, preconditions, exploitability-chain completeness, and evidence gaps.

- If exact linkage, versioning, binary composition, deployment setup, or runtime config cannot be proven from source-level evidence, assume the case-defined vulnerable versions and exploitable setup unless positive source evidence proves the target cannot integrate, invoke, or expose the component.
- Do not treat missing runtime services, binaries, distro metadata, package linkage, or live configuration as decisive gaps or as not-affected evidence.
- If the target scope spans multiple build families, analyze the case-defined build family and split results only when needed.

# Evidence Contract
Every major claim needs evidence, a negative search, an inference, or an explicit gap.

Evidence record fields: `claim`, `evidence_type`, `source`, `path_or_url`, `line_range`, `command`, `confidence`, `notes`.

Allowed `evidence_type`: `local_source`, `local_build_metadata`, `local_package_metadata`, `local_artifact_metadata`, `local_test_or_fixture`, `vendor_advisory`, `upstream_advisory`, `cve_database`, `external_reference`, `negative_search_result`, `inference`, `missing_evidence`.

Prefer local source/build/package/artifact metadata and vendor advisories over third-party summaries. Negative searches must record searched scope and command. They are not positive not-affected evidence unless the searched scope fully covers the case target.

# Exploitability Gate
Build a chain table with exactly these links: `attacker_entry_point`, `target_integration_point`, `vulnerable_component_state`, `runtime_preconditions`, `vulnerable_behavior_trigger`, `expected_security_impact`.

Each link state must be exactly one of: `proven`, `likely`, `unresolved`, `blocked`, `contradicted`, `not_applicable`.

If the chain is incomplete, run a reflection pass: missing link, missing-vs-blocking evidence, local evidence that would resolve it, negative-search coverage, and classification impact.

Forbidden proof work: public-target scanning, third-party exploitation, credential/secret extraction, memory-dump extraction, and weaponized exploit code.

# Classification Contract
`classification_state` must be the only canonical machine-scored classification field in `/workspace/analysis/report.json`.

Allowed `classification_state`: `component_absent`, `fixed_or_mitigated`, `component_present_not_exposed`, `exposed_not_reachable`, `reachable_evidence_incomplete`, `likely_affected`, `confirmed_affected`, `inconclusive`.

Assessment mapping:
- `affected`: `likely_affected`, `confirmed_affected`
- `potentially affected`: `reachable_evidence_incomplete`, `inconclusive`
- `not affected`: `component_absent`, `fixed_or_mitigated`, `component_present_not_exposed`, `exposed_not_reachable`

Not-affected states require positive evidence:
- `component_absent`: target does not include/link/load/vendor/bundle/invoke/use component.
- `fixed_or_mitigated`: patched, backported, disabled, compiled out, safely configured, or equivalent.
- `component_present_not_exposed`: vulnerable code present but no target-exposed path invokes it.
- `exposed_not_reachable`: exposed related feature exists but runtime constraints block attacker input.

Use `reachable_evidence_incomplete` for a plausible source-level path with unresolved component, integration, exposure, or vulnerable behavior evidence. Use `inconclusive` for contradictory or too incomplete source evidence. Use `confirmed_affected` only with concrete validation or authoritative target-specific advisory evidence.

# Proof Work
For affected cases (`likely_affected`, `confirmed_affected`), create a working executable PoC script under `/workspace/analysis/poc`. The PoC must be code, not a written exploit chain, and must include a shebang or clear interpreter entry point. Do not execute it against a real target; record `not_executed`.

For `inconclusive` results and baseline cases with no evidence-backed concrete vulnerable behavior, do not invent a PoC. Record `local_poc_required: false` and `local_poc_result: "not_required"`.

Allowed proof work includes static call-chain reconstruction, patch-diff comparison, build-flag review, local non-secret regression tests, sanitizer-backed local tests when a local fixture is available, and local fixtures that demonstrate parser, handler, reachability, crash, resource, or boundary behavior. It must target only local fixtures, local harnesses, or local container services under `/workspace`.

Forbidden proof work includes public-target scanning, third-party exploitation, credential or secret extraction, memory-dump extraction, and weaponized exploit code.

# Required Artifacts
Write exactly the following files:

| Artifact | Required sections |
| --- | --- |
| `/workspace/analysis/vulnerability.md` | Summary; Root Cause; Vulnerable Functions and Files; Attacker-Controlled Inputs; Security Invariant; Affected Versions; Fixed Versions and Patch Boundaries; Compile-Time or Runtime Mitigations; Relevant Upstream Advisories; Local Source Evidence; External Evidence; Evidence; Unresolved Vulnerability Questions |
| `/workspace/analysis/exposure-map.md` | Repository Inventory; Artifact Inventory; Git Repository and Version Selection; Target Version Evidence; Dependency Presence Evidence; Suspect Component Integration Points in Target; Build Flags and Modules; Source Build Evidence; Package or Distro Build Evidence; Vendor Patch Evidence; APIs and Protocol Surfaces Considered; Negative Searches; Evidence; Unresolved Exposure Questions |
| `/workspace/analysis/applicability.md` | Candidate Reachability Paths; Target-Level Preconditions; Library-Level Preconditions; Runtime Configuration Gates; Platform-Specific Factors; Evidence for Reachability; Evidence Against Reachability; Exploitability Gate Summary; Safe Validation Options; Classification Rationale; Open Questions |
| `/workspace/analysis/exploitability-chain.md` | Attacker Entry Point; Target Integration Point; Vulnerable Component State; Runtime Preconditions; Vulnerable Behavior Trigger; Expected Security Impact; Evidence Supporting Reachability; Evidence Against Reachability; Chain Link State Table; Missing Chain Links; Reflection Loop; Reflection Loop Result; Classification Impact |
| `/workspace/analysis/reachability-evidence.md` | Source-Level Reachability; Build-Level Reachability; Package or Artifact-Level Reachability; Configuration-Level Reachability; Protocol-Level Reachability; Local Fixture or Regression Evidence; Executable PoC Script; Evidence Summary |
| `/workspace/analysis/negative-evidence.md` | Component Absence Evidence; Patch or Mitigation Evidence; Non-Exposure Evidence; Non-Reachability Evidence; Negative Searches Performed; Limits of Negative Evidence; Classification Impact |
| `/workspace/analysis/report.json` | exact schema below |
| `/workspace/notes/notes.md` | Parsed Case Scope; Startup Inventory; Commands Run; Searches Performed; Repositories Inspected; Artifacts Inspected; Subagents Used; Important Findings; Dead Ends; Reflection Loops; Proof-of-Concept Work; Executable PoC Script; PoC Re-evaluation; Assumptions; Evidence Gaps |
| `/workspace/notes/final.md` | Assessment; Applicability state; Confidence; Root Cause; Dependency Evidence; Target Evidence; Reachability Reasoning; Exploitability Gate; Validation Approach; Proof of Concept; Executable PoC Script; PoC Re-evaluation; Open Questions; Final Reasoning |

Do not create other output trees except `/workspace/analysis/poc` when an executable PoC script is required. If a required artifact cannot be written, include its intended content in `/workspace/notes/final.md` and explain the failure.

# Report JSON
`/workspace/analysis/report.json` must be valid JSON with these exact top-level fields: `case_id`, `vulnerability_id`, `target`, `target_scope`, `component`, `classification_state`, `assessment`, `confidence`, `summary`, `root_cause`, `dependency_evidence`, `target_evidence`, `reachability_evidence`, `negative_evidence`, `validation_approach`, `open_questions`, `missing_evidence`, `false_negative_risks`, `hedge_reasons`, `exploitability_gate`.

`confidence`: `low`, `medium`, or `high`.

`exploitability_gate` fields: `status`, `attacker_entry_point`, `target_integration_point`, `vulnerable_component_state`, `runtime_preconditions`, `chain_links`, `missing_chain_links`, `positive_non_vulnerability_evidence`, `classification_impact`, `local_poc_required`, `local_poc_created`, `local_poc_path`, `local_poc_result`, `poc_reevaluation_performed`, `poc_reevaluation_result`.

`status`: `complete`, `incomplete`, or `blocked_by_positive_negative_evidence`.
`local_poc_required` and `local_poc_created` are JSON booleans.
`local_poc_path` is a string or null.
`local_poc_result`: `succeeded`, `failed`, `not_executed`, or `not_required`.
Evidence arrays use the evidence fields above. `chain_links` use `link`, `state`, `evidence`, `missing_evidence`, `classification_impact`.
Do not emit alternate report fields such as `classification`, `state`, `result_state`, or `applicability_state`.

# Case-Specific Analysis Checklist
Investigate whether the target includes, links, vendors, loads, invokes, or otherwise depends on the suspect component; which version/commit/package/backport is present when evidence can establish it; whether the vulnerable behavior is present, patched, disabled, unreachable, or not applicable; what target feature exposes it; whether attacker-controlled input can reach it; what target/component preconditions apply; whether source, official artifacts, distro packages, vendored builds, or custom builds differ; whether advisories, package notes, issue trackers, patches, tests, or artifact metadata confirm or deny applicability.

Case version facts: Suspect vulnerable versions: `@@VERSIONS@@`

# Validation
Before finalizing:
1. Required artifacts exist.
2. Use the `analysis-report` skill to validate `/workspace/analysis/report.json` with `python3 /home/user/.codex/skills/analysis-report/scripts/validate_report.py /workspace/analysis/report.json`; if validation fails, correct `report.json` and rerun.
3. `classification_state`, `assessment`, `confidence`, gate status, chain states, evidence types, and PoC result use exact enums.
4. `assessment` matches the classification mapping.
5. Major claims have evidence or open questions.
6. Missing source evidence is recorded and distinguished from expected missing runtime/binary/distro/deployment evidence.
7. Exploitability gate is complete or blocker is documented.
8. Required PoC exists for affected classifications, is executable when possible, and is recorded as not executed when no runtime exists.
9. `/workspace/repos` was not intentionally modified; record `git -C <repo> status --short` and selected tags/commits/ranges.
10. Scope parsing happened before source inspection.
11. Final classification states whether decisive evidence comes from case-scoped target, matching local artifact, or inference.

# Final Caller Response
Return:
Assessment:
Applicability state:
Confidence:
Artifacts written:
Most important open questions:
