# Provenance: cisa_default_vex_categorizer.prompt.md

Change log of `cisa_default_vex_categorizer.prompt.md` against its committed
baseline, which is the rendered `SYSTEM_PROMPT` of NVIDIA vulnerability-analysis
3.0.0 `src/vuln_analysis/prompts/vex_categorizer.py` (lines 32-439,
`PUBLISHABLE_VEX_REASONING_MAX_CHARS = 240`; checked identical with `diff`
before editing). For every changed section: what changed and why. Sections not
listed are byte-identical to NVIDIA's text.

The prompt was written only from NVIDIA's source tree and the public specs
below. No benchmark sample, result or score was consulted. The status, the
abstention and the `affected` Justification follow the accepted relaxed variant
(`cisa_relaxed_vex_categorizer.prompt.md`).

## Sources

| Key | Document |
|-----|----------|
| CISA-J | CISA, "Vulnerability Exploitability eXchange (VEX) – Status Justifications", June 2022. https://www.cisa.gov/sites/default/files/publications/VEX_Status_Justification_Jun22.pdf. Flowchart = "VEX Status Justification Decision Flowchart", PDF page 4. |
| CISA-MR | CISA, "Minimum Requirements for Vulnerability Exploitability eXchange (VEX)", April 2023. https://www.cisa.gov/sites/default/files/2023-04/minimum-requirements-for-vex-508c.pdf |
| OVX | OpenVEX Specification v0.2.0, https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md |
| CSAF | OASIS CSAF 2.0, sections 3.2.3.5 (Flags) and 3.2.3.9 (Product Status), https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html |
| NV-D | NVIDIA `prompts/vex_categorizer.py` (the baseline; line numbers below refer to that .py file) |
| NV-P | NVIDIA parser/runtime: `functions/vex_categorizer_common.py`, `utils/report_parser.py`, `utils/vex_details.py`, `data_models/vex_categorizer.py` |
| NV-X | NVIDIA pipeline/eval: `pipeline/final.py`, `eval/evaluators/accuracy.py` |
| RES | Design decision of the researcher (same as the relaxed variant) |

## Mapping used throughout

| NVIDIA label | CISA result in this prompt | Basis |
|--------------|----------------------------|-------|
| `false_positive` (wrong package, misidentified, CPE mismatch, similar name, wrong ecosystem) | `component_not_present` | CISA-J 3.3 "the component is not included in the product"; 3.3.1 example "automation may incorrectly flag a component as existing in a JAR file without verifying it as actually present". The component the CVE concerns is not in the product. |
| `false_positive` (version outside range, "Any Installation Version Affected: No", backport patched) | `vulnerable_code_not_present` | CISA-J 3.4 "the component in question is present, but the specific code causing the vulnerability is not present in the component"; 3.4.1 example "The vulnerable code may have been added in a later version of a component and is not present in the version shipped in the product". A fixed version is the symmetric case. CISA-MR 2.7.1.3 `fixed` would be the CISA status, but it cannot be emitted (NV-P `VEXStatus` accepts only `affected`/`not_affected`). Same choice as the relaxed variant. |
| `false_positive` (different platform) | `vulnerable_code_not_present` or Step 3 | No CISA example. Applied the CISA-J flowchart questions: platform code absent from the installed component → box 2 ("vulnerable code was removed or not included"); present but cannot run → box 3 ("it is not executed"). |
| `code_not_present` with "Package in Filesystem: No" | `component_not_present` | CISA splits what NVIDIA's `code_not_present` merges: CISA-J 3.3 vs 3.4 ("Unlike the 'Component_not_present' status justification, the component in question is present"). |
| `code_not_present` (compiled without, stripped, version before introduction) | `vulnerable_code_not_present` | CISA-J 3.4.1 ("The compiler has stripped out the relevant function"; later-version example); CISA-MR 2.7.1.1.3.2 ("configured or built in a way that excludes the vulnerable code"). |
| `code_not_reachable` | `vulnerable_code_not_in_execute_path` | CISA-J 3.5 "the vulnerable code can never be executed in the context of the application"; CISA-MR 2.7.1.1.3.3 "includes the vulnerable code but does not call or otherwise use it". |
| `requires_configuration` | `vulnerable_code_cannot_be_controlled_by_adversary` | Judgment call, see "No 1-to-1 mapping" item 3. |
| `requires_dependency` | `vulnerable_code_cannot_be_controlled_by_adversary` | Judgment call, item 4. |
| `requires_environment` | `vulnerable_code_cannot_be_controlled_by_adversary`, or `vulnerable_code_not_in_execute_path` when the code is never executed | Item 5. |
| `compiler_protected`, `runtime_protected`, `perimeter_protected`, `mitigating_control_protected` | `inline_mitigations_already_exist`, only under the CISA conditions | Item 6. |
| `vulnerable` | Status `affected`, Justification `none` | CISA-MR 2.7.1.2; CISA defines justifications only for not-affected (CISA-J abstract and 2.0). `none` is needed because NV-P rejects an empty Justification cell (`utils/vex_details.py` 76-82; `utils/report_parser.py` 23-26). RES. |
| (none) | Abstention: Status `not_affected`, Justification `under_investigation` | RES. Meaning from CISA-MR 2.7.1.4 ("have not yet declared a final [status]"), OVX ("It is not yet known whether these product versions are affected"), CSAF 3.2.3.9. |

## Changed sections

### Header comment
Baseline note replaced by a "Modified:" note listing what changed. NVIDIA's
SPDX/Apache header kept unchanged.

### Intro (NV-D lines 32-35)
- "assign one of 11 formal VEX ... justification statuses" → "assign a VEX
  status and one of the CISA VEX ... justification values defined below".
  Reason: CISA vocabulary (CISA-MR 2.7.1, 2.7.1.1.3).
- Added two lines: the user message's "[one of the 11 categories]" (NV-D line
  494, cannot be changed) is read as one of the 7 Justification values. RES.

### EXPECTED WORKFLOW (NV-D line 50)
"VEX Step 1 (CVE Association)" → "VEX Step 1 (Component Present)". Reason: CISA
has no association step; its first question is "Is the component in the
product?" (CISA-J flowchart). Rest verbatim.

### JUSTIFICATION STATUS DEFINITIONS (NV-D lines 62-83)
- New lead paragraph: Status accepts only `affected`/`not_affected` (NV-P
  `data_models/vex_categorizer.py` lines 33-47; any other value raises in
  `normalize_vex_status`, called outside a `try` at `vex_categorizer_common.py`
  line 171); CISA's `fixed` and `under_investigation` cannot be Status
  (CISA-MR 2.7.1); lowercase values (CISA-MR 1.1: "values are
  case-insensitive"; OVX and CSAF use lowercase).
- "Not Affected Statuses (10 categories)" table → "Not Affected Justifications
  (5 categories)". Definitions are CISA quotes:
  - `component_not_present`: CISA-J 3.3 (also CISA-MR 2.7.1.1.3.1).
  - `vulnerable_code_not_present`: CISA-J 3.4.
  - `vulnerable_code_not_in_execute_path`: CISA-J 3.5 and CISA-MR 2.7.1.1.3.3,
    including CISA-J 3.5 "A single path of execution should not be assumed
    since the attacker may be able to divert the path of execution."
  - `vulnerable_code_cannot_be_controlled_by_adversary`: CISA-J 3.6.
  - `inline_mitigations_already_exist`: CISA-J 3.7 (identical in CISA-MR
    2.7.1.1.3.5 and OVX).
- Key Indicator column: NVIDIA's indicators re-sorted by the mapping table
  above, plus CISA's own examples. CISA additions: "base-layer package removed
  in a later layer" (CISA-J 3.3.1), "code only executed by a hardware module
  that is not installed" (3.5.1), "hard-coded input to the vulnerable function"
  (3.6.1), "input sanitized further upstream, sandboxing, a built-in firewall
  the user cannot change" (3.7.1). NVIDIA's "only in unused env" moved from
  `code_not_present` to `vulnerable_code_not_in_execute_path`, to agree with
  NVIDIA's own ENVIRONMENT ISOLATED note (NV-D line 130) and CISA-J 3.5.1 ("An
  old library ships with the distribution but is not invoked by the
  software").
- New paragraph: difference between `..._cannot_be_controlled_by_adversary` and
  `inline_mitigations_already_exist`, quoted from CISA-J 3.7.3. Needed because
  NVIDIA's Step 4 and Step 5 now each map to one CISA justification.
- "Affected Status" table: `vulnerable` → Status `affected`, Justification
  `none`; definition CISA-MR 2.7.1.2 ("The vulnerability affects the listed
  [product_id]s"). NVIDIA's key indicator kept.
- New "Abstention" table. RES.

### VEX Step 1 (NV-D lines 91-114)
- Title "Is the CVE Association Correct?" → "Is the Component in the Product?"
  (CISA-J flowchart box 1).
- "Read ..." paragraph verbatim.
- Red flags: kept NVIDIA's package-identity flags ("Scanner misidentified the
  package, CPE mismatch", "CVE affects different package with similar name")
  and moved "Package in Filesystem: No" here from NVIDIA Step 2. The version
  flags, the platform flag, the legacy-field paragraph and the
  "Default Installation Version Affected" paragraph moved to Step 2. Reason:
  CISA-J 3.3 vs 3.4 (see mapping table).
- Result line: `false_positive` → `component_not_present`.

### VEX Step 2 (NV-D lines 116-136)
- "Read ..." paragraph verbatim.
- Evidence list: NVIDIA's version flags from Step 1 added first, then NVIDIA's
  three remaining `code_not_present` bullets verbatim. Platform bullet:
  rewritten as described in the mapping table (no CISA example; decided by the
  CISA flowchart questions).
- New sentence: a fixed version belongs here because `fixed` cannot be emitted
  (mapping table).
- Legacy-field paragraph moved here verbatim. "Default Installation Version
  Affected" paragraph moved here; "as a false positive" →
  "as `vulnerable_code_not_present`" (the label that version evidence now leads
  to).
- Note on ENVIRONMENT ISOLATED: labels only (`code_not_reachable` →
  `vulnerable_code_not_in_execute_path`; "NOT `code_not_present`" → "NOT
  `component_not_present` or `vulnerable_code_not_present`").
- Note on MULTIPLE AFFECTED PACKAGES: applies to both presence justifications
  now; "the code IS present" → "the component and the code ARE present".
- Final note verbatim.

### SDK POLICY CHECK (NV-D lines 140-178)
NVIDIA's policy kept; labels substituted.
- `vulnerable` (status `affected`) → `affected` (justification `none`).
- Still-valid exceptions: `false_positive`, `code_not_present` →
  `component_not_present`, `vulnerable_code_not_present`; `requires_dependency`,
  `requires_environment` → "a required component missing or required
  environment unavailable (the VEX Step 4 bullets, whichever justification they
  lead to)", because they no longer have their own labels (item 5 can lead to
  Step 3); `*_protected` → `inline_mitigations_already_exist`.
- Not valid: `code_not_reachable` → `vulnerable_code_not_in_execute_path`;
  `requires_configuration` → "`vulnerable_code_cannot_be_controlled_by_adversary`
  because of a non-default configuration".
- The two EXCEPTION paragraphs: label substitutions only.

### VEX Step 3 (NV-D lines 180-206)
Label substitutions only: `code_not_reachable` →
`vulnerable_code_not_in_execute_path`; `requires_configuration` →
`vulnerable_code_cannot_be_controlled_by_adversary` (item 3). Cross-check
paragraph verbatim.

### VEX Step 4 (NV-D lines 208-227)
- Title and first paragraph verbatim.
- New paragraph: CISA has one justification for this step; CISA-J 3.7.3 test
  ("nothing that the attacker can do to influence the execution of the code to
  trigger the vulnerability") and CISA-J 3.6 ("without exploiting at least one
  other vulnerability"); if a built-in control blocks an attacker who can
  influence the code, Step 5 (CISA-J 3.7.3).
- "determine WHY" bullets kept with NVIDIA's overrides and wording;
  labels substituted: `requires_configuration`, `requires_dependency`,
  `requires_environment` → `vulnerable_code_cannot_be_controlled_by_adversary`;
  `vulnerable` → `affected`; "`requires_configuration` guidance" →
  "non-default configuration guidance".
- Environment bullet: NVIDIA's note kept verbatim; added the CISA-J 3.5.1
  hardware example routing to Step 3 (item 5).

### VEX Step 5 (NV-D lines 229-237)
- "Categorize by protection TYPE" → "Check every protection TYPE"; NVIDIA's four
  type lists kept verbatim without their four labels.
- New paragraph: one CISA justification, applying only under the CISA-J 3.7
  conditions ("cannot be subverted by the attacker and cannot be configured or
  disabled by the user", "completely prevent exploitation based on known attack
  vectors"); otherwise no MATCH (item 6).

### VEX Step 6 (NV-D lines 239-244)
"CVE correctly associated" → "component present" (Step 1 renamed);
`vulnerable` (status `affected`) → `affected` (justification `none`). CISA-J
flowchart terminal: "Pre-defined status justification values cannot be
applied".

### Abstention (new subsection after Step 6)
RES. Same text as the relaxed variant: when to abstain (evidence missing,
unresolvable contradiction, fits PASS and MATCH equally), and that it is
allowed but not a default. No NVIDIA equivalent (NVIDIA's prompt always
classifies; its pipeline fail-safe writes `uncertain`, see item 9).

### VEX STEP → REPORT SECTION MAPPING (NV-D lines 248-260)
Row names only: "VEX Step 1 (CVE association correct?)" → "(Component in
product?)"; "VEX Step 6 (Vulnerable)" → "(Affected)". Report sections
unchanged.

### VERDICT-TO-VEX MAPPING (NV-D lines 302-352)
- Table: verdicts, "What to Check" column and row order unchanged; status and
  justification cells mapped by the mapping table. Note the NOT APPLICABLE rows:
  "version patched" → `vulnerable_code_not_present` and "package absent" →
  `component_not_present` (NVIDIA had `false_positive` and `code_not_present`).
- "CONDITIONALLY EXPLOITABLE for SDK containers": "the VEX justification MUST
  be `vulnerable`. Do NOT use `requires_configuration`" → "the VEX status MUST
  be `affected`. Do NOT use `vulnerable_code_cannot_be_controlled_by_adversary`
  on the grounds of a non-default configuration".
- "Understanding `requires_configuration`" → "Understanding non-default
  configuration (`vulnerable_code_cannot_be_controlled_by_adversary`)"; body
  verbatim except label substitutions (`requires_configuration` → "a
  non-default configuration block"; `vulnerable` → `affected`).
- "NOT REACHABLE can occasionally map to ...": `requires_configuration` or
  `requires_dependency` → `vulnerable_code_cannot_be_controlled_by_adversary`
  (a non-default configuration or a missing component); `code_not_reachable` →
  `vulnerable_code_not_in_execute_path`.
- NOT REACHABLE override: `vulnerable` → `affected`.

### KEYWORD PATTERNS (NV-D lines 356-372)
All of NVIDIA's keywords kept, none added; rows regrouped by the mapping table.
- `false_positive` keywords split: "misidentified", "CPE mismatch" →
  `component_not_present`; "Any Installation Version Affected: No", "Distro
  Backport Check: Patched", "backported fix" → `vulnerable_code_not_present`.
- "scanner error", "not vulnerable despite" (from `false_positive`) and "not
  included" (from `code_not_present`) could indicate either presence
  justification, so they get a shared row with the Step 1/Step 2 distinction
  (CISA-J 3.3 vs 3.4) instead of a guessed single label.
- `requires_*` keyword rows merged into one
  `vulnerable_code_cannot_be_controlled_by_adversary` row with a pointer to
  Step 4 for the environment case.
- Four `*_protected` rows merged into one `inline_mitigations_already_exist`
  row, qualified "only when the CISA conditions in VEX Step 5 hold".
- `vulnerable` row → `affected` (justification `none`).

### PRECEDENCE RULES (NV-D lines 376-385)
Six levels kept; labels mapped. Level 1 reason "If the CVE association is
wrong" → "If the component is not in the product"; levels 4-5 wording adapted
from plural categories to the single CISA justification. Added the line "This
is the order of CISA's VEX Status Justification Decision Flowchart" (CISA-J
page 4: component → code → executed → exploited → protections → "cannot be
applied"). NVIDIA's order and CISA's order agree.

### CRITICAL INSTRUCTIONS (NV-D lines 389-439)
- 1, 3, 4, 8, 9: verbatim.
- 2: `vulnerable` → `affected`.
- 5: retitled "DISTINGUISH component_not_present FROM
  vulnerable_code_not_present"; bullets mapped (version/backport →
  `vulnerable_code_not_present`; package absent → `component_not_present`;
  wrong package/ecosystem → `component_not_present`).
- 6: "Do not default to `mitigating_control_protected` — check if it's
  configuration, dependency, environment, or a specific protection type first"
  → "Do not default to `inline_mitigations_already_exist` — check if it's
  configuration, dependency, or environment (VEX Step 4) first, and use
  `inline_mitigations_already_exist` only when the control meets the CISA
  conditions in VEX Step 5". Same intent, CISA labels and conditions.
- 7: labels mapped ("binary vulnerable" → "binary `affected`").
- 10: adds the abstention when the evidence supports no category (RES); "Do not
  fail — always produce a classification" kept.

## Sections left verbatim

Tool rules (`reason`), the two "Both input reports ..." lines, EXPECTED
WORKFLOW items 2-6 and the stop-at-first-MATCH line, the "Read ..." paragraphs
of Steps 1-3, the Step 2 final note, the SDK policy questions and the
environment-activation paragraph (except labels), Step 3 evidence list and
cross-check, Step 4 title and first paragraph, Step 5 type lists, REPORT
SECTION MAPPING, EARLY-EXIT REPORT HANDLING, the verdict table's "What to
Check" column, critical instructions 1, 3, 4, 8, 9.

## No 1-to-1 mapping: choices made

1. **Step 1 "CVE association" / `false_positive`.** CISA has no association
   step or false-positive justification. Split by what is wrong: the package
   identity → `component_not_present`; the version or patch level →
   `vulnerable_code_not_present`. See mapping table.
2. **Different platform.** No CISA example. Decided by the CISA flowchart
   questions (code absent → Step 2; present but not runnable → Step 3).
3. **`requires_configuration` → `vulnerable_code_cannot_be_controlled_by_adversary`.**
   Basis: NVIDIA evaluates it at "Can Attacker-Controlled Input Trigger the
   Vulnerability?", which is CISA flowchart box 4 ("Can the vulnerable code be
   exploited?"); CISA-J 3.6.1 classifies a configuration-disabled attack
   interface (SMB ports disabled) under this justification. NVIDIA's overrides
   (documented feature + advisory "affected" → affected;
   `runtime_artifact_required` → affected) are kept. **Open question for the
   researcher:** CISA's example adds "the user does not have access to the O/S
   to enable the ports"; NVIDIA's non-default configuration is usually
   user-changeable. CISA-J 3.6 itself has no "cannot be configured by the user"
   condition (only 3.7 does), so the mapping is kept, but the researcher may
   prefer to require it. **Decided (researcher, 2026-11-15): required.** VEX
   Step 4's configuration bullet and "Understanding non-default configuration"
   now require that the user cannot enable the blocking setting (CISA-J 3.6.1
   example); otherwise the flow continues to VEX Step 5.
4. **`requires_dependency` → `vulnerable_code_cannot_be_controlled_by_adversary`.**
   Basis: NVIDIA reaches it only after an execution path is established
   (Step 3 passed), so the code runs but "cannot be exploited due to program
   logic" (CISA flowchart box 4 result text). **Open question:** CISA-J 3.6's
   longer definition is about attacker control, not about missing exploitation
   prerequisites; no CISA example covers a missing dependency. **Decided
   (researcher, 2026-11-15): kept as is, reported as weakly sourced.**
5. **`requires_environment`.** CISA-J 3.5.1 explicitly classifies "The code is
   only executed by a hardware module that is not installed" as
   `vulnerable_code_not_in_execute_path`. So: if the missing prerequisite means
   the code never executes → Step 3 label (earlier step wins); otherwise →
   `vulnerable_code_cannot_be_controlled_by_adversary` (as item 4).
6. **Four `*_protected` → `inline_mitigations_already_exist`.** CISA has one
   label and stricter conditions (built in; cannot be subverted; cannot be
   configured or disabled by the user; completely prevents exploitation).
   NVIDIA's type lists are kept as where to look; a control that fails the
   conditions is not a MATCH and the flow continues to Step 6. Not decided in
   the prompt (left to the CISA definition): whether hardening such as ASLR or
   stack canaries ever "completely" prevents exploitation, and whether a
   container-runtime control (seccomp, read-only fs) counts as "built-in" and
   "cannot be configured or disabled by the user". **Decided (researcher,
   2026-11-15): left to the CISA definition.**
7. **"not exposed" / "internal only" keywords.** NVIDIA lists them under
   `perimeter_protected`; under CISA-J 3.7.3 an attacker who cannot reach the
   code at all fits Step 4 rather than Step 5, while CISA-J 3.7.1 puts a
   built-in firewall under Step 5. Kept in the inline-mitigations keyword row
   (NVIDIA's grouping) behind the VEX Step 5 conditions; because Step 4 is
   evaluated first, the Step 4 test applies before it. **Decided (researcher,
   2026-11-15): kept as is.**
8. **Verdict-to-VEX table, keyword patterns, precedence rules.** Restructured
   only as far as the mapping table requires; see the sections above.
9. **`uncertain`.** NVIDIA's prompt does not use it, but NVIDIA's pipeline
   fail-safe writes Justification `uncertain` (NV-X `pipeline/final.py` lines
   26-35) and NVIDIA's evaluator treats only `uncertain` as an abstention and
   counts only Justification `vulnerable` as vulnerable (NV-X
   `eval/evaluators/accuracy.py` lines 72-79). This prompt's abstention token
   is `under_investigation` and its affected Justification is `none` (RES), so a
   scorer that reads Status for `affected` and maps `under_investigation` to
   abstention is required, as for the relaxed variant.
10. **CI 10 "always produce a classification".** Kept, with the abstention
    allowed when the evidence supports no category (RES).

## Known NVIDIA inconsistencies left verbatim

- EARLY-EXIT REPORT HANDLING says "Your VEX decision will be at VEX Step 1 or
  VEX Step 2", but NVIDIA's own ENVIRONMENT ISOLATED note (an early-exit
  verdict) sends that case to Step 3. Not vocabulary-dependent, so left as is.
- Step 2 reads the row "In Active Environment", which the current
  exploitability report template (`prompts/exploitability_analyzer.py` lines
  484-494) no longer has (it has "Default Installation Version Affected").
  Left as is.
