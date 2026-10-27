---
title: CISA's VEX Status Justifications (June 2022), the primary definitions of the five NOT AFFECTED justifications
type: source
status: stable
sources: [../raw/2026-10-26-cisa-vex-status-justifications/VEX_Status_Justification_Jun22.pdf]
updated: 2026-10-26
updated_by: claude
---

CISA's document that defines the five NOT AFFECTED justifications, with examples and a decision
flowchart (section 3.1). Issue #8 asked for its exact wording next to each mutation; the quotes are
in [[2026-10-11-justification-definitions]], which before cited only the shorter text in Minimum
Requirements for VEX (2023).

What it settles for VEX-DS:
- **VCNP** is about the component as shipped: "the component in question is present, but the
  specific code causing the vulnerability is not present in the component" (3.4). Its examples
  ("The compiler has stripped out the relevant function") are build-time removals, which is what the
  in-place dummy in the installed library stands for ([[2026-10-25-vcnp-vulnerable-functions]]).
- **VCNIEP** warns that "A single path of execution should not be assumed since the attacker may be
  able to divert the path of execution" (3.5): the reason a dead guard guards every call site.
- **VCCA vs IMAE** (3.7.3): VCCA means "there is nothing that the attacker can do to influence the
  execution of the code"; IMAE means "the adversary may influence the execution of the code to
  trigger the vulnerability, but some other control blocks malicious execution". Hence VCCA uses
  constants and IMAE a check that lets attacker data through but neutralises it.
- **IMAE**'s protections "cannot be subverted by the attacker and cannot be configured or disabled by
  the user" (3.7): the soundness bar that leaves `unsafe_parser` without an IMAE form.
