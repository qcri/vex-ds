"""Seed harvesting: a CVE id -> a draft seed, in the current format and in schema v2.

`vexds seed harvest` aggregates the public advisories, reads the fix commit,
infers the vulnerability class, ranks c.api candidates and records every
advisory's publication date; `vexds seed validate` checks drafts. Ported from
qcri/vex-ds `tools/enrich/`, `tools/cve2seed/` and `tools/seedschema/v2/`
(issue #7). Nothing the harvester chooses or infers is final: the legacy format
flags it `# NEEDS_HUMAN:`, v2 records it in `provenance` and lists its [llm]
fields in `unverified`. Facts copied verbatim from advisories are not flagged.
"""
