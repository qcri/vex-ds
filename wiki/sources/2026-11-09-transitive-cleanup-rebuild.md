---
title: Rebuild of the 7 transitive seeds after the v3 cleanup (#111)
type: source
status: stable
sources: [../decisions/2026-11-09-transitive-seeds-no-app-block.md, ../../datasets/paper10/spec/seeds/]
updated: 2026-11-09
updated_by: claude
---

`vexds build --synthesize` over the 7 v2 transitive seeds of `datasets/paper10/spec/seeds/` on
branch `claude/transitive-cleanup` at 4bab89b (main with #108, #100, #102, #104 merged), fresh
v0-2-0 images, 2026-11-09 12:57 to 14:29. Output outside the repo:
`~/Documents/Vex-DS/transitive-cleanup-test/seven/` (log `seven.log`). First build with no `app:`
block and the lock frozen at build time ([[2026-11-09-transitive-seeds-no-app-block]]), and with
each seed's CVE facts taken from its direct seed.

| seed | SYNTH attempts | fixed run | parent | not_affected | obfuscations | samples |
|---|---|---|---|---|---|---|
| banks | 1 | clean (2.4.2) | admitted | 3/3 | 8/8 | 12 |
| monai | 1 | clean (1.5.1) | admitted | 4/4 | 9/9 | 14 |
| pyjwt | 1 | **fires (2.13.0): rejected** | - | - | - | 0 |
| pyyaml | 2 (PoC retry) | clean (6.0.1) | admitted | 4/4 | 9/9 | 14 |
| snorkel | 1 | unavailable (no fix) | admitted | 4/4 | 10/10 | 15 |
| terminal-controller | 1 | unavailable (no fix) | admitted | 4/4 | 10/10 | 15 |
| utcp-cli | 1 | clean (1.1.2) | admitted | 4/4 | 10/10 | 15 |

Totals: 85 samples, 0 crashed seeds, 0 disagreements, SYNTH cost $0.33 (22,878 prompt and
8,682 completion tokens), 91 min wall clock (median 695 s per admitted seed).

## Findings
- **banks builds again.** Its old lock pinned `litellm==1.51.1`, deleted from PyPI. The frozen lock
  has 18 pins (`banks==2.4.1`, `Jinja2==3.1.6`; the old one 60), no Flask, Werkzeug or litellm.
  No lock of the 6 holds Flask. `requirements.txt` names only M (`./deps/prompt-service`).
- **The fixed run now runs on 4 transitive seeds** (it was skipped: no `fixed_version`). banks,
  monai, pyyaml and utcp-cli pass it. pyyaml's M calls `yaml.full_load`; with the old `yaml.load`
  the parent fired on the fixed release (#34, direct seed).
- **pyjwt is rejected by the fixed run**, as its direct seed's notes predict
  (`datasets/paper10-direct/spec/seeds/pyjwt-cve-2026-48522/seed.yaml`, lines 10-16):
  CVE-2026-48522 is `PyJWKClient` accepting any URI scheme, and 2.13.0 allows only http(s). The
  witness is an http canary, so the parent (`jwt.PyJWKClient(url).get_jwk_set()` in M) fires on
  2.13.0 too. A file-read witness (#53, now #98) is what would test the fix. The direct pyjwt seed
  has the same gap and will be rejected the same way in the 24-seed rebuild.
- terminal-controller's lock has `mcp==1.30.0`, from `mcp<2` now taken from its direct seed.

## See also
- [[2026-11-09-transitive-seeds-no-app-block]] - the decision this run checks
- [[2026-11-08-m-as-dependency-test]] - #108's runs, on the old locks
