---
title: Why 4 paper seeds have no fixed_version, and what the advisories give today
type: source
status: draft
sources: [../../datasets/paper10-direct/spec/seeds/, ../../datasets/paper10/spec/seeds/, ../../src/vexds/harvest/sources.py, ../../src/vexds/verify/gate.py, ../log.md, 2026-10-05-fixed-version-check.md]
updated: 2026-12-10
updated_by: claude (vex-ds-v4-ea)
---

In the paper build (`/home/user/Documents/Vex-DS/rebuild-2026-11-25/all-repack-35c01bab`), 7 of
the 39 admitted parents (4 seeds) had no fixed-version run: their `metrics.json` says
`fixed_run: unavailable`, and each one's affected `sample.json` keeps the `fixed_no_effect` probe
with `evidence.reason: "no fixed version"` (`gate.fixed_run`, which never rejects then). For
these 4 seeds the empty `library.fixed_version` was **written by people**, with a reason in a YAML
comment beside it. None comes from the harvester leaving the field empty. The
harvester did fill templated_dictionary's field, with a release PyPI does not have.

## Where each empty fixed_version came from (git history of the seed files)

| Seed (programs) | Affected | Origin of the seed | fixed_version history | Why it is empty |
|---|---|---|---|---|
| linuxfabrik-lib CVE-2026-55426 (direct + transitive) | 4.4.0 | harvested (`1d096a88`, 2026-11-10, v2 folders from `~/vexds-work/harvest-*`) | harvester wrote `5.0.0` (provenance `by: auto`, "advisory fix boundary"); removed by hand in `03e57992` (#120 review) | 5.0.0's `shell_exec` takes only argv lists and raises TypeError on the app's string, so the fixed run showed only that crash. The fix exists and is on PyPI. |
| templated_dictionary CVE-2023-6395 (direct + transitive) | 1.2 | harvested (`1d096a88`) | harvester wrote `1.4.1`; removed by hand in `03e57992` (#120 review) | 1.4.1 never reached PyPI (1.0, 1.1, 1.2 only), so the fixed image cannot be built. The fix is only a commit. |
| terminal-controller CVE-2025-61492 (direct + transitive) | 0.1.7 | hand-written legacy seed (2026-07-04), converted to v2 in `f3659904` | `0.1.9` (latest release) by hand in `653d89f7`; set to null in `f3b6786a` (#42 review point 6, decision 23: only an advisory-named fix counts) | No advisory names a fix; 0.1.9 still fires ([[2026-10-05-fixed-version-check]]). |
| snorkel CVE-2026-31223 (direct; the transitive one was rejected) | 0.10.0 | hand-written legacy seed (2026-07-04), converted in `f3659904` | null by hand since `653d89f7` | No advisory names a fix; 0.10.0 is the latest release. |

`datasets/paper10/spec/seeds/*-transitive` carry the same library block and comment as their
direct seeds.

## What the advisory step gives today (2026-12-10)

`sources.aggregate` (NVD, OSV, GHSA, gemnasium; no LLM, no Docker) and PyPI's release list, run
from the scratchpad with no GitHub token:

| CVE | OSV fixed | gemnasium fixed | Fix commits named | On PyPI | Harvester (this branch) |
|---|---|---|---|---|---|
| CVE-2026-55426 | 5.0.0 | 5.0.0 | linuxfabrik/lib range fixed at `07ba0bd6`; monitoring-plugins `23bb570f` | 5.0.0 yes (up to 8.3.0) | `fixed_version: 5.0.0`, "advisory fix boundary, a release on PyPI" |
| CVE-2023-6395 | 1.4.1 | 1.4.1 | `0740bd0c` (OSV range) and `bcd90f0d` (reference) in xsuchy/templated-dictionary | no: 1.0, 1.1, 1.2 | unset, `UNSET (fixed release not on PyPI)` with both commits |
| CVE-2025-61492 | none (last affected 0.1.7) | none | none (range from `969e05be`, no fixed event) | 0.1.8, 0.1.9 exist | unset, `UNSET (no fix)` |
| CVE-2026-31223 | none (last affected 0.10.0) | none | none | 0.10.0 is the latest | unset, `UNSET (no fix)` |

Before this branch the harvester gave 5.0.0, 1.4.1, none, none: templated_dictionary's 1.4.1
would have built no image (`the fixed image did not build`), and the two "none" were silent in
the seed. For linuxfabrik-lib the harvester's 5.0.0 is right by the advisory; leaving it empty is
a reviewer's call about the app's API, which a seed comment records, not the harvester.

The seed's `upstream_fix` for templated_dictionary is `commit bcd90f0daf`, while OSV's range
names `0740bd0ca8` as the fixing commit. Not examined further.

## Limits

- The advisory records can change; this is one fetch on 2026-12-10.
- The commits named are not checked to be fixes; they are only quoted in the provenance.
- Not checked: whether the 5.0.0 TypeError is the only difference (an app using argv lists was not
  written or run).

## See also
- [[2026-10-05-fixed-version-check]] - the earlier fixed-version runs (terminal-controller 0.1.9 still fires)
- [[vulnerable-functions-from-fix]] - `upstream_fix`, a different field
- [[mutation-vcnp]] - linuxfabrik's 5.0.0 note
