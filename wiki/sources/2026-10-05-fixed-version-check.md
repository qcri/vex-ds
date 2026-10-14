---
title: Fixed-version check of the paper10-direct affected samples
type: source
status: draft
sources: [../raw/2026-10-05-fixed-version-check/check.py, ../raw/2026-10-05-fixed-version-check/results-9-seeds.json, ../raw/2026-10-05-fixed-version-check/results-10-seeds.json, ../raw/2026-10-05-fixed-version-check/results-latest-pyjwt-utcp.json, ../../datasets/paper10-direct/]
updated: 2026-10-05
updated_by: claude
---

Each affected sample of `datasets/paper10-direct` (the `synth` program: its own app and PoC) was
run twice in the pipeline's harness, as `vexds replay` runs it: once as stored, once with only the
library pin changed to a fixed (or later) release. An affected sample that tests its CVE fires on
the affected version and not on the fixed one. Run on 2026-10-05, `--network none`. The script is
exploratory (not a `vexds` command): no number here may go into the paper as is.

| Seed | Affected | Compared with | Fires on affected | Fires on compared | Reading |
|---|---|---|---|---|---|
| banks, CVE-2026-44209 | 2.4.1 | 2.4.2, the advisory's fix | yes | **no** | tests its CVE |
| giskard-agents, CVE-2026-34172 | 0.3.3 | 0.3.4, the advisory's fix | yes | **no** | tests its CVE |
| ai-prompter, CVE-2026-10478 | 0.3.2 | 0.4.0, the next release (no fix named in any advisory) | yes | **no** | consistent with a fix in 0.4.0 |
| PyYAML, CVE-2020-14343 | 5.3.1 | 6.0.1 (5.4 and 5.4.1 do not build on Python 3.11) | yes | **yes** | does not test its CVE |
| utcp-cli, CVE-2026-45369 | 1.1.1 | 1.1.2, the advisory's fix; also 1.1.5, the latest | yes | **yes** (both) | does not test its CVE |
| PyJWT, CVE-2026-48522 | 2.12.1 | 2.13.0, the advisory's fix; also 2.15.1, the latest | yes | **yes** (both) | to examine |
| terminal-controller, CVE-2025-61492 | 0.1.7 | 0.1.9, the latest (no fix named) | yes | yes | no conclusion: there may be no fix |
| ply, CVE-2025-56005 | 3.11 | none: no later release | yes | not run | cannot be checked |
| snorkel, CVE-2026-31223 | 0.10.0 | none: no later release | yes | not run | cannot be checked |
| monai, CVE-2025-58757 | 1.4.0 | 1.5.1, the advisory's fix | yes | **yes** | to examine |

## Why the two clear cases fire on the fixed version

- **PyYAML.** The app calls `yaml.load(body, Loader=yaml.Loader)` and the PoC uses
  `python/object/apply`. That is the documented unsafe loader, in every version. The CVE is
  `FullLoader` accepting `python/object/new` (see [[literal-vcnp-stripped-library]]).
- **utcp-cli.** The app does not use the library. It imports `utcp_cli` inside `try/except: pass`
  "to satisfy the requirement", then builds the shell command itself and runs it with
  `asyncio.create_subprocess_exec('/bin/bash', '-c', ...)`. The seed's `fq_call` is that stdlib
  call. No library version can change the result. (The SYNTH rework's rule that the app must not
  re-implement the sink addresses this for new builds.)

## PyJWT

The app builds `PyJWKClient(jwks_uri)` from a URL the request supplies and the client fetches it;
this still happens on 2.13.0 and 2.15.1. Either the fix restricts something narrower than
"fetches the URL it is given" and the sample exercises the client's normal behaviour, or the
advisory's fixed version is wrong. Not examined further.

## monai

The app calls the library's own `monai.auto3dseg.utils.algo_from_pickle`, which unpickles the file
it is given, and it still fires on 1.5.1. The harvester's reading of the fix (issue #18) was a
flag, `torch.load(..., weights_only=True)`, which is another code path. So either the seed's
function is not the one the fix covers, or the fix leaves it open. Not examined further.

## Limits

- Only the direct dataset; `datasets/paper10` (transitive) was not run.
- One program per seed (the affected `synth` sample), one run each.
- "Fixed" is the advisory's version where one exists; 6.0.1 for PyYAML is later than the fix.
- A sample that stops firing on the compared version is consistent with testing its CVE; it is
  not proof (a later release can break the PoC for another reason).

## See also
- [[literal-vcnp-stripped-library]]
