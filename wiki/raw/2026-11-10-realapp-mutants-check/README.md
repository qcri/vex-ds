# #109 / #124 run outputs: each seed's metrics.json

Copied unchanged from the build outputs (outside the repo). Each file is named `<run>--<seed>.json`. The build
logs, samples and databases stay outside the repo. Read by [[2026-11-10-realapp-mutants-check]].

| run | code | seeds |
|---|---|---|
| paper10-main5, paper10-main5t | main `07507d9` | pyyaml, utcp-cli; utcp-cli-transitive (`--synthesize`) |
| paper10-branch6, paper10-branch6t | claude/realapp-mutants `8ce3bde` (`07507d9` + #109), `--reuse-app` of main5/main5t | the same |
| ply-run1 | `bd8986e`, run by vex-ds-v4-07 | tests/fixtures/seeds_v2/ply-cve-2025-56005, built by SYNTH |
| integration-pyjwt | claude/freeze-integration `3842de2` (#109 at `bba6866`, before the pre-review fixes) | pyjwt-cve-2026-48522-transitive |
| titiler-run4 | `8ce3bde` | titiler-multidim-ghsa-27vj-qcqg-25rc |
| dtale-run8 | `6cfa86e` | dtale-650a746-ghsa-5wvp-7f3h-6wmm-transitive |

Every run used fresh images (no `-v0-2-0` image left before the build), under the shared Docker lock.
