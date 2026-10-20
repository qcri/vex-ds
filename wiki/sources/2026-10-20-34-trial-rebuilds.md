---
title: The #34 trial rebuilds of pyyaml, utcp-cli and monai (2026-10-18/20)
type: source
status: draft
sources: [../../datasets/paper10-direct/spec/seeds/, ../../src/vexds/resources/probes.yaml, ../../src/vexds/build/prompt.py]
updated: 2026-10-20
updated_by: claude
---

The three `paper10-direct` seeds whose sink moved for #34 (pyyaml to `yaml.full_load`, utcp-cli to
`CliCommunicationProtocol.call_tool`, monai to `pickle_operations`) were rebuilt with `vexds build`
on `claude/mutation-transforms`, with the #42 verifier (merged into the branch, `1d35b0e`). Run
outputs are in `results/` (not committed): `34-pyyaml-2026-10-18`, `34-utcp-cli-2026-10-20`,
`34-monai-2026-10-20`, `34-pyyaml-pocv4-2026-10-20`. 15 attempts per seed.

## First runs: 0 of 45 admitted

| | pyyaml (10-18) | utcp-cli | monai |
|---|---|---|---|
| PoC flagged for `os.mkdir` on the watched directory | 15/15 | 15/15 | 6/15 |
| Effect appeared (`fs_region`) | 5/15 | 0/15 | 0/15 |
| Library function reached (`library_reach`) | 15/15 | 0/15 | 11/15 |
| Rejected only because of the `os.mkdir` | 5/15 | 0 | 0 |

Two causes:

1. **The PoC created the watched directory.** V_dyn creates `/tmp/vexds_watch` empty before each
   run (`fs_region.prepare`), but the PoC prompt did not say so, and the scripts added
   `os.makedirs('/tmp/vexds_watch', exist_ok=True)`. On an existing directory that changes
   nothing, but Python still raises the `os.mkdir` audit event (checked), and the PoC audit
   flags it as the script making the effect itself. **Fixed** (Jawed, 2026-10-20, option b of
   two): the `fs_region` effect line says the directory exists and the script must not create,
   list, write or delete anything in it; PoC prompt version 3 -> 4 (`0cb2920`). Option a, the
   audit ignoring a `mkdir` on an existing directory, was not chosen.
2. **The app cannot call the new sink** (utcp-cli, monai). The app prompt gets the sink's name
   only. utcp-cli's `call_tool` is `async` and takes `(caller, tool_name, tool_args,
   tool_call_template)`; all 15 apps called `proto.call_tool(body)`, which answered HTTP 500
   before any library code ran. monai's `pickle_operations(data, key, is_encode)` takes a dict
   and unpickles only with `is_encode=False`; all 15 apps passed a file path. A verified
   `sink_recipe` would give the call form, but nothing writes one (decision 20 of
   [[2026-09-30-synth-targets]] uses only model-written, run-verified recipes; the harvester
   leaves the field out): **#54**.

## pyyaml on PoC prompt v4 (2026-10-20)

- Parent **admitted** on attempt 2.2 (the third app); harmless run clean; fixed run on 6.0.1
  **clean**. Cost of the admitted seed: $0.21 (median), 618 s.
- VCCA (`constant_arg`): **admitted**, with its two obfuscations.
- VCNIEP (dead guard): **rejected** by `benign_handled`: the mutant answered
  `200 <object object at ...>` where the parent answered `200 {'greeting': 'hello world'}`. The
  guarded name is bound to `_UNSET` and the app prints it. V_stat's alert is expected for this
  justification (`verify/stat.py`, presence engines). The same gap as #49 point 3.
- VCNP: skipped (`dummy_function` is planned, not wired). CNP: not declared in the legacy seed.

## Not covered
- A "clean" fixed run on 6.0.1 does not show that the reach function ran there (#52 point 1).
- pyjwt stays in the paper set and waits on a file-read witness (#53).

## See also
- [[2026-10-05-fixed-version-check]], [[mutations]], [[mutation-vcniep]], issues #34, #49, #52, #53, #54
