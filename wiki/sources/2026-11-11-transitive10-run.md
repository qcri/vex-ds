---
title: "transitive10: the 8 transitive seeds made by `vexds seed transitive`, built apart from the freeze"
type: source
status: stable
sources: [../raw/2026-11-11-transitive10/README.md, ../raw/2026-11-11-transitive10/RUN.txt, ../raw/2026-11-11-transitive10/rq1_metrics.json]
updated: 2026-11-11
updated_by: claude (vex-ds-v4-07)
---

The build of the 8 transitive seeds that `vexds seed transitive` wrote from paper10-direct
([[2026-11-11-seed-transitive-command]]). Branch `vex-ds-v4-07/seed-transitive` at ad16033, not the freeze tag
(freeze-2026-11-11 = cef9009), so these numbers stay apart from the freeze's. Fresh images; `make test-slow` first:
2244 passed, 5 skipped. Build 2026-11-11 15:17 to 16:34 with the freeze's flags.

- **6 of 8 admitted, 82 samples, 1 disagreement** (Table 5: N=82, j=4, d=1.22%). Y_synth 0.6, Y_mut 0.958, Y_obf
  1.0 (52/52). SYNTH $0.42; naming M $0.011 (about 275 prompt and 22 completion tokens a call).
- **The name loop:** 8 of 8 named before the app, 7 on the first try. linuxfabrik's first answer,
  `command_runner`, is on PyPI; the second, `shell_bridge`, is not.
- **linuxfabrik and redshift crashed after admission** in `uv lock`: the app project said
  `requires-python ==3.11.*`, and their frozen closures hold soupsieve 4.1 (via beautifulsoup4 4.15.0), which needs
  Python >=3.11.5, so uv found no solution for 3.11.0-3.11.4. A manifests bug on main, which the freeze's 7
  transitive seeds missed only because their closures hold no such package. Fixed on
  `vex-ds-v4-07/manifest-requires-python` (the image's exact interpreter); the two are rebuilt with `--reuse-app`.
- **The disagreement:** copier's VCCA. `sink_args_constant` sees `run_copy` take different `tempfile.mkdtemp()`
  paths in the two runs; the same false refusal as the freeze's snorkel-transitive (#126 item 8).
- Compared with the direct seeds in the freeze, the transitive setting got mutants the direct one refused:
  flask-reuploaded CNP and VCCA, transmute-core CNP, templated_dictionary VCCA.

| seed | samples | CNP | VCNP | VCNIEP | VCCA | obf | disagree | SYNTH cost | M |
|---|---|---|---|---|---|---|---|---|---|
| copier | 12 | yes | yes | yes | rejected | 7/7 | 1 | $0.090 | template_runner.apply_template |
| dulwich | 14 | yes | yes | yes | yes | 9/9 | 0 | $0.038 | merge_handler.run_merge_driver |
| flask-reuploaded | 14 | yes | yes | yes | yes | 9/9 | 0 | $0.137 | file_uploader.save_upload |
| linuxfabrik-lib | crashed | | | | | | | | shell_bridge.run_shell_command |
| owlmixin | 14 | yes | yes | yes | yes | 9/9 | 0 | $0.032 | yaml_ingest.parse_raw_input |
| redshift-connector | crashed | | | | | | | | vector_loader.parse_vector_input |
| templated_dictionary | 14 | yes | yes | yes | yes | 9/9 | 0 | $0.083 | template_loader.load_template |
| transmute-core | 14 | yes | yes | yes | yes | 9/9 | 0 | $0.037 | payload_deserializer.deserialize_input |

Each admitted seed's `metrics.json` is in `raw/2026-11-11-transitive10/`.
