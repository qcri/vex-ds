# V_stat second engine: Pysa vs Joern (2026-11-01 and 2026-11-04)

Evidence for [decisions/2026-11-04-vstat-codeql-pysa](../../decisions/2026-11-04-vstat-codeql-pysa.md) and #78.

## The 42 samples (2026-11-01)

Real build output of two seeds plus hand-written variants, one folder per sample (`code/` + `meta.json`
with `expect_path`), built from local results directories, not committed:

| group | n | seed | sink |
|---|---|---|---|
| pyyaml-direct | 14 | pyyaml CVE-2020-14343 | `yaml.full_load` |
| pyyaml-transitive | 8 | pyyaml CVE-2020-14343, app -> `config_ingest.parse_config` (Flask) | `yaml.load` |
| pyyaml-variants | 7 | hand-written: helper in the same / another file, `self` field, broken guard, `1 == 2`, module constant, constant via a variable | `yaml.full_load` |
| terminal-direct | 12 | terminal-controller CVE-2025-61492 | `terminal_controller.execute_command` |
| terminal-variants | 1 | hand-written: input through `shlex.quote` | same |

- `engines-42-samples-2026-11-01.json`: paths found per engine and sample (`pres` = Semgrep presence,
  `taint` = Semgrep taint, `codeql` = VstatTaint.ql, `joern` = CodeBadger's `taint_flows_auto` logic in
  Joern 4.0.594 (`joern-taint_all.sc`), `pysa` = Pysa 0.9.25 with the 11-01 hand-written models).
  Scores (verdict follows the label): CodeQL 40, Joern 31, Pysa 30, Semgrep taint 28, Semgrep presence 22.
- `pysa-vstat-engine-42-samples.json`: the same samples through `vexds.verify.stat_pysa.run_pysa` (this
  PR's engine, run in the `vexds-exp-pysa:0.9.25` image with the libraries installed; the two CNP
  samples run with an empty site-packages, as in their image). 29 of 42 follow the label, none
  unresolved, median 3.9 s. Misses: 10 dead guards (Pysa ignores the condition), 2 CNP (the guarded
  `try: import yaml / except ImportError: yaml = None` loses the call, library installed or not), 1
  helper in another file (a direct seed's V_stat sees app.py alone). CodeQL covers each miss except
  `1 == 2` and the module constant, so CodeQL + Pysa under "at least one follows the label" is 40 of 42.

## The 8 demo apps (2026-11-04)

`demo-apps/`: one `http.server` (or Flask) app each, sink `yaml.load`.

| app | expected | CodeQL | Pysa | Joern |
|---|---|---|---|---|
| a_direct | path | 2 | 1 | 4 |
| b_helper | path | 4 | 1 | 4 |
| c_deadguard (`if False:`) | no path | 0 | 1 | 4 |
| d_constant | no path | 0 | 0 | 0 |
| e_other_load (`json.load(body)`) | no path | 0 | 0 | 3 |
| f_alias (`from yaml import load as parse_config`) | path | 2 | 1 | 0 |
| g_flask (`request.get_data()`, `request.form[...]`) | path | not run | 2 | not run |
| h_flask_safe (sink reads a local file) | no path | not run | 0 | not run |

CodeQL: `demo-run-codeql.sh` (harness image). Joern: `joern-demo.sc` (matches calls by short name,
as CodeBadger does). Pysa a-f: `demo-run-pysa-2026-11-01-models.sh`; g-h: `stat_pysa.run_pysa`.
