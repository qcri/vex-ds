# 5 seeds with an entry point -> root cause -> sink chain (2026-12-21, drafts)

Each folder: the v2 seed (seed/synth/verification/mutation.yaml, from the root-cause judge run), `chain.yaml`
(entry_point, root_cause, sink, effect, provenance), and `driver.py`, the input that made the effect happen.

| seed | entry_point | root_cause (judge) | sink | effect |
|---|---|---|---|---|
| mlflow-cve-2026-2614 | serve_model_version_artifact (HTTP) | _create_model_version | _send_artifact (send_file) | file read |
| fpdf2-cve-2026-114609 | FPDF.image | preload_image, load_image | load_image (urlopen) | SSRF to 127.0.0.1 |
| gitpython-cve-2026-44243 | SymbolicReference.delete | set_reference, delete, _create, rename, RemoteReference.delete | SymbolicReference.delete (os.remove) | file deleted outside .git |
| litellm-cve-2026-59820 | SkillsSandboxExecutor.execute | extract_all_files, SkillsSandboxExecutor.execute | SkillsSandboxExecutor.execute (open wb) | file written |
| dagster-cve-2025-51481 | get_notebook_data | get_notebook_data | get_notebook_data (open) | file read |

How they were found:
- root cause: LLM judge over the fix diff; same as seed.yaml `sink.vulnerable_functions` (in `unverified`, so
  `vexds build` refuses these seeds until reviewed). `answer_key_root_cause` in chain.yaml is the hand-audited key.
- sink and entry point: the library run in a sandbox with driver.py, affected vs fixed release; the sink is the
  innermost library frame of a marked effect seen only on the affected release, the entry point the outermost.
- Not reviewed by a person. In gitpython, litellm and dagster the entry point is the sink's own function (the
  driver called it directly); no public caller further out yet. mlflow is the one with three distinct steps.
- The `chain` block is not in the v2 schema yet (the field names are Jawed's to set): chain.yaml sits beside
  the seed files, which are unchanged.

Not a dataset: these folders sit outside `spec/seeds`, so `vexds report paper` and the other report defaults
(`datasets/*/spec/seeds`) do not read them. Produced on branches claude/root-cause-judge (judge),
claude/entry-point and claude/sink-effects (sink-find, code c9fba171), none merged yet.

Schema: these validate as DRAFT (0 failing) with the code of #187 / claude/root-cause-judge, which adds draftable
fields (`library.upstream_fix`, `sink.vulnerable_functions` listed in `unverified`). On main's schema
`vexds seed validate` reports them INVALID for that reason only.
