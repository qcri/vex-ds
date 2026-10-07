---
title: Alignment code pass - our side of P1-P18 (step 8 of the merge flow)
type: decision
status: draft
sources: [../../handoff/2026-10-07-code-pass.md, ../../src/vexds/verify/boundary.py, ../../src/vexds/spec/models.py, ../../src/vexds/build/prompt.py, ../../datasets/paper10/spec/seeds, ../../datasets/paper10-direct/spec/seeds]
updated: 2026-10-07
updated_by: claude
---

What the code pass implements of the decisions taken in the alignment review with Cathrine
(handoff `2026-10-01-align-with-cathrine.md` on `claude/align-with-cathrine`, points P1-P18 and
our follow-ups F1-F5). The decisions themselves are in that handoff; this page records what the
code does and what was found while doing it. Plan and status: `handoff/2026-10-07-code-pass.md`.
Builds on [[2026-09-30-synth-targets]].

## P8. `fq_call` is two-part `Head.name`; CodeQL no longer repeats the head (2026-10-07)

- **Seeds.** 10 seed files had a one-part `fq_call`, not the 3 the review counted (it looked at
  the direct seeds only): the direct monai, pyjwt, terminal-controller; the transitive
  ai-prompter, banks, giskard, monai, pyjwt, utcp-cli; the banks fixture. `fq_call`, `symbol`
  and `affected_must_contain_call_to` now read `utils.algo_from_pickle`, `jwt.PyJWKClient`,
  `terminal_controller.execute_command`, `ai_prompter.Prompter`, `banks.Prompt`,
  `templates.MessageTemplate`, `CliCommunicationProtocol.call_tool` (a method keeps its class;
  its `module` becomes `utcp_cli.cli_communication_protocol`, where the wrapper imports it
  from). This is the same form as Cathrine's `harvest/facts.fq_call_form` on `claude/v2-align`.
- **Load check.** `VulnLocation.fq_call` must be at least two identifiers joined by dots.
  `main`'s harvester still writes bare names for some CVEs, so two tests in
  `tests/unit/test_harvest.py` fail on this branch until `claude/v2-align` merges (its emitter
  writes the two-part form). Not patched here, to avoid editing her test file.
- **CodeQL.** `translate_sink` joined `module` and `fq_call` whole, so a head equal to the
  module's last part was repeated: `yaml.yaml.load`, `ply.yacc.yacc.yacc`,
  `asyncio.asyncio.create_subprocess_exec`, `terminal_controller.terminal_controller.execute_command`.
  Those chains exist nowhere, so arm (2) of the sink (the `from mod import name; name(...)`
  form) matched nothing for those seeds; arm (1), the receiver-anchored method call, still
  matched `yaml.load(...)`, which hid it. The repeated head is now dropped; a test pins the
  chain of every seed.
- **Readers checked.** V_spec and the mutators match on the last two parts; Semgrep V_stat and
  the relabelers add the bare `name(...)` pattern; obfuscation keeps the head from being
  renamed (harmless for a module name). All accept the dotted form.
- **Prompt.** Rule D19 states the dotted form only (`Head.name(...)`, `name(...)` after `from
  <module> import name`, or `obj.name(...)` on `obj = Head(...)`). All golden app prompts change
  in that rule; 10 change their Sink line too.
