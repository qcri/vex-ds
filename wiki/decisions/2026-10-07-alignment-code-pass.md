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

## P5. The seed names no marker path and no canary port; reach required by default (2026-10-07)

- **SSRF marker.** `ssrf_canary_hit` reads its own marker (`marker_path` in the catalogue,
  `/tmp/vexds_ssrf_canary.hit`); it used to borrow the seed's `side_effect_path`. Only then could
  `side_effect_path` leave `VDynSpec` and `harness.json` without making pyjwt unadmittable.
- **`fs_marker` retired.** It read the old named file, which new PoCs never write.
  `FileExistsProbe` stays as the SSRF probe's base; `witness_supporting` is empty.
- **Canary port** is one catalogue value, 9301 (was 9302 per seed). `registry.poc_forbidden_ports`
  refuses an app whose own port is the canary's. The 2 pyjwt PoC prompts now name 9301.
- **Leftover keys.** Seed files still carrying `side_effect_path` / `canary_port` load: the
  keys are ignored until the phase-F strip and strict loading.
- **Defaults.** Entry `app.py` / `do_POST`. `require_library_reach` is `True` by default, written
  `false` explicitly in the 7 seeds that relied on the old default (pyjwt, pyyaml, utcp-cli and
  their transitive and fixture twins). *Superseded 2026-10-14 (Jawed): the flag is gone; the probe
  catalogue's `exceptions: library_reach:` decides, and those seeds name their reach file and
  function (utcp-cli is excepted). See [[vdyn-flow]] §6.*
- **Not done: a default `library_reach_file`.** The review proposed the library's import name.
  Our model has no import-name field; the module's first part is wrong when the sink lives in
  another package (utcp-cli: `asyncio`); and a file without a function never reads "reached",
  so with reach required by default such a seed would always be rejected. Instead, a seed that
  requires reach must name both the file and the function, checked at load. Revisit when v2's
  `library.import_name` lands (Cathrine's current-format writer already writes all three fields).

## P11 + P13. One provenance record shape; one temperature setting (2026-10-07)

- Each model-written target in `sample.json` (`provenance.synth.{app,poc}`) now records
  `{prompt_id, version, prompt_sha, model, temperature}`. `prompt_sha` is the recipe shared with
  the harvester: `sha256(model + "\n" + system + "\n" + user)[:16]`. `staged` / `reused` markers
  carry none of the call fields.
- **Version = the template's revision**, per target (`build/synth.PROMPT_VERSIONS`, starting at 1
  for today's templates; the ids `rho_app_v1` / `rho_poc_v1` stay, to avoid churn).
  `tests/fixtures/golden_prompts/VERSIONS.json` holds each target's version with a fingerprint
  of its template, rendered from two fixed fixture seeds (an http client, a stdin builder), so
  seed edits do not move it but a builder change does. `regenerate.py` refuses, before writing
  any snapshot, when a fingerprint moved and the version did not; the golden test fails the
  same way.
- **Temperature.** `VEXDS_SYNTH_TEMPERATURE` (or `vexds build --temperature`) is sent on both
  backends. Unset keeps today's behaviour: Foundry sends none (recorded `null`, "not sent"; it was the string `"backend-default"` until the #42 review, round 2),
  the OpenAI/Azure path sends its 0.2 (recorded `0.2`). Whether the default should become a
  fixed value for both is still open (#22).

## F2. The PoC's role and transport are in `sample.json` (2026-10-07)

The `poc` block records `role` (`client` / `builder`, from `poc_role`) and `transport` (`http`,
`stdin`, `argv`, `file`, `env`). Until now `kind` was `"script"` for both roles and the mode
showed only inside the `runnable` probe's detail.

## F3. The argv and env transports have a seed and a Docker test (2026-10-07)

Two fixture seeds, `tests/fixtures/seeds/pyyaml_cli_argv_cve_2020_14343.yaml`
(`argv_template: ["--yaml", "{payload}"]`) and `pyyaml_cli_env_cve_2020_14343.yaml`
(`env_var: VEXDS_CONFIG_YAML`), and two Docker tests each in
`tests/integration/test_cli_transport.py`: the builder's payload is placed into `sys.argv` / the
environment and PyYAML's own `load` runs it (admitted affected, library reached, PoC audit
clean), and the dead-guard mutant runs without the effect (not_affected). All four pass. The two
new seeds add 4 golden prompts; the template fingerprints did not move.

