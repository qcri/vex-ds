---
title: Sink-recipe generation on Jawed's three hand-written seeds (prompt v3 to v5)
type: source
status: draft
sources: [../raw/2026-10-25-recipe-generation/README.md, ../raw/2026-10-25-recipe-generation/, ../decisions/2026-09-29-seed-harvester.md]
updated: 2026-10-25
updated_by: claude
---

Can the generator write the three recipes Jawed wrote by hand on #57 (monai, utcp-cli,
terminal-controller)? `vexds seed recipe --no-cache` on his paper10-direct seeds; the model never sees
his recipes.

**With prompt v5 and the check after the #56 review, all three are generated and verified on the first
attempt, in his call forms** (`df7a16b`):
- monai: `pickle_operations({"..._transforms": INPUT}, key="_transforms", is_encode=False)`, INPUT a pickle,
  checked against `pickle.loads` itself (`--reach pickle.loads`);
- utcp-cli: the `UTCP_ARG_<name>_UTCP_END` placeholder `_substitute_utcp_args` expects;
- terminal-controller: `execute_command(command=INPUT)`.

How the check got there, each step from a wrong result:
1. **v3/v4 (#57 review):** entering the function is not enough; utcp-cli's `{message}` dropped the input.
   v4 shows the reach function's source, where the placeholder form is.
2. **#56 review:** an error after entering passed (monai's truncated pickle); looking for the input in the
   result failed decoders and shells (terminal-controller v3 needed `echo {INPUT}`). Now: no error, two
   harmless inputs whose results must differ.
3. **v5, monai:** a recipe that pickles INPUT itself passed. Now the sink must get INPUT itself.
4. **v5, monai:** told only "the reach function never ran", the model kept the wrong path for three
   attempts. Now the prompt and the feedback name it.

**Limits.** When the reach is the sink itself (terminal-controller; monai without `--reach`), the check
cannot tell which path ran inside it, and says so in `checked`. Two inputs with different results show the
input matters to the call, not that it reaches the dangerous line.

## See also
- [[2026-10-20-sink-recipe-live]]
- [[2026-09-29-seed-harvester]] (the sink-recipe entry)
