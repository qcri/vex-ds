---
title: First live runs of the sink-recipe generator (utcp-cli, monai)
type: source
status: draft
sources: [../raw/2026-10-20-sink-recipe-live/README.md, ../raw/2026-10-20-sink-recipe-live/run1/, ../raw/2026-10-20-sink-recipe-live/run2/, ../raw/2026-10-20-sink-recipe-live/run3/, ../decisions/2026-09-29-seed-harvester.md]
updated: 2026-10-25
updated_by: claude
---

`vexds seed recipe` (#54) on two of Jawed's re-keyed paper10-direct seeds, three runs as the prompt went
from v1 to v3. utcp-cli's call form (an async `call_tool` with four arguments) and monai's
(`pickle_operations(data, key, is_encode)`) were the two that every SYNTH app guessed wrong in the #34
trial rebuilds.

- **Run 1 (prompt v1):** the parser failed on utcp-cli's replies (a code block before the JSON, the
  harmless input as plain text); monai verified with the whole dict as `INPUT`.
- **Run 2 (v2):** utcp-cli's recipes ran but guessed import paths; monai verified.
- **Run 3 (v3):** both verified on the first attempt.

**What later reviews showed about these results.** Both run-3 "verified" results were false passes of the
check as it was then:
- utcp-cli's recipe used `{message}`, a placeholder the library never substitutes, so the input was
  dropped while the check passed (#57 review, 2026-10-22). The check now follows the input.
- monai's harmless input was a truncated pickle: `pickle.loads` raised inside the sink, and an error after
  entering was allowed (#56 review, 2026-10-25). An error now fails, and monai is checked against
  `pickle.loads` itself.

So these runs show the generator finds the call forms; whether a recipe really carries the input is shown
by the later runs (`2026-10-25-recipe-generation`).

## See also
- [[2026-10-25-recipe-generation]]
- [[2026-09-29-seed-harvester]] (the sink-recipe entry)
