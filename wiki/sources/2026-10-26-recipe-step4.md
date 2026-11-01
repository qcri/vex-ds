---
title: Sink recipes for the other paper seeds (#54 step 4)
type: source
status: draft
sources: [../raw/2026-10-26-recipe-step4/README.md, ../raw/2026-10-26-recipe-step4/, ../decisions/2026-09-29-seed-harvester.md]
updated: 2026-10-28
updated_by: claude
---

`vexds seed recipe --no-cache` on the paper10-direct seeds that had no generated recipe (pyyaml, banks,
ai-prompter, pyjwt, snorkel, giskard-agents), prompt v6, the check after #56 and #64 (`a903b87`). Each with
its seed's own `library_reach_function`; no seed file changed.

**Generation finds the calls; the check passed three recipes it should not have.** 5 of 6 verified on the
first attempt, but only two are clearly right:
- right: pyyaml `yaml.full_load(INPUT)`, banks `Prompt(INPUT).text()`;
- **wrong argument:** ai-prompter put `INPUT` in `render()`'s data; the attacker controls the
  constructor's `template_text`. The check asked whether `INPUT` reached the call, not which parameter;
- **hid its error:** pyjwt wrapped the call in `try/except Exception: pass`, and its "harmless" inputs were
  `file://` URLs;
- **made the attacker's file:** snorkel wrote the pickle at `INPUT`'s path itself, then loaded it;
- giskard-agents was not run: the resolver missed the sink (the bare `fq_call` was looked up, and `giskard`
  is a namespace package with no `top_level.txt`). The seed is right.

When the seed's reach is the sink itself (pyyaml, snorkel, banks, ai-prompter), the check cannot tell which
path ran inside it, and `checked` says so.

**What followed.**
1. Two refusals before the run (prompt v7): a recipe that catches exceptions, and one that writes a file at
   a path made from `INPUT`. Jawed's #76 review showed the next spelling of each still passed
   (`contextlib.suppress`, a call in a thread, `os.open`, `shutil.copy`, a mode in a variable), so
   `suppress` is refused too, a thread's error counts, and an audit hook in the run flags any open for
   writing at `INPUT`'s path (a file moved or linked onto it is not seen yet: #76 review, follow-up);
   the static pass is only the first check. Only a real mode string counts, so
   `ZipFile(INPUT).open("data.pkl")` is allowed.
2. The wrong argument needs the seed to name the attacker's parameter: `sink.taint_param`, agreed on #54
   (2026-10-27), with Jawed's value for every seed.
3. The resolver fix for giskard-agents goes with `taint_param`.
4. ai-prompter was dropped from the paper set afterwards (#46: its id is Aikido's, with no CVE or fix). Its
   record stays; banks has the same constructor-parameter shape.

**pyjwt and snorkel on the current check** (2026-10-28, prompt v7 with the #76 review fixes; Jawed
asked whether either can verify once a recipe may not make its input file):
- **pyjwt verifies**, on the 2nd attempt. The 1st used `file:///etc/hostname` and failed on the error rule;
  the 2nd used `data:application/json,...` URLs, which need no file. A URL-type input can verify as it is.
- **snorkel does not**, after 3 attempts: `LabelModel.load(source)` needs a pickle at that path, so every
  recipe made it. The 1st was refused by the static pass; the 2nd and 3rd wrote it in ways that pass
  does not read and were caught by the run's audit hook ("opened '/tmp/model_a.pkl' for writing"). A
  path-type input needs the checker to create the harmless file before the run, outside the recipe
  (Jawed's suggestion: a `kind: path` beside `taint_param`), which goes with `taint_param`.

## See also
- [[2026-10-25-recipe-generation]], [[2026-10-20-sink-recipe-live]]
- [[2026-09-29-seed-harvester]] (the sink-recipe entry)
