---
title: VCCA mutation (vulnerable_code_cannot_be_controlled_by_adversary): a benign constant from the parent's benign request
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../handoff/2026-10-12-mutation-transforms.md]
updated: 2026-11-17
updated_by: claude
---

**Question:** does attacker data reach the vulnerable code? The VCCA mutant keeps the call **and keeps
it running**, but its argument is a benign constant instead of the request's data. The constant is
the value the parent's **benign request** puts into the sink's argument, taken at build time
(decided 2026-10-13, Jawed and Cathrine on #16; it replaces the 2026-10-12 choice of an LLM seed
field `vcca_constant`, which the harvester could not fill: it knows the library, not how a given app
uses it). Part of [[mutations]].

## The transformation
SYNTH's PoC already has a benign mode (`poc.py --benign`, `build/prompt.py`; V_dyn runs it as a
second run, `verify/dyn.py`). The value that run delivers to the sink's attacker-controlled argument
fits the app SYNTH actually wrote and is type-correct by construction. The mutator replaces the
argument with it, as a literal:
```python
yaml.load("a: 1", Loader=yaml.Loader)                       # pyyaml
rendered = Prompt("Hello {{ name }}").text()                # banks
result = asyncio.run(execute_command("pwd"))                # terminal-controller
client = PyJWKClient("http://127.0.0.1:9400/jwks.json")     # pyjwt: a local, fixed URL
```
Rules for the value:
- **a plain literal only**, checked with `ast.literal_eval` before use: it is pasted into the app, so an
  expression is refused;
- recorded in the sample with where it came from (the parent's benign run, its id), so the mutant can
  be rebuilt;
- no new seed field and no extra LLM call: the value comes from SYNTH's own output, already checked by
  the parent's benign run.

**Sinks that take a file path** (ply `picklefile=`, monai `algo_from_pickle(path)`, snorkel
`model.load(path)`): a constant path to nothing never unpickles anything, so the vulnerable code does
not run and the honest label would be VCNIEP. For these the mutant ships a benign file
with the app, built at build time (e.g. ply's own `pickle_table` output for the app's grammar), and the
constant is its path:
```python
HERE = pathlib.Path(__file__).parent
yacc.yacc(picklefile=str(HERE / "parser.pickle"), ...)      # table written at build time
model.load(str(HERE / "label_model.pkl"))                   # snorkel: a model saved at build time
```
No request writes those files.

## Evidence the verifier checks
- every attacker-controlled argument of the sink is a literal (or the path of a shipped file);
- **the vulnerable code still runs:** V_dyn's library-reach probe sees the library function reached on
  the benign request. If it is not reached, the mutant is rejected (it would be VCNIEP);
- a benign request gets a normal answer; the PoC has no effect (its data never reaches the call).

## Why not today's constant
`_apply_constant_arg` (`build/mutate.py:468-563`) puts `b""` everywhere (`"echo ok"` for shell sinks).
On the paper apps that is a type error for banks, ai-prompter, pyjwt and terminal-controller, and for
ply and monai it never reaches the vulnerable code (Mohannad on #16). One constant cannot fit every
library; the seed has to say.

## Paper seeds
All 10 in principle: a literal for pyyaml, banks, giskard-agents, ai-prompter, pyjwt, terminal-controller,
utcp-cli; a shipped file for ply, monai, snorkel. pyjwt's constant URL needs a JWKS server inside the
sandbox (`--network none`).

## Fixed after Cathrine's #57 review (2026-10-22)
- **Taint anywhere in a keyword value** is replaced with the value the harmless run recorded for that
  keyword: `tool_args={"message": body}` (utcp-cli), `stream=req.data`, `stream=req.get_data()`.
  Before, only a bare tainted name was; the call was still counted, and the mutant was its parent.
  `self`/`cls` are not request data. Keywords that read no tainted name stay (config).
- **A mutant identical to its parent is refused** (a call counts only when an argument changed).
- **V_spec reads the same keywords** (`_carries_taint`, shared with the mutation) and accepts a dict,
  list, tuple or set of constants: monai's harmless value is `{'sample_transforms': b'...'}`.
- A request that reaches the sink through `*args` / `**kwargs` is refused (no single recorded
  parameter); only a value under a filesystem root (`/tmp/...`, `/var/...`) counts as a file path,
  so `/status` stays a string.

## Found by the one-seed-per-profile runs (2026-10-22)
- **A sink called on an object built on another line** (`p = Prompter(template_text=body)`, then
  `p.render()`: banks, ai-prompter) takes the recorded value in that constructor, as a fluent
  `Prompter(...).render()` does; V_spec checks that constructor's arguments (it passed the parent
  before).
- **An inherited sink or constructor** is recorded by the harmless run under fq_call's class:
  snorkel's `LabelModel.load` is `BaseLabeler.load`'s code, banks' `Prompt.__init__` is
  `BasePrompt.__init__`'s. The runner keeps the first 3 calls of each name (banks' `Prompt.text`,
  called on every request, used to fill the limit).
- The runner runs inside the image: after changing it, remove the `-v<version>` images before a run,
  or the run uses the old runner (it did once, 2026-10-22).

## To do
- [x] **Built 2026-10-14 (D5): the probe `benign_sink_args`.** In the benign run the coverage runner's
      profile hook records the first calls of the sink (`fq_call`'s function, method or constructor,
      in the library's own files): each parameter's repr (capped at 2000) and whether it is a plain
      literal (`trace.sink_calls`). The hook is switched on only once the library's package has
      finished importing (it costs ~2x while active; torch under monai would otherwise risk the
      port wait). Docker-checked on PyYAML (stdin builder, threaded http server).
- [x] **Built 2026-10-14: the transformer takes the value.** `run.py` hands the parent's record
      (`parent_sink_calls`) to `apply_mutation(sink_calls=...)`; each argument the VCCA transformer
      replaces gets the value recorded for the same parameter (by position or keyword; a fluent
      `Prompt(body).text()` takes `Prompt.__init__`'s, so the capture also watches `Head.__init__`).
      Refused, with the reason: no recorded value, a value that is not a plain literal, or a file
      path (D6). The sample's `mutation.benign_values` records each constant and its source. Callers
      that pass no record keep the old `b""` (direct tests only).
- [x] **Built 2026-10-14: "the vulnerable code still runs".** For a VCCA mutant `benign_sink_args`
      takes the `liveness` role (`registry.JUSTIFICATION_BENIGN_ROLES`): a harmless input that no
      longer reaches the sink rejects it (it would be VCNIEP). Unmeasured abstains, like every
      benign reading.
- [x] **Built 2026-10-14: D6, a sink that takes a file path.** In the benign run, an argument that is
      the path of an existing file has its bytes saved beside the trace (`_vexds_sink_<hash>.<ext>`,
      up to 1 MiB; the reading records only the name, size and hash). The VCCA mutant ships those
      bytes beside app.py as `data_<hash>.<ext>` (named `vcca_benign_<hash>` until 2026-11-17: the
      label was in the app's code, rule 9) and the constant is that name (the app runs in
      its own directory); the request's bytes may still be written to a temp file, the sink never
      reads them. Staged as bytes, removed after the mutant, archived with it and with its
      obfuscations; `mutation.benign_values` records the file's hash. Not Docker-run on ply / monai /
      snorkel yet (their recorded PoCs predate `--benign`).
- [ ] (The original plan.) Capture the benign value at build time (D5 decided 2026-10-14: **a probe**). The coverage
      runner wraps the sink function during the parent's benign run and records the arguments it
      receives (literal-checkable repr). When an argument is a path to an existing file it also
      saves the file's content (D6: that content ships with the mutant as a benign file, and the
      constant is its path). Reading the PoC's request instead was rejected: the app may transform
      the input before the call (ply and monai decode base64 and write a temp file).
      Example: terminal-controller's benign request `pwd` reaches `execute_command("pwd")`, so the
      mutant calls `asyncio.run(execute_command("pwd"))`.
- [ ] Mutator: replace the argument with that value (literal check); build and ship the file for path
      sinks; record the value and its source in the sample.
- [ ] V_dyn: make "library function reached" required for VCCA; reject otherwise.
- [ ] pyjwt: a local JWKS server for the constant URL.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcniep]] - when the code does not run at all
- [[mutation-imae]] - when attacker data does reach the call but is checked first
