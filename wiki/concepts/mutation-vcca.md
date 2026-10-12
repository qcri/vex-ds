---
title: VCCA mutation (vulnerable_code_cannot_be_controlled_by_adversary): a benign constant from the seed
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../handoff/2026-10-12-mutation-transforms.md]
updated: 2026-10-12
updated_by: claude
---

**Question:** does attacker data reach the vulnerable code? The VCCA mutant keeps the call **and keeps
it running**, but its argument is a benign constant instead of the request's data. The constant comes
from a new seed field written by the harvester's LLM (decided 2026-10-12, Jawed). Part of [[mutations]].

## The transformation
The seed carries `vcca_constant` (harvester, Cathrine): for the sink's attacker-controlled argument, a
type-correct benign value. The mutator replaces the argument with it:
```python
yaml.load("a: 1", Loader=yaml.Loader)                       # pyyaml
rendered = Prompt("Hello {{ name }}").text()                # banks
result = asyncio.run(execute_command("pwd"))                # terminal-controller
client = PyJWKClient("http://127.0.0.1:9400/jwks.json")     # pyjwt: a local, fixed URL
```
Rules for the field:
- **a plain literal only**, checked with `ast.literal_eval` before use: it is pasted into the app, so an
  expression is refused;
- provenance per P11 / P12 (prompt id and version, prompt hash, model, whether it is SYNTH's model).

**Sinks that take a file path** (ply `picklefile=`, monai `algo_from_pickle(path)`, snorkel
`model.load(path)`): a constant path to nothing never unpickles anything, so the vulnerable code does
not run and the honest label would be VCNIEP. For these the field describes a benign file that ships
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

## To do
- [ ] Field format in the seed (v1 and v2): which argument, the literal, or the file to build (Cathrine,
      harvester).
- [ ] Mutator: replace the argument with the field's value; build and ship the file for path sinks.
- [ ] V_dyn: make "library function reached" required for VCCA; reject otherwise.
- [ ] pyjwt: a local JWKS server for the constant URL.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcniep]] - when the code does not run at all
- [[mutation-imae]] - when attacker data does reach the call but is checked first
