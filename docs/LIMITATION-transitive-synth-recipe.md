# Limitation: the transitive synthesizer needs a library-call recipe

## What we observed
The transitive LLM synthesizer (`pipeline/vexds/synth_transitive.py`, run via
`experiments/run_rq1.py --synthesize`) generates the whole `P -> M -> L` closure
(app.py + wrapper package + PoC) from a seed. When the prompt is built **only**
from the structured CVE metadata (sink `c.loc`, module, `reach_via`, endpoint,
side-effect marker, canonical payload), it admits **3 / 10** transitive seeds
(`datasets/rq1_llm_synth/`, N=36, d=0, Y_mut=Y_obf=1.0). The 3 that pass
(`pyyaml`, `banks`, `pyjwt`) are libraries whose sink API the model can infer
from the sink name; the 7 failures are libraries whose *real call form* the model
cannot know from metadata alone (async entry points, keyword-only constructors,
file-mediated deserialization, multi-object protocol setup).

## Root cause
The one fact the structured metadata cannot convey is the **exact real call form**
that drives the sink inside `L` — e.g. `ai-prompter` needs
`Prompter(template_text=INPUT).render()` (and `prompt_template=` raises
`TemplateNotFound`); `terminal-controller` needs `asyncio.run(execute_command(...))`;
`monai`/`snorkel`/`ply` are file-mediated (write bytes to a `.pkl`, pass the path).
During the original hand-curation this knowledge was authored directly into each
wrapper. A metadata-only prompt withholds it, so the model guesses and the fixture
fails the independent `V_spec ∧ V_stat ∧ V_dyn` gate.

## Current mitigation (this run)
We add a per-seed `synth.sink_recipe` field carrying that call form (public
library-API knowledge extracted from `L`, **not** tuned against our verifier),
and inject it into the synthesizer prompt under a `HOW TO CALL THE SINK` heading.
The model still authors all code (the wrapper split, taint plumbing, PoC); it is
only told the API signature — exactly what a developer reads from the library's
docs. The independent V-gate remains the sole arbiter, so the recipe can only
change the *yield*, never admit an unfaithful fixture.

## Why this is a stated limitation (not a fix)
The recipe is currently **human-authored**. That reintroduces one manual step
into an otherwise fully-automated construction pipeline, and the "LLM-generated
dataset" claim must be qualified accordingly: the *code* is model-generated and
gate-verified, but the *sink call form* is provided.

## Future work (removes the manual step)
A grounded **recon agent**: read the pinned library `L`'s installed source for the
sink `c.loc`, emit a minimal sink-driving snippet, run it and confirm the
side-effect fires, then pass the *verified* recipe to synthesis. Because the
knowledge is retrieved from real source (not parametric memory) and self-checked
by execution, this would automate the manual step while keeping the V-gate as the
only correctness authority. It is a retrieval task, categorically distinct from
the exploitability-reasoning task RQ2 evaluates; if the same model family serves
recon, synthesis, and the RQ2 generator, that confound is already documented
(§6.1/§6.6).
