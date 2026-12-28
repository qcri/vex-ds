# 73 harvested seeds with a static chain (2026-12-28)

Copies of 73 seeds from the 2026-12-20 pool harvest, with the chain entry point -> root cause ->
sink filled in. For issue #190. **Drafts:** they load (`vexds seed validate`: 73 seeds, 0 failing)
but are not buildable, because the LLM-written fields stay in `unverified`.

- `seeds/<seed>/`: the four v2 files.
- `sinks/<seed>/found.json`: the sink and entry functions, in the form `chain-check --sink-from` reads.
  They come from the static check, not from a sink-find run.
- `chains.csv`: one row per seed: the chain, the line of the harmful call, the effect, and
  `one_function` (see below).

## How the chains were found

Resolved calls only (`call` edges of `harvest/entry.py`), an LLM pick from those paths, a second LLM
call that tries to refute it, a check for calls that sit only in a nested function, then a reading of
the code by an AI. **Nothing was installed or run, and no person has reviewed them.**

## What changed in the seed files

- `sink.module` / `sink.fq_call`: the entry point of the chain. 61 seeds changed; the old value is
  in `provenance`.
- `sink.harmful_calls`: written for the 59 seeds whose sink is inside the root cause. In the other 14
  the sink is in a function the root cause calls, so it is only in `sinks/`: the schema looks for
  harmful calls inside `vulnerable_functions`.
- `v_dyn.library_reach_function`: follows the new entry point.
- `synth.sink_recipe`: removed from 15 seeds, because it called the old entry point.
- `sink.vulnerable_functions` is as harvested.

## Running chain-check

    vexds seed chain-check wiki/raw/2026-12-28-strict-chain-seeds/seeds/* \
        --sink-from wiki/raw/2026-12-28-strict-chain-seeds/sinks --out chain-check-73.json

With the ast engine alone, all 73 give `chain`, none weak. That is expected: the chains were found on
the same call graph. In 35 seeds (`one_function` = yes) the entry point, the root cause and the sink
are one function, so chain-check reports yes for every engine without a search. CodeQL and Pysa only
test the other 38.
