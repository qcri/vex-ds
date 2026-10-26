---
title: V_stat - one engine (CodeQL) and one query for every seed
type: suggestion
status: draft
sources: [../../src/vexds/verify/stat.py, ../../src/vexds/verify/boundary.py, ../../src/vexds/verify/gate.py, ../../src/vexds/harvest/classify.py, ../../src/vexds/spec/models.py, ../../src/vexds/relabel/direct.py, ../raw/vstat-one-engine-2026-10-26/]
updated: 2026-10-26
updated_by: claude
---

**Idea.** V_stat uses one engine, CodeQL, with one generated query for direct and transitive
seeds. Today it uses three engines and two CodeQL queries, picked per seed. Run on the
paper10 samples, the proposed query follows the label on **198 of 198 labelled samples from 18 seeds**.
The current engines manage the following:
- Semgrep presence can never tell a not_affected mutant from its parent.
- `boundary.ql`, today's transitive query, misses the affected app for 5 of the 10 direct
  seeds and 2 of the 8 transitive seeds.

Nothing in `src/` is changed. The experiment is in
[raw/vstat-one-engine-2026-10-26](../raw/vstat-one-engine-2026-10-26/).

## Today

| Seeds | Engine | What it checks | Where |
|---|---|---|---|
| 10 direct paper seeds | Semgrep | the sink call is present | `stat.py::_v_stat_semgrep` |
| 10 transitive paper seeds | CodeQL `boundary.ql` | a remote input reaches the library's entry API | `boundary.py` |
| (no paper seed) direct `engine: codeql` | CodeQL `VstatTaint.ql` | the same, two-part `module.member` sinks only | `resources/rules/codeql/` |
| 5 pyyaml test fixtures (4 CLI) | Bandit | rule id `B506` fires | `stat.py::v_stat` |
| harvester output | Semgrep for CWE-78, CodeQL otherwise; Bandit gets a `B000` placeholder | | `harvest/classify.py`, `emit_v2.py` |

Three things follow from this:
- **Presence engines do not check not_affected samples.** For VCNIEP, VCCA, IMAE and CNP,
  `stat.py` sets `expect_alert = True` for Bandit and Semgrep (`presence_only_justifications`).
  So on the direct cohort V_stat passes every such mutant whatever its code says. CodeQL
  follows the label instead. The same justification therefore means two different checks,
  depending on the engine.
- **`advisory` exists because the query is blind.** monai and snorkel are file-mediated: the
  body goes to a temp file, and the file's path reaches the sink. No path is found, so
  V_stat was made optional for them.
- **The transitive "whole closure" is not analysed.** `_stage_transitive_source_root`
  symlinks site-packages into the source root, and CodeQL does not follow those symlinks.
  The database holds `app.py` and the wrapper package only (checked on the pyyaml image: 2
  files). Copying the library in works: 17 `yaml/` files were extracted. Since 2.17.1 CodeQL
  also no longer extracts installed libraries on its own
  ([extractor source](https://github.com/github/codeql/blob/main/python/extractor/buildtools/index.py)).
  The boundary query does not need the library, but the 2026-10-14 VCNP design ("V_stat over
  the app and the installed library", [[mutation-vcnp]]) does.

## The proposed query

This is `boundary.py` with four changes. The prototype is `unified.py` in the raw folder.

1. **Sources: `ThreatModelSource`** (remote, command-line arguments, environment, stdin,
   file) instead of `RemoteFlowSource`. It covers the CLI seeds that need Bandit today.
   Tested on argparse, `sys.argv`, `os.environ`, `sys.stdin` and a file read: all 5 found,
   and none for a constant argument or an `if False:` call.
2. **Sink: an argument of the seed call, or its receiver.** In `Prompter(template_text=body).render()`
   and `Prompt(body).text()`, the sink call takes no argument, so the input never reaches
   one.
3. **Step: a call into the seed's own package carries taint to its result.** Building a seed
   object from the input taints the object.
4. **Step: file-mediated input.** Data written in a function (`os.write`, `f.write`) taints
   the file that function creates: `mkstemp` or `NamedTemporaryFile`, or the path given to
   `open`.

It also adds a **barrier on the Xi_cwe sanitizers** (`resources/xi_cwe.yaml`, the list that
Mut and V_spec already use). Without it, the IMAE mutants still show a path.

## Results

The corpus is the 09-28 paper10 samples: affected, dead guard, constant argument and the
retired VCNP swap, each with its obfuscations. It also includes dead-guard and IMAE mutants
regenerated with main's `mutate.py` (4dfdda0).

A cell is "samples where the verdict follows the label / samples".
Four pyjwt alias-obfuscated samples are left out because the 09-28 build left them
`under_investigation`: the obfuscator wrote `from jwt_064f52 import PyJWKClient`, which cannot
import. The proposed query finds no path in them either. Affected means one or
more paths, not_affected means none.

| | Semgrep presence (today, direct) | `VstatTaint.ql` | `boundary.ql` (today, transitive) | **proposed** |
|---|---|---|---|---|
| direct, affected (+obf) | 27/27 | 11/27 | 14/27 | **29/29** |
| direct, not_affected (+obf) | 27/92 | 90/92 | 90/92 | **85/85** |
| transitive, affected (+obf) | 21/24 | 12/24 | 18/24 | **24/24** |
| transitive, not_affected (+obf) | 18/60 | 60/60 | 60/60 | **60/60** |

- Semgrep's 27/92 and 18/60 are the old VCNP swaps, where the call is gone. It alerts on
  every dead guard, constant argument and IMAE mutant.
- The current CodeQL queries miss ai-prompter and banks (no argument), ply, monai and snorkel
  (file-mediated), and both IMAE mutants (no barrier).
- The proposed column has different totals. It adds 2 regenerated affected copies and keeps
  only the 2 regenerated dead guards it needed; the baseline run also regenerated 9 dead
  guards. Per-sample rows are in `results/`.

**Cost.** About 9 s per sample: 3-4 s to build the database, about 5 s for the query, and
about 50 s once per container while the query compiles. Semgrep takes about 1.7 s. The
seed's query is built once and reused for every sample of that seed.

## What would change

| Where | Change |
|---|---|
| `spec/models.py`, `spec/v2.py` | `v_stat.engine` and `bandit_rule`/`rule` go. `mode: advisory` stays as a fallback, unused by the paper seeds. |
| `verify/stat.py` | One function. `presence_only_justifications` goes. The expected verdict follows the label, except for CNP and VCNP, whose change is in the image and not the app, so V_stat still expects the path. |
| `verify/boundary.py` | Becomes the query builder: changes 1-4, the barrier, and the gate keyword (`_GATED_SINKS`, e.g. `picklefile=`) in the sink. |
| `resources/rules/codeql/VstatTaint.ql` | Removed. |
| `verify/gate.py` | Every seed gets the CodeQL container envelope. The staging copies, not symlinks, if V_stat is to read the library. |
| `harvest/classify.py`, `emit_*.py` | The per-CWE `vstat` and the `B000` placeholder go. |
| `relabel/` | Semgrep and OpenGrep become independent raters for **every** sample. Today they are refused on the Semgrep-built direct cohort. Pysa stays. |
| Seeds | `engine` lines dropped. monai and snorkel go back to `hard`. |
| Paper | One V_stat: "taint reachability from a declared input channel to the seed call, CodeQL 2.25.6". |

## Open questions

1. **Overfitting.** Steps 2-4 were written while looking at these 18 seeds. Before deciding,
   run the query on samples it has not seen: the harvester's new seeds and the real-world
   cases (#63, #65).
2. **CNP and VCNP.** Should V_stat expect the path (the app is unchanged, as today for VCNP)?
   Or should it read the patched library (copy staging plus a sink inside L at the seed's
   `vulnerable_functions`)? The second makes V_stat follow the label for VCNP too, at the cost
   of a bigger database.
3. **Licence.** CodeQL is free for academic research on open-source code. It must not be
   redistributed, so a published image downloads it at build time. `harness.Dockerfile`
   already does this
   ([licence](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md)).
4. **Dead branches.** The `if False:` result comes from CodeQL's extractor pruning constant
   tests ([pruner.py](https://github.com/github/codeql/blob/main/python/extractor/semmle/python/passes/pruner.py)).
   A guard on a constant imported from another module would not be pruned. The dead guard
   writes a literal `False`, so it is covered.

## Alternatives considered

- **Semgrep CE / OpenGrep:** taint stays inside one function or one file. OpenGrep's
  cross-file mode exists only as a 2.0 alpha. Neither reads site-packages.
- **Bandit:** works on the AST only, with no data flow.
- **Pysa:** sees libraries only through stubs. It also stays the transitive re-labeler, so it
  cannot be the construction engine as well.
- **Joern:** weaker Python type resolution.

## See also
- [[mutation-rules]]: what each mutation must leave for V_stat
- [[mutation-vcnp]]: the 2026-10-14 decision "V_stat over the app and the installed library"
