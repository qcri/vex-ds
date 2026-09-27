# Handoff — find 3 real apps that use a CVE'd dep TRANSITIVELY, and see how our pipeline copes

## Why this task exists
Our faithful benchmark (branch `jkhelif/faithful-1eq2-10cve`) is built on the
**1 = 2** assumption: the synthesized consumer app imports the vulnerable library
**directly** and calls its public sink `c.loc` itself (e.g. `from banks import
Prompt; Prompt(body).text()`). That makes L a **direct** dependency.

The paper, however, models L as a **transitive** dependency — the program `P`
pulls in some intermediate package `M`, and `M` is what actually depends on the
vulnerable `L`. `P` never imports `L`; the vulnerable call lives one or more hops
down the dependency graph (`P → M → L.c.loc`). This is the realistic supply-chain
shape a VEX consumer reasons about ("am I affected by a CVE in a package I don't
even import directly?").

**We have never run the pipeline on that shape.** This task is to (a) find 3 real
open-source apps where one of our CVE'd libraries (or a comparable one) is a
genuine transitive dependency, (b) drive the pipeline against them, and (c)
report concretely what breaks and what to adapt — no code changes required,
this is a reconnaissance + gap-analysis task.

## The 7 faithful seeds and their libraries (candidate L's)
| seed | library L | c.loc (sink) | CWE | vuln primitive |
|------|-----------|--------------|-----|----------------|
| terminal-controller | `terminal-controller` | `execute_command` | 78 | `create_subprocess_shell(shell=True)` |
| monai | `monai` | `algo_from_pickle` | 502 | `pickle.loads` |
| ply | `ply` | `yacc.yacc(picklefile=)` | 502 | `pickle.load` |
| snorkel | `snorkel` | `LabelModel.load` | 502 | `pickle.load` |
| giskard | `giskard-agents` | `ChatWorkflow.chat` | 94 | jinja `from_string().render()` |
| banks | `banks` | `Prompt.text` | 94 | jinja `env.from_string(text)` |
| ai-prompter | `ai-prompter` | `Prompter.render` | 94 | jinja `env.from_string(template_text)` |

`ply` is the best bet for a transitive story — it's a classic parser-generator
pulled in by many tools. `banks`/`giskard`/`ai-prompter` are LLM-tooling packages
that other agent frameworks wrap. `snorkel`/`monai` are ML libraries embedded in
pipelines. You are NOT limited to these if a cleaner transitive example exists for
the SAME CWE class + sink family — but prefer reusing one of our L's so the
existing seed (sink symbol, canary, verifiers) is reusable.

## What "transitive" must mean here (acceptance criteria for an app)
1. The app's own source does **NOT** `import L` and does **NOT** call `c.loc`
   directly. Prove it (`grep` the app repo).
2. There is a real import path `P → … → M → L` where an API the app **does** call
   (in `M`) ends up invoking `L.c.loc` with app-influenced data. Show the chain
   with file:line at each hop.
3. The vulnerable behaviour is reachable through that chain as-shipped (pin the
   versions; confirm L is at a vulnerable version in the resolved tree).
4. It installs on Python 3.11 (our sandbox interpreter).

If you cannot find an app where app-controlled data reaches the sink, a weaker but
still useful find is an app that merely *carries* L transitively and *exercises*
`M`'s wrapper (reachability without attacker-control) — label it clearly as such.

## How our pipeline works today (what you're testing against)
Read these before touching anything:
- `pipeline/vexds/synth.py` — Synth generates a **single-file** `app.py` that imports
  L directly. There is no notion of a multi-package app or a transitive path.
- `pipeline/vexds/verify.py` — the V = V_dyn ∧ V_stat ∧ V_spec gate:
  - **V_spec** (`_all_location_calls`) does a CST scan of `app.py` for a call to
    `c.loc`. If the app calls `M.wrapper(...)` (not `L.c.loc`), **V_spec finds 0
    calls → affected is inadmissible.** This is the first thing that will break.
  - **V_stat** (semgrep, `_sink_pattern_block`) matches `c.loc(...)` textually in
    `app.py` — same blind spot: it won't see a sink buried in `M`.
  - **V_dyn** runs `app.py`, fires the PoC, checks the canary side-effect AND
    `require_library_reach` — this one is the MOST transitive-friendly, because
    `library_reach_file`/`library_reach_function` are matched against the coverage
    trace of the WHOLE process, so `L`'s file executing via `M` still registers
    `library_function_reached=True` even if the app never named `L`.
- `pipeline/vexds/dockersandbox.py` / `sandbox.py` — one pinned library per
  sandbox (`ensure_cve_image` installs a single `purl@version`). A real app needs
  its full dependency tree installed, not just L.
- `pipeline/vexds/models.py` — the `Seed` schema (`v_spec.affected_must_contain_call_to`,
  `v_dyn.library_reach_*`). Note `library_reach_function` is a substring over the
  coverage trace — usable for transitive reach.

## The core hypothesis to test
> For a transitive-dep app, **V_dyn's `require_library_reach` is the only oracle
> that still works**, because it observes the real process's coverage of `L`.
> **V_spec and V_stat, which key on `c.loc` appearing in `app.py`, both fail** —
> they need to either (a) be pointed at the app's *behaviour*/dep tree rather than
> its own AST, or (b) resolve `M`'s wrapper as an alias of `c.loc`.

Confirm or refute this per app, with the actual verifier outputs.

## Deliverables
A markdown report (`docs/FINDINGS-transitive-real-apps.md`) with:
1. **3 apps**, each with: repo URL, pinned versions, the `P → M → L` chain
   (file:line at each hop), and proof L is vulnerable in the resolved tree.
2. For each app, a **minimal driver** (how you'd invoke the app so app-controlled
   input reaches the sink) and a **PoC** — tested in the Docker sandbox
   (`VEXDS_SANDBOX=docker`) or a throwaway py3.11 venv. State whether the real
   `L.c.loc` executed (coverage proof), not just that the app ran.
3. A **per-verifier verdict table** (V_spec / V_stat / V_dyn) for each app, using
   the ACTUAL pipeline functions where possible (call `verify.v_spec`,
   `verify.v_stat`, `verify.v_dyn` directly on the app source + a built sandbox).
   Show exactly which oracle passes and which fails, with the detail strings.
4. **What to adapt** — concrete, prioritized: e.g. "V_spec needs a transitive
   mode that matches `M.wrapper` as `c.loc` via an alias map extracted from M's
   source" / "the sandbox builder must install the app's full requirements, not a
   single purl" / "add a `reach_via` field to the seed naming the intermediate
   wrapper". Distinguish *must-change-to-run-at-all* from *nice-to-have*.
5. A one-paragraph honest verdict: **is the current pipeline salvageable for the
   transitive case with modest changes, or does it need a different app-ingestion
   front-end?** Say which.

## Rules
- Do **NOT** modify pipeline code or existing seeds. This is analysis only.
- Do **NOT** fabricate a transitive chain — if the app really calls L directly,
  it does not qualify; keep looking.
- Use the Docker sandbox for any dynamic check (`VEXDS_SANDBOX=docker`); the base
  image is `vexds-harness:base-py3.11`.
- Scratchpad for throwaway files:
  `/tmp/claude-1000/-home-user-Documents-Vex-DS/<session>/scratchpad/`.
- Be rigorous: every claim (chain, reachability, verifier verdict) needs a shown
  command/output, not an assertion.
