---
topic: V_stat with one engine (CodeQL) and one query for every seed
status: blocked   # awaiting human review: no code before Jawed's OK and a decision page
owner:
created: 2026-10-27
branch: claude/vstat-one-engine
issue: https://github.com/qcri/vex-ds/issues/78 (project 35, Sprint 6, Todo)
---

## Review gate (read first)

This work is **waiting for human review**. An agent picking it up may:
- run the unseen-seed check (next step 2) and report the result;
- edit the wiki pages and this file.

It may not touch `src/`. Code starts only when both of these hold:
1. Jawed (or the team on the issue) has approved the plan below;
2. a decision page `wiki/decisions/<date>-vstat-one-engine.md` records it.

Then set `status: in-progress` and claim the file.

### Plan agreed with Jawed (2026-10-27), to be reviewed

- **The query is a deterministic template in the pipeline**, versioned (`vstat-query v1`). No
  LLM is in the query that decides a label.
- Per seed the template fills four slots from fields the seed already has:
  - the sink, from `module` + `fq_call`: any argument, or the object the method is called on;
  - the seed's own package (a constructor carries the input into the object);
  - the Xi_cwe sanitizers as barriers (`resources/xi_cwe.yaml`);
  - the gate keyword (`_GATED_SINKS`).
- The rest is the same for every seed: the sources (`ThreatModelSource`) and a **step
  library** (decoders, input through a temp file).
- **The bank is the template's parts:** the template, the step library and `xi_cwe.yaml`. It is
  not a store of per-seed queries. Each sample records the template version and the generated
  query's hash.
- **An optional per-seed override file** is only for a seed the template cannot express, kept
  visible and reviewed.
- **Agents only on misses.** When an affected app gets 0 paths, an agent may propose a new
  *general* step. A person reviews it, it gets a test, and the template version goes up.
  Nothing is tuned for one sample.
- The template was written after looking at the 18 seeds it is scored on, so **198/198 is not
  independent evidence**. The unseen-seed check comes before any code.

## Goal

Jawed asked (2026-10-26) whether V_stat can use one engine for every seed instead of
Bandit, Semgrep or CodeQL picked per seed. The answer so far: yes, CodeQL with one generated
query. This file says what was found, how it was measured, and how to rerun it. The
proposal for the team is
[wiki/suggestions/vstat-one-engine.md](../wiki/suggestions/vstat-one-engine.md). Nothing in
`src/` has changed yet, and nothing should change until Jawed decides (AGENTS.md: no code
move without a decision page).

## Current state

### What V_stat does today (main at 4fdda0f)

| Seeds | Engine and query | Code |
|---|---|---|
| 10 direct paper seeds (`datasets/paper10-direct/spec/seeds/`) | Semgrep, sink-presence pattern | `src/vexds/verify/stat.py::_v_stat_semgrep` |
| 10 transitive paper seeds (`datasets/paper10/spec/seeds/`) | CodeQL, `boundary.ql`, generated per seed | `src/vexds/verify/boundary.py`, `stat.py::_v_stat_codeql` |
| direct seeds with `engine: codeql` (none in the paper set) | CodeQL, `VstatTaint.ql`; `apiNodeForDotted` handles `module.member` sinks only | `src/vexds/resources/rules/codeql/VstatTaint.ql` |
| 5 pyyaml fixtures, 4 of them CLI (`tests/fixtures/seeds/pyyaml_cli_*`) | Bandit, rule `B506` | `stat.py::v_stat` (bottom) |
| harvester output | `vstat` per CWE: Semgrep for CWE-78, CodeQL otherwise; `B000` placeholder for Bandit | `harvest/classify.py::CWE_PROFILE`, `harvest/emit_v2.py:183` |

Other places that branch on the engine:
- `spec/models.py:304-342` (`VStatSpec`) and `spec/v2.py:349`
- `verify/gate.py:101-137, 242`: the bigger container (6g memory, 4g tmpfs, +600 s) for CodeQL only
- `build/writer.py:57-73, 200-265`
- `relabel/direct.py:84-89, 308-320`: refuses a rater from the same engine family as the construction engine
- `store/migrate.py:145`

### Findings (all verified by running, details below)

1. **Presence engines do not check not_affected samples.** `stat.py::v_stat` forces
   `expect_alert = True` for VCNIEP, VCCA, IMAE and CNP unless the engine is CodeQL
   (`presence_only_justifications`). Measured: Semgrep alerts on every dead guard, constant
   argument and IMAE mutant. Its only correct not_affected verdicts are the retired VCNP
   swaps, where the call is gone.
2. **Today's CodeQL queries miss affected apps.** `boundary.ql` misses 5 of 10 direct and 2
   of 8 transitive seeds; `VstatTaint.ql` misses more. The causes:
   - **The sink has no argument.** `Prompter(template_text=body).render()` (ai-prompter) and
     `Prompt(body).text()` (banks): the input enters through the constructor, and the query
     only takes the sink call's arguments as sinks.
   - **The input goes through a file.** ply, monai and snorkel write the body to a `mkstemp`
     file (`os.write`, or `os.fdopen(fd,'wb').write`) and pass the path. This is why monai and
     snorkel have `v_stat.mode: advisory`.
3. **IMAE mutants keep a path under any CodeQL query.** CodeQL does not know our sanitizers
   (`shlex.quote` from `resources/xi_cwe.yaml`) unless they are declared as barriers.
4. **The transitive "whole closure" is never analysed.**
   `stat.py::_stage_transitive_source_root` symlinks the site-packages entries into the
   source root, and `codeql database create` does not follow them.
   - Checked in `vexds-cve:pyyaml_5_3_1_py3_11_v0-2-0`: `src.zip` held 2 files (`app.py`,
     `config_ingest/__init__.py`).
   - `cp -rL` of `yaml/` into the source root: 17 `yaml/` files extracted, in 4.6 s.
   - Since CodeQL 2.17.1 the extractor does not extract installed libraries on its own
     (github/codeql `python/extractor/buildtools/index.py`).
   - The detail string "whole-closure (app+M+L)" in `stat.py` is therefore wrong.
   - `boundary.ql` does not need the library (its sink is L's entry API, called from M), so
     today's verdicts are unaffected. The VCNP design "V_stat over app + installed library"
     (`wiki/concepts/mutation-vcnp.md`, 2026-10-14) does need it.
5. **CodeQL sources: `RemoteFlowSource` covers HTTP only.** `ThreatModelSource` (from
   `semmle.python.Concepts`) also covers `commandargs` (argparse, `sys.argv`), `environment`,
   `stdin` and `file`. Tested: all 5 channels found; a constant call and an `if False:` call
   are not. `codeql query run` has no `--threat-model` option (only `database analyze` does),
   so the query names the class itself.
6. **CodeQL's extractor prunes `if False:`**, so a dead-guarded sink has no path even for a
   presence-style API-graph query. A guard on a constant imported from another module would
   not be pruned (from the web research; not tested).

### The proposed query

`wiki/raw/vstat-one-engine-2026-10-26/unified.py::query(module, fq_call, sanitizers=...)`.
It is `boundary.py::build_boundary_query` plus:
- source `ThreatModelSource`;
- sink: any argument **or the receiver** of the seed call (`translate_sink`'s method arm
  gets `or k = m.getObject()`);
- step: an argument of any call into `API::moduleImport(top).getAMember*()` taints the call's
  result (a constructor taints the object);
- step (file-mediated): a `write`/`writelines` method call or `os.write` in the same function
  as a `tempfile.mkstemp` / `NamedTemporaryFile` call taints that call; the same for
  `open(p)`, where it taints `p`;
- `isBarrier`: calls to the seed's Xi_cwe sanitizers, two-part `module.member` entries only
  (`shlex.quote`, `yaml.safe_load`; class methods like `sqlite3.Cursor.execute` are skipped);
- kept from `boundary.py`: the base64/binascii decode steps and the
  `decode/encode/getvalue/getfirst/read` method steps.

Not yet in it: the gate keyword (`verify/spec.py::_GATED_SINKS`, e.g. ply's
`picklefile=`). Semgrep's pattern already requires it. ply's VCNP-swap mutants still came
out at 0 because the drop removes the tainted argument.

### Results (scored by `analyze_final.py`)

Corpus: the 09-28 build in the **main checkout's** `datasets/paper10-direct` and
`datasets/paper10` (git-ignored, not in worktrees). That is synth, the dead guard, the
constant argument and the retired VCNP swap, each with `rename_locals` and `alias_imports`
obfuscations. Added to it, from main's `mutate.py`: dead-guard and IMAE mutants for
terminal-controller and utcp-cli, and dead guards for the other seeds (baseline run only).

| | Semgrep | VstatTaint.ql | boundary.ql | proposed |
|---|---|---|---|---|
| direct affected | 27/27 | 11/27 | 14/27 | 29/29 |
| direct not_affected | 27/92 | 90/92 | 90/92 | 85/85 |
| transitive affected | 21/24 | 12/24 | 18/24 | 24/24 |
| transitive not_affected | 18/60 | 60/60 | 60/60 | 60/60 |

A cell counts samples where the verdict follows the label: affected means one or more
paths, not_affected means none. The columns have different totals because the baseline and
final runs regenerated different mutants.

Timing: database 3-4 s, query about 5 s, and about 50 s for the first compile in each
container (compile cache in `$HOME/.codeql`). Semgrep about 1.7 s.

### What was not tested

- The current forms that need a CVE image: CNP `uninstall_from_image`, VCNP
  `dummy_function`, and VCCA from the benign run's `sink_calls`. `apply_mutation` refuses
  them without `installed` or `sink_calls`. CNP and VCNP leave the app's call in place (the
  change is in the image), so with an app-only database V_stat must expect the path for them,
  as `gate.py` already does for VCNP (`vcnp_check`).
- `cannot_be_controlled_by_adversary` regenerated mutants (they need the benign run), and IMAE
  for CWE-94/502 (no Xi_cwe entry, so refused).
- Seeds the query was not written against. This is the main risk: the steps were added after
  looking at these 18 seeds.
- The 4 CLI fixtures end to end. The channels were tested on a hand-written app,
  `cli-sources/app.py`.

## How to rerun

The scripts are in `wiki/raw/vstat-one-engine-2026-10-26/` (README there). They hardcode
the session scratchpad and `/home/user/...` paths, so edit `S`, `R` and `W` first. The
pattern is:

```bash
R=/home/user/Documents/Vex-DS/vex-ds-v4          # main checkout (has the built datasets)
W=$R/.claude/worktrees/vstat-one-engine          # src/ to test
E=<dir with unified.py, uni_run.py>              # mounted on /exp
docker run --rm --user $(id -u):$(id -g) -e HOME=/tmp -e SAN=shlex.quote \
  -v $E:/exp -v $W/src:/w/src:ro -v $R/datasets:/data:ro \
  -e PATH=/opt/codeql:/usr/local/bin:/usr/bin:/bin --memory=5g \
  --entrypoint python vexds-harness:base-py3.11-v0-2-0 \
  /exp/uni_run.py /exp/out/x.jsonl paper10-direct terminal-controller-cve-2025-61492 \
  terminal_controller terminal_controller.execute_command
# dataset "-" and an absolute dir instead of the seed dir = run on a regen_dump.py output
```

- `uni_run.py` stages each `code/` dir, builds the database, runs `unified.query`, and counts
  rows with `codeql bqrs info`.
- `vstat_exp.py` needs `PYTHONPATH=/w/src` and `/opt/vexds-venv/bin/python` (it imports
  vexds).
- CodeQL is at `/opt/codeql/codeql` in the harness image, which is not on PATH by default.
- Five containers in parallel with `--memory=5g` was fine (the host had about 18 GB free).

## Next steps

1. **Jawed decides** whether to go ahead (questions at the end of the suggestion page,
   including CNP/VCNP: expect the path, or copy the patched library in and check that the
   path stops there).
2. **Check on cases the query has not seen** before touching code: the harvester's new seeds
   and the real-world cases (#63, #65). Report any miss as a query problem and do not tune it
   away silently.
3. If agreed, write a decision page, then:
   - `boundary.py` becomes the one builder (with the gate keyword);
   - `stat.py` gets one path; `presence_only_justifications` goes; CNP and VCNP expect the
     path;
   - `VstatTaint.ql`, `v_stat.engine`, `bandit_rule`/`rule` and the harvester's `vstat` go;
   - `gate.py`'s envelope applies to every seed;
   - the staging copies instead of symlinking, if the library is to be read;
   - the relabel disjointness guard is updated (Semgrep and OpenGrep become legal for every
     sample).
4. After the code change: `make test-slow` on fresh images (AGENTS.md), then a dataset
   rebuild for the paper numbers.

## Gotchas / do not repeat

- **Use the dataset's own seed specs, not main's.** The 09-28 apps match
  `$R/datasets/*/spec/seeds/` in the main checkout (branch `claude/real-app-discovery`), not
  the specs in this worktree. Main changed sinks since then: pyyaml direct is
  `yaml.full_load`, monai direct is `utils.pickle_operations`, and utcp is
  `CliCommunicationProtocol.call_tool`. The old specs also have one-part `fq_call` values,
  which main's `Seed` model rejects. The scripts prefix the module's last part (P8).
- The banks and ply **transitive** seeds have no samples (rejected in the 09-28 build).
- **Four pyjwt `alias_imports` samples are `under_investigation`.** The obfuscator wrote
  `from jwt_064f52 import PyJWKClient`, which cannot import. Leave them out of scoring.
- **Sample labels** are at `sample.json → vex.statements[0].status`.
- **Do not edit `unified.py` or `uni_run.py` while a batch is running.** Every container
  re-imports them when it starts.
- **CodeQL's database archive is `db/src.zip`.** List it to see what was actually extracted.
- **The web research** (CodeQL, Semgrep and OpenGrep, Bandit, Pysa, Joern, licences) is
  summarised in the suggestion page's "Alternatives considered" and "Open questions".

## Relevant wiki pages and files

- `wiki/suggestions/vstat-one-engine.md`: the proposal, with the results table and web
  sources
- `wiki/raw/vstat-one-engine-2026-10-26/`: scripts, `results/*.jsonl`, `results/*-summary.txt`
- `wiki/concepts/mutation-vcnp.md` (V_stat for VCNP), `wiki/suggestions/mutation-rules.md`
- `src/vexds/verify/{stat,boundary,gate,spec}.py`, `src/vexds/resources/xi_cwe.yaml`,
  `src/vexds/harvest/classify.py`, `src/vexds/relabel/direct.py`
