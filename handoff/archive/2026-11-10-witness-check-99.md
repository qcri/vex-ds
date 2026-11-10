---
topic: "#99 points 1 and 3: a not_affected witness names the check behind its rule, and transitive rules name the wrapper"
status: done
owner: claude (#113 session)
created: 2026-11-10
branch: claude/witness-check-99
---

## Goal
Before the freeze (Jawed, 2026-11-10), fix what lands in the witness of every rebuilt not_affected
sample. Point 2 of #99 (V_spec's VCCA input forms) is **after** the freeze: it loses VCCA samples but
admits nothing wrong.

**Point 1.** `_build_witness` (`src/vexds/build/writer.py`, ~line 126) takes a not_affected witness's
`tool`, `query` and `result` from V_stat, but its `struct.rule` states the property V_spec checks.
For mutations that keep the call, V_stat is expected to alert, so the sample says `"result": "alert"`
next to a rule saying the call is dead, constant or stubbed:
- VCNP on every engine (the app is unchanged);
- VCNIEP, VCCA and CNP where V_stat only checks presence (`presence_only_justifications` in
  `src/vexds/verify/stat.py`).

Fix: the witness names the check that establishes its `struct.rule`: V_spec, and for CNP also
V_dyn's `component_absent` probe. V_stat's outcome moves to `evidence` with the other roles. Test:
for every justification and engine, a not_affected witness never says `"result": "alert"`.

**Point 3.** Since #108 a transitive mutant rewrites the app's call to the wrapper M (`reach_via`),
and M is unchanged. V_spec matches the wrapper call as the location, but the witness states the
rule for `fq_call`:
```
app.py (VCNIEP):  if False:
                      result = parse_config(raw_body)      # config_ingest.parse_config -> yaml.load
witness.struct:   "every call to the vulnerability location is dominated by a statically-false predicate",
                  "location_calls_found": 1               # counts parse_config, not yaml.load
V_spec detail:    "expected every `yaml.load` call to sit under `if False:`; 1/1 satisfy"
```
Fix: with `reach_via`, the VCNIEP and VCCA rules name the wrapper call ("every call from the app to
the wrapper (`config_ingest.parse_config`), the only route to the vulnerability location, is ...");
`location_calls_found` says what it counts (a `via` field naming `reach_via`); V_spec's detail names
the wrapper. VCNP and CNP are unaffected. Test on a transitive VCNIEP and VCCA sample.

Full text of both points: issue #99 (body and Jawed's 11-09 comment).

## Current state
Done on claude/witness-check-99 (local until Jawed's OK; PR text in `.claude/pr-witness-99.md` of the worktree):
- b26aec0 point 1, b2de66e point 3, 6ca70e2 `via` across the container hop, ed159bd merge of main (dfe072f), fdd2e83 wiki.
- `make test-slow` fresh: 1887 passed at 6ca70e2; 1831 passed after the merge. pyyaml direct (SYNTH) and transitive (M as a dependency) fully admitted, witnesses as intended.
- Decisions: wiki/decisions/2026-11-10-witness-check.md and five entries in .claude/FREEZE-DECISIONS.md.
- Left: a transitive VCNP witness has no `via` (one line in gate.py, after #109); #99 point 2 after the freeze.

## Next steps
1. Read `build/writer.py` (`_build_witness`), the witness rules (`grep -rn "statically-false" src/`),
   `verify/spec.py`'s VCNIEP/VCCA details, `verify/stat.py` (`presence_only_justifications`), and the
   #97 decision page (`grep -l "#97" wiki/decisions/*`).
2. Point 1, then point 3, each its own commit with tests. Check whether the witness schema
   (`spec/models.py` `Witness`) or the RQ1 report reads `tool`/`result`; keep stored records readable.
3. Unit suite; then `make test-slow` on fresh images (Docker lock below).
4. One real check: rebuild the pyyaml transitive fixture (`tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml`,
   `vexds build`, staged) and one direct seed; show a VCNP and a transitive VCNIEP witness before/after
   in a wiki source page.
5. Wiki decision page, index, log. PR text in `.claude/pr-witness-99.md` of this worktree, saying it
   closes points 1 and 3 only (do not write "Closes #99": point 2 stays open).

## Rules for this work (Jawed, 2026-11-10)
- Unclear point or decision: take the recommended option and append it to
  `/home/user/Documents/Vex-DS/vex-ds-v4/.claude/FREEZE-DECISIONS.md` (format at its top).
- Nothing goes out without Jawed's OK: no push, PR, GitHub comment or merge. Commit locally, and add
  the push/PR to the "Waiting to go out" list in that file.
- Docker: every Docker use runs under `flock /run/user/1000/vexds-docker.lock <command>`, starting
  with `docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '[-_]v0-2-0$' | xargs -r docker rmi`
  (keep `vexds-harness:pysa-check-py3.11`).
- LLM credentials: `set -a; . /home/user/Documents/Vex-DS/.wt-m-dependency/.env; set +a`; never print
  or copy it. Outputs outside the repo, e.g. `~/Documents/Vex-DS/freeze-test/witness-99/`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Coordinator: session vex-ds-v4-43 (SendMessage when done or blocked).

## Gotchas
- **#109** (claude/realapp-mutants, session vex-ds-v4-f5) also changes `verify/gate.py`,
  `build/mutate.py` and possibly `build/writer.py` and the VCCA/VCNIEP rules for real apps. Agree with
  vex-ds-v4-f5 (through vex-ds-v4-43) before editing a file it has touched; keep your writer change
  small and self-contained.
- `#98` (claude/file-read-witness) touches `verify/dyn.py` and `verify/probes/`.
