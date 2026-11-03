# Scripts behind the numbers of 1-3 Nov 2026

Every number posted on #65, #92, #93, #94, #95, #98 and in `../seed-table-2026-11-03.md` came from one of
these. They are run records, not `vexds` commands: each was written for one measurement and is kept so
the measurement can be repeated. Paths are the ones on srv038 (`~/VEXDS-*` worktrees, `~/vexds-work`
for outputs, `/local/cshalby-vexds` for Docker work); change them to run elsewhere.

**Original or recreated.** The session's scratch folder was cleared on 3 Nov. Files marked *original*
are the files that ran; *recreated* ones were written out again from the session record, line for line
with what ran (only the header comment is new).

## Speed of verification (#93)

| Script | What it does | Produced | Run with |
|---|---|---|---|
| `prof_verify.py` (recreated) | Runs one stored attempt's verify in its per-CVE image with timers around V_spec, V_stat, V_dyn and V_dyn's waits | the finding behind #93: 20.5 of 23 s idle (a 10 s `Popen.wait` for a server that never exits, a 10 s `wait_for_port_free` that TIME_WAIT runs out); 23.2 s -> 5.2 s with the fix, same probe readings | `PYTHONPATH=src python3 prof_verify.py <seed> <attempt dir> <work dir> <image>` from the worktree under test |
| `parity.py` (original) | Copies of the post-rework build folders; replays every sample with `vexds replay`'s code, 8 at a time | #93's parity: 228 samples, 198 admitted, no verdict change against main (58b1539); 30 failures the same on both | `PYTHONPATH=<worktree>/src python3 parity.py <folder of dataset copies> 8` |
| `parity_jobs.py` (recreated) | The same, for the samples listed in `<folder>/jobs.json` | #93: the 30 failures re-run on main, same result; #94: terminal-controller 15/15, transmute-core 8/8, numexpr 12/12, owlmixin 3/3 admitted with the manifest fix | as above, with `jobs.json` |
| `benign_check.py` (original) | Re-verifies admitted affected programs of direct seeds **with** the benign run (`baseline=True`), which replay never takes | #93's correction: 35 programs, 0 verdict differences, median 55 s (main) -> 8.4 s, total 40.6 -> 11.8 min | `PYTHONPATH=<worktree>/src python3 benign_check.py <folder of dataset copies> <work dir> 6 [skip list]` |
| `main_compare.sh` (original) | Waits for the new-code `benign_check.py` run, removes the images, runs it on main | the main column of that comparison | `bash main_compare.sh` (monai and snorkel skipped: PyTorch downloads; to rerun later) |
| `slow_two.sh` (recreated) | Slow suite on fresh images for two branches in turn | #93 96a3fb0: 1588 passed; #94 34cdb21: 1586 passed | `bash slow_two.sh` |

## Image builds (#95, #88)

| Script | What it does | Produced | Run with |
|---|---|---|---|
| `pipcache_bench.sh` (recreated) | Harness base built twice after a one-line source change, with the cache (#95) and without (main), under its own tags | base: 162-170 s (main) -> 30 s (warm cache) | `bash pipcache_bench.sh` |
| `pipcache_bench2.sh` (recreated) | Per-CVE images on those bases, cache vs `--no-cache-dir` | langgraph-checkpoint 40-59 -> 11 s, numexpr 22 -> 5 s, Pillow 15-16 -> 2 s | `NUMEXPR=2.8.4 bash pipcache_bench2.sh` |
| `slow_twice.sh` (recreated) | `make test-slow` on fresh images twice: run 1 fills the cache, run 2 uses it | 7:49 then 6:19 (main 7:00-7:33); with #93 merged in as well, 4:28 | `bash slow_twice.sh` |

## Crawl (#65) and harvester reference (#92)

| Script | What it does | Produced | Run with |
|---|---|---|---|
| `attrib.py` (recreated) | Compares an old crawl with its rerun and says which fix moved each repo | pyjwt 171 -> 167: -13 virtualenv-only, +6 hashed pins, +3 failed lookups; bots: 0 candidates lost | `PYTHONPATH=src python3 attrib.py <old dir> <rerun dir> 2026-10-25` (from `../VEXDS-transitive`) |
| `refcmp.py` (recreated) | Harvests a CVE live and compares it field by field with a v2 seed | the choice of snorkel CVE-2026-31223 as the live reference (#92) | `PYTHONPATH=src python3 refcmp.py CVE-2026-31223 datasets/paper10-direct/spec/seeds/snorkel-cve-2026-31223` |

The crawl reruns themselves: `vexds crawl codefirst --library <pyjwt|fsspec|fsspec-services|pyarrow>
--out <dir> --on 2026-10-25` (pyarrow `--on 2026-10-22`) on `claude/transitive-discovery`, from the
10-25 cache (27 new GitHub calls). Outputs: `wiki/raw/2026-11-02-codefirst-rerun/`.

## Seed runs (batch 4, path-traversal batch)

| Script | What it does | Produced |
|---|---|---|
| `recipe-job-batch4.sh` (original) | `vexds seed recipe` for the 8 batch-4 seeds whose sink was set by hand | 2 verified (transmute-core, linuxfabrik-lib) |
| `recipe-job-batch4-reruns.sh` (original) | The 6 that failed, again on the taint-param branch, without the cache | 2 more verified (jw.util, langgraph-checkpoint 27794) |
| `build-batch4.sh` (original) | `vexds build` for the 4 verified seeds, one per lane, with the library source in the PoC prompt | linuxfabrik-lib 10 samples, transmute-core 8; jw.util rejected (the fixed version fires); langgraph-checkpoint 27794 failed |
| `recipe-job-path.sh` (original) | `vexds seed recipe` for 20 path-traversal seeds, 8 at a time | 10 verified; 9 with INPUT in the attacker's parameter |
| `build-path.sh` (original) | `vexds build` for those 9 in 5 lanes | copier 55214 (12 samples) and flask-reuploaded (9); the read-type ones blocked by the missing read witness (#98) |
| `sink_source.py` (original) | The library source around each sink, for the PoC prompt (`VEXDS_SINK_SOURCE_DIR`); looks the sink up with `recipe.qualified`, so `configuration.FromString`-style calls resolve | the source files the builds above used |

Code for the seed runs: `../VEXDS-runb4` (`claude/run-b4`, local) = `claude/taint-param` + #93 + #94 +
#95 + the two source-in-prompt EXPERIMENT commits (e7afe2b, 12b228a). Batch 4 ran it before #94/#95
were merged into it. The sinks were set by hand-briefed agents from the wheel source (no package code
run), recorded in each seed's `provenance`; `../promote.py` marks a seed execution-verified once its
recipe check passed.

## Not here

- `../seed_table.py`: the seed table (one folder up).
- `../extract.py`, `../promote.py`: the 10-29 tallies and the promotion step (unchanged).
