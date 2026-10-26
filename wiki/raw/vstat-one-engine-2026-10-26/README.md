# V_stat one-engine experiment (2026-10-26)

Run in `vexds-harness:base-py3.11-v0-2-0` (CodeQL 2.25.6, Semgrep 1.161.0) with the worktree's
`src/` at 4fdda0f mounted on `/w/src` and the 09-28 `datasets/` on `/data`. Paths inside the
scripts point to the session scratchpad they ran from.

- `vstat_exp.py` (driven by `run_all.sh`): baseline. For every sample: Semgrep presence,
  `VstatTaint.ql` and `boundary.ql`. With `--regen`, it also builds main's mutants of the
  affected app. Output is `results/direct-*.jsonl` and `results/trans-*.jsonl`, summarised
  by `analyze.py` in `results/baseline-summary.txt`.
- `unified.py`: the proposed query builder. `uni_run.py` runs it over a seed's samples;
  `final_jobs.txt` lists the runs, with the Xi_cwe sanitizers per seed. Output is
  `results/final-*.jsonl`, summarised by `analyze_final.py` in `results/final-summary.txt`.
- `regen_dump.py`: writes main's IMAE and dead-guard mutants for terminal-controller and
  utcp-cli.
- `cli-sources/`: five CLI input channels (argparse, sys.argv, env, stdin, file), plus a
  constant call and an `if False:` call, with the `ThreatModelSource` query. Lines 6, 9, 12,
  15 and 19 are found; 22 and 26 are not.
- The banks and ply transitive seeds have no samples, because both were rejected in the
  09-28 build.
