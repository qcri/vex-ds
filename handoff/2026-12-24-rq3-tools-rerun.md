---
topic: rerun the VEX tools for RQ3, all of them or one at a time, on Jawed's or Catherine's side
status: open
owner: Jawed; Catherine takes a setup by putting a name in the table below
created: 2026-12-24
branch: vex-ds-v4-hs/catherine-handoffs (docs only; each setup names its own code)
---

## Goal

Run the RQ3 tools again on the final dataset. Jawed runs what fits on his machine, and Catherine can take one setup or
several. A setup is one row of the table; each row can run without the others.

**Do not start a full run yet.** The dataset is not fixed: it waits for #189, and for the decision on the 50 new
seeds (Q4 in `2026-12-24-jawed-catherine-split.md`). What can be done now: build the images, start the model server, and
smoke-test one sample on the 11-25 dataset.

## Setups

Times are from Jawed's machine (two 24 GB GPUs) on the 11-25 dataset: 162 canonical samples and 256 obfuscated ones ("twins").
OWASP skips CNP and VCNP, which leaves 261 of them.

| # | Tool and version | Entry (`--generator`) | Model | Code | Time measured | Who |
|---|---|---|---|---|---|---|
| T1 | NAT, as released | `nat3-cisa-gemma4-26b-a4b` | Gemma 4 | `main` | about 11 h for T1 and T2 side by side, all samples | |
| T2 | NAT, with our fixes | `nat3-cisa-gemma4-26b-a4b-pretriage3` | Gemma 4 | `main` | see T1 | |
| T3 | OWASP SBOM-VEX, as shipped | `owasp-sbomvex-gemma4-26b-a4b` | Gemma 4 | `vex-ds-v4-6d/owasp-run` | about 3 h for T3 and the older P1-P5 patch side by side | |
| T4 | OWASP SBOM-VEX, fixes P1-P6 | `owasp-sbomvex-gemma4-26b-a4b-patched-p6` | Gemma 4 | `vex-ds-v4-3f/owasp-qwen4` (not pushed) | 1 h 10 | |
| T5 | NAT, released and fixed, web fetch off | `nat3-cisa-qwen4-35b-a3b-nofetch`, `...-nofetch-pretriage3` | Qwen4 | `vex-ds-v4-3f/model-compare-qwen4` (not pushed) | 17 to 18 h each for the canonical samples, plus retries; about 33 h for the twins of the fixed one | |
| T6 | OWASP, as shipped and P1-P6 | `owasp-sbomvex-qwen4-35b-a3b`, `...-patched-p6` | Qwen4 | `vex-ds-v4-3f/owasp-qwen4` (not pushed) | about 4 h 30 as shipped, 2 h 25 for P1-P6 | |
| T7 | NAT with our fixes and Tavily web search | `nat3-cisa-gemma4-26b-a4b-tavily-pretriage3` | Gemma 4 | `vex-ds-v4-3f/nat3-tavily` (not pushed) | about 5 h, canonical only, about 1,300 Tavily credits | |

T1 to T3 can be taken today: their code is on GitHub. T4 to T7 need Jawed to push their branches first.

**Suggested split, if it has to be shared:** Catherine takes OWASP (T3, T4), which she already ran on Panther, and Jawed keeps NAT. If
more is needed, T1 and T2 go together, since they are compared with each other. The two models do not fit on Jawed's GPUs
at the same time, so giving away all the Gemma setups or all the Qwen4 setups saves the most time.

## Rules that keep the numbers comparable

1. **Same dataset for everyone.** Jawed shares one archive and its sha256 under Messages in the split handoff. Check it before running.
2. **A setup runs on one machine from start to end.** Do not split its samples between two servers.
3. **Work on a copy** of the dataset, one per setup. The tools write their answers into the copy's `vexds.db`.
4. **Change nothing in the entry:** model revision, server version, caps and tool commit are part of its name in the
   results. If something has to change, make a new entry and say so.
5. **A run resumes by itself.** Run the same command again: scored samples are skipped, failed ones are retried.
6. **Two NAT runs at the same time need different `--run-tag` values,** or their containers clash.

## How to run

### 0. Common

```bash
git fetch && git worktree add ../rq3-<setup> <commit of that setup's branch>
cp -a <dataset> <copy>          # one copy per setup
```

Start from a checkout with nothing uncommitted, and write its commit in the run notes.

### 1. Gemma server (T1 to T4, T7)

The full `docker run` command is in `src/vexds/evaluate/generators/nat3/README.md` on `main`. It starts vLLM 0.33.0 with
`RedHatAI/gemma-4-26B-A4B-it-FP8-dynamic@ed35d7ab` as the container `vexds-vllm`, on the Docker network `vexds-llm`. On one
H200, use `--tensor-parallel-size 1`, as in the 11-25 runs on Panther, and note it with the results. Check it with:

```bash
curl -s http://127.0.0.1:8090/v1/models      # must list gemma-4-26b-a4b-it
```

### 2. NAT (T1, T2)

Build the two images as in the same README, section "Setup". NAT needs Docker on the machine that runs it, because it builds one
image per sample. Panther has no Docker, so there it would need a Docker machine that can reach the model server; nobody
has tried that yet.

```bash
G=nat3-cisa-gemma4-26b-a4b                   # T2: nat3-cisa-gemma4-26b-a4b-pretriage3
vexds nat3 run --generator $G --run-tag <tag> --samples canonical --dataset <copy> --dry-run
vexds nat3 run --generator $G --run-tag <tag> --samples canonical --dataset <copy> --limit 1   # smoke test
vexds nat3 run --generator $G --run-tag <tag> --samples canonical --dataset <copy>
vexds nat3 run --generator $G --run-tag <tag>-obf --samples twins --dataset <copy>
```

### 3. OWASP (T3, T4)

The images are described in `src/vexds/evaluate/generators/README.md` on the setup's branch. Without Docker, use the native mode of
`claude/owasp-gemma`, as on 11-25.

```bash
vexds tools run --generator owasp-sbomvex-gemma4-26b-a4b --run-tag <tag> --samples all \
    --skip-form 'cnp_*' --skip-form 'vcnp_*' --dataset <copy>
```

T4 is the same command with its own entry and its own image (`vexds-owasp-sbomvex:983933e6dbd1-p1p6`).

### 4. Qwen4 and Tavily (T5 to T7)

These need more than a branch: T5 and T6 use a llama.cpp server and a small proxy that turns thinking off, T7 a search
proxy and Tavily keys. Jawed will add the steps here if one of them is handed over. Keys are never written in the repo.

## What to send back, per setup

In a draft release, with its link under Messages in the split handoff:

- the copy's `vexds.db`, and the run folders (`nat3_runs/`, or the ones the OWASP tool wrote);
- run notes: commit, entry, run tag, image ids, model server and GPU, start and end times, and the samples that still fail.

The paper's numbers are then made in one place with `vexds report rq2`, `rq3`, `nat-failures` and `owasp-failures`.

## Checks before the full runs

- [ ] Dataset fixed and shared with its sha256 (Jawed)
- [ ] Branches of T4 to T7 pushed, if one of them is handed over (Jawed)
- [ ] **The tools read a dataset built with #189.** Not tested. The code of T3 to T7 is older than `main` and than #189,
      which changes what a sample's stored verdict looks like. Smoke-test one sample per setup on a #189 dataset first
- [ ] Which setups the paper needs, and whether each one needs the twins and a second run (Jawed, with Mohannad)

## Relevant wiki pages and files

- `wiki/decisions/2026-11-11-nat-redesign.md`, `wiki/decisions/2026-11-19-nat3-cisa-pr218-and-run-command.md` (on `main`)
- `configs/nat/pretriage3/README.md` (on `main`): the six NAT fixes
- `handoff/2026-11-25-owasp-nat-comparison.md` (branch `claude/owasp-fallback-score`), issue #155
- Issue #163: coverage and run-to-run variation
