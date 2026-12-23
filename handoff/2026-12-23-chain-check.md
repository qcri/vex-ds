---
topic: chain-check, V_stat for the library (entry point -> root cause -> sink), with CodeQL and Pysa
status: in-progress
owner: Cathrine (claude)
created: 2026-12-23
branch: claude/chain-check
---

## Goal

A static check, per seed, that the affected release's own code connects the chain:

1. **entry point -> root cause**: the seed's `fq_call` reaches a `vulnerable_functions` def;
2. **root cause -> sink**: a root-cause def reaches the sink. The sink is the frame sink-find found
   (`--sink-from`), `harmful_calls`, or `--sink path.py:Qual.name` / `--sink pickle.load`.

When a hop is found, it prints the path. When it isn't, it logs what it saw, so the gap can be
fixed instead of guessed at. It gates nothing yet.

Cathrine decided on 12-23 that it runs CodeQL and Pysa, like the app-level V_stat (#78).

## Current state

The branch is `claude/chain-check`, on top of `claude/sink-effects` (#191). It is not in #191 yet.
Over #191's head 4b0b892f it adds:

| commit | what |
|---|---|
| 829ed2ad | sink-effects: returned harm and the network (loopback canary, sent bytes) |
| d72f78e0 | `vexds seed chain-check`, ast engine only |
| 76273425 | sink-effects: opt-in fix mode (`VEXDS_RELEASE`; curl_cffi) |
| 0ccc672f | sink-effects: a canary request made with no package frame is not an effect (justhtml) |
| 6f5b3a6f | chain-check: CodeQL and Pysa beside the ast graph |

**How it decides.** Three engines check each hop:

- **ast**: chain-check's own call graph. Same graph as `entry-points`, walked forward.
- **CodeQL**: `resources/rules/chaincheck/CallEdges.ql` exports the call graph CodeQL resolves
  (`resolveCall`, `resolveClassCall`, outside calls by import name). It is walked the same way.
- **Pysa**: taint. Rule 6001 checks that the entry point's arguments reach a root-cause argument.
  Rule 6002 checks that a root-cause argument reaches the sink. So Pysa claims a *data* path,
  where the other two claim a *call* path.

A hop is found when any engine finds it, the #78 rule for "a path is expected". Each engine's
verdict is recorded, with `agree`. An engine with no verdict (missing, failed, timed out, or a
query that matched no callable) never counts as "not found". The not-found log is the ast
graph's:

- targets missing from the release, with look-alikes, and root causes located by name only;
- defs reached, and the closest ones to the target;
- unresolved calls by kind (callback / dynamic / ambiguous / self_unknown);
- edges past the cost limit;
- for hop 1, the other entries that do reach the root cause.

**Verified.** Unit suite at 6f5b3a6f: 3235 passed, 4 skipped. A slow test with the real tools also
passes: CodeQL resolves `entry -> run -> root` through a callback, which the ast graph only gets
as a weak `ref` guess, and Pysa finds the data flow.

**Results, ast engine only** (from d72f78e0):

- 105 eligible seeds:
  - hop 1 found for 71 (20 only through guessed edges);
  - 9 skipped (`fq_call` not in the release);
  - 25 not found, and for 22 of those, other entries do reach the root cause.
- 20 pilot seeds, with the 12-23 sink-find sinks: chain 9, hop 1 only 7, hop 2 only 2, none 2.
  - 15 seeds had a sink, and 11 of them have a hop-2 path.
  - The 4 misses: justhtml (its sink was the false positive fixed in 0ccc672f); jinja2 (the
    doubtful sink); nltk (through C pickle's `find_class`); pydash (through a callback).

**Results, three engines.** Run on 4 seeds; 2 are done:

- flask-reuploaded: chain. The entry point is the root cause and the sink is inside it.
  Pysa's "no" on hop 1 in that run was an artifact, fixed in 6f5b3a6f: an entry point that is a
  root-cause def now counts as found for every engine.
- jinja2: no path from any engine, on either hop.
- nltk and pydash are still running.

## Next steps

1. Finish the 4-seed run, then the 20 pilot seeds, then all 105, with all three engines.
   Compare engine by engine, especially the 25 hop-1 misses and the 4 hop-2 misses.
2. sink-find labels `os.remove`/`unlink` as `filesystem`. Map them to `file_delete` to match
   V_dyn (#190 reply).
3. Fold the branch into `claude/sink-effects` (#191), after Cathrine's OK.
4. A decision page in `wiki/decisions/` for the engine rule (any engine finds -> found).

## Gotchas / do not repeat

- **pyre 0.9.25 needs glibc >= 2.34.** Ubuntu 20.04 hosts have 2.31, so `pyre.bin` exits 1
  with no message. `VEXDS_PYRE_WRAP` names a wrapper that runs pyre in a newer userland, with
  the work folder at `/work` (the folder comes in `WORK`). Here that is a Debian bookworm rootfs
  from the official `python:3.11-slim` image, entered with `unshare -rm` + `chroot`, no Docker.
  Inside the harness image, plain `pyre` works.
- **CodeQL is slow on big releases.** nltk is about 6,800 defs, and the call-resolution stage runs
  on about one core whatever `--threads` says, using about 7.5 GB. Set `VEXDS_CHAINCHECK_CACHE`
  so each release's database and edges are built once.
- **Pysa and CodeQL answer different questions.** Pysa claims a data path, CodeQL and ast a call
  path. Read a Pysa "no" next to a CodeQL "yes" with that in mind; it is not automatically a
  disagreement about reachability.
- The ast graph's `ref` / `name` / `registry` edges are guesses, shown as `weak`. A hop that
  CodeQL or Pysa also finds is no longer weak.

## Relevant wiki pages and files

- `src/vexds/harvest/chaincheck.py`, `src/vexds/harvest/chaincheck_engines.py`
- `src/vexds/resources/rules/chaincheck/` (`CallEdges.ql`, `chain_taint.config`)
- `tests/unit/test_harvest_chaincheck.py`
- `wiki/decisions/2026-11-04-vstat-codeql-pysa.md` (the app-level rule this follows)
- #190 (seed format; Cathrine's reply covers what chain-check and sink-find need from it), #191
