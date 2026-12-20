# Brief: why did the LLM-generated apps and PoCs fail? (shared by all 5 agents)

## Context (read once)

VEX-DS builds labelled samples from a CVE "seed". SYNTH asks an LLM (claude-opus-4-6) for a small app that uses
the vulnerable library (`code/app.py`) and a PoC client (`poc.py`) that exploits it through the app. V then checks
the pair in a `--network none` container:
- **V_spec**: the app calls the seed's vulnerable function (`v_spec` evidence).
- **V_dyn**: probes. The *witness* probe must fire: `fs_region` = a file appears under `/tmp/vexds_watch`
  (file-write witness), `ssrf_canary` = a request reaches the canary, `file_read` = a canary file is read.
  `library_reach` = the effect came through the seed's library function. `poc_client` = the PoC did NOT
  cause the effect itself (it is rejected when the PoC wrote the file / made the request on its own).
- **Fixed run**: the same PoC plus a harmless input on the fixed release; the effect must not fire there.
After a rejection SYNTH retries (max 15 attempts per seed copy), with feedback text to the LLM.

This is the harvest-scale test: seeds were made by the harvester and built **unreviewed**. Of 55 accepted CVEs,
39 were built and only 2 gave samples (fpdf2, gitpython). 747 SYNTH attempts were rejected. You investigate one
group of them. The goal is a report of **failure patterns**, with evidence, so we know what to fix: the
harvester/seed, the SYNTH prompt or feedback, or a V check.

## Where things are (all read-only for you)

- Run folder: `/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/` (`D` below)
- Your manifest: `D/poc-investigation-2026-12-15/manifests/<group>.jsonl`, one rejected attempt per line:
  `build, copy, cve, cwe, attempt, dir, cause, vdyn_detail` (detail truncated).
- Each attempt dir: `poc.py`, `code/app.py` (sometimes `deps`), `verdict.json` (full V evidence, all probes),
  `rejection.json` (cause).
- Per seed copy: `D/<build>/<copy>/metrics.json` → `synth.attempts[i].feedback` (what the LLM was told before
  the next try), `blame`, `baseline`, `error`.
- The seed: `D/<build>-seeds/<copy>/seed.yaml` (+ `synth.yaml`, `verification.yaml`, `mutation.yaml`).
  `<build>` is `build20` or `build50only`. The `v_dyn.witness` field is the effect kind V watches for.
  Fields marked "[harvest-scale test, option A: NOT reviewed]" came from the harvester's LLM, unchecked.
- Framework code that ran: `/home/user/Documents/Vex-DS/vex-ds-v4/.claude/worktrees/hs-build/src/vexds/`.
  Useful: `build/prompt.py` (SYNTH prompt; effect text ~l.452), `build/feedback.py` (retry feedback),
  `verify/probes/fs.py`, `verify/probes/net.py`, `verify/probes/registry.py` (`effect_for`), `verify/dyn.py`
  (audit hook, poc_client guard), `resources/probes.yaml`, `harvest/facts.py:125` (witness rule: CWE-918 →
  ssrf_canary, everything else → filesystem).
- The real CVE: the seed has the advisory/fix links. You may read the advisory and the fix commit
  (`gh api`, or WebFetch on github.com / osv.dev), and you may `pip download --no-deps <pkg>==<ver>` into
  your own scratch dir `D/poc-investigation-2026-12-15/scratch/<group>/` to read the library source. Nothing else.

## Rules

- Read-only on everything except your own output file and your scratch dir. No Docker, no `vexds` runs, no git
  commands that change anything, no edits in the repo or the run folder. Do not read any `.env` file.
- A build (step 100) is running in `D/build100only/`; do not look there.
- **Context budget.** Do not read every attempt in full. Per seed copy: read the seed, the feedback chain in
  `metrics.json`, then the first and the last attempt in full; open more only when they differ. Use
  `diff`, `grep` and short python one-liners across attempts to count things (e.g. which paths the PoCs target,
  whether `/tmp/vexds_watch` appears, which function the app calls) instead of reading files one by one.
  Aim for about 40 attempts read in full at most.
- Write findings to your output file **as you go** (per CVE), so nothing is lost if you run out of context.
- Claims need evidence: cite `file:line` or a quoted line from the attempt/seed/verdict. Say "unverified" when
  you infer. Count, don't estimate, where a count is cheap.

## Pattern labels (use these; add a new one only if none fits, and say so)

| Label | Meaning |
|---|---|
| `SEED_WITNESS_WRONG` | The witness does not match the CVE's real effect (e.g. a read-only path traversal judged by file-write). |
| `SEED_FUNCTION_WRONG` | The seed's vulnerable / reach function, or its arguments, are not where the CVE is. |
| `SEED_VERSION_WRONG` | Affected or fixed version wrong (the effect fires on the fix, or the bug is absent in the affected version). |
| `APP_NOT_VULNERABLE` | The app does not expose the bug: wrong config, sanitising wrapper, input not passed through, feature off. |
| `POC_PAYLOAD_WRONG` | The PoC reaches the app but its payload cannot trigger the CVE (wrong syntax, wrong field, wrong encoding). |
| `POC_TARGET_WRONG` | The exploit works but the effect lands outside what V watches (e.g. writes to /tmp/x, not /tmp/vexds_watch). |
| `POC_DOES_EFFECT` | The PoC itself writes the file / makes the request (poc_client). |
| `ENV_LIMIT` | The container blocks it: no network, missing binary or service, Python version, timing. |
| `FEEDBACK_UNHELPFUL` | Retries repeat the same mistake; the feedback text does not say what to change. |
| `CHECK_TOO_STRICT` | The exploit really works, but a V check rejects it (a false negative in V). **Flag these clearly.** |
| `OTHER` | Explain. |

An attempt can have more than one label; give the root cause first.

## Output: `D/poc-investigation-2026-12-15/out/<group>.md`

1. **Summary** (5-8 lines): the main patterns with counts (attempts and seed copies).
2. **Pattern table**: label · attempts · copies · CVEs · one-line description · best example (attempt dir).
3. **Per CVE** (short): CWE, the real CVE in one line, seed witness and function, what the PoCs tried, why
   they failed, labels, confidence (high/medium/low), evidence.
4. **CHECK_TOO_STRICT cases** (or "none found"), with the full argument.
5. **Fix proposals**, each tagged with where: `harvester/seed`, `SYNTH prompt`, `SYNTH feedback`, `V check`,
   `image/env`. Say how many attempts or CVEs each would have saved (estimate, marked as such).
6. **What you did not check**, and open questions.

Your final message back (to the coordinating session) is ≤ 250 words: the top patterns with counts, any
CHECK_TOO_STRICT case, and the path of your output file.
