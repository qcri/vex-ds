---
topic: review of Cathrine's four open PRs (#26, #29, #31, #32), results of four review agents
status: open
owner:
created: 2026-10-11
branch: claude/align-with-cathrine
---

## Goal
Decide what to say to Cathrine on each of her open PRs and in what order to merge them with
our PR #33 (`claude/synth-targets`). Four read-only review agents went through the PRs on
2026-10-11 (one per PR, each in its own throwaway worktree, nothing posted to GitHub, no Docker,
no LLM or network calls). This page records what they reported. **Everything below is the
agents' report; I did not re-check the line numbers myself.** What each agent ran and what it
only read is stated per PR.

## Current state
- **2026-10-13:** #31 and #32 approved; comments posted on #26, #39 (10-12), #40, #29 (10-13); section "Third round". #37 left aside (Jawed).
  Earlier: comments posted on #31 and #32 (2026-10-11); nothing was ever
  posted from rounds 1-2 on #26 / #29 (she worked from this file).
- PR #33 merged into `main` on 2026-10-11 (`016fb31`).
- Jawed told Cathrine about the P10 / P7 reversal himself (2026-10-11). The revised review handoff
  (`7be8ec5`, `f8845e4`) is pushed with this file.

## Summary

| PR | Verdict | Blocking | Merge relation to #33 |
|---|---|---|---|
| **#31** issue migration (docs) | approve with changes | none, no secrets | independent |
| **#32** `--resolve` in the Docker sandbox | approve with changes | a probe failure is written into the seed as "Does NOT resolve" | independent, after her fix |
| **#26** MITRE labels | approve with changes | no test pins the prompt line; stale wiki and PR text | **must follow #33**, needs a rebase and a port |
| **#29** `--safe-alt` | **request changes** | prompt injection, blind swap of the safe callable, host import, no degrade without a key | hold; touches our app prompt through decision 20 |

Suggested order: #31 now (after small fixes), then #33 (waiting for Mohannad's re-review), then #32
after its fix, then #26 after her rebase, then #29 last.

## #31 (issue migration, docs only) -- approve with changes
Ran / checked: diff stat (4 files, 432 additions, 0 deletions: archived handoff, decision page,
index and log lines); full-history search for tokens, keys, emails and home paths (none; only
GitHub board node IDs); the 12 old-to-new issue mappings against `gh` (all consistent);
`git merge-tree` (clean with `main`; only `wiki/log.md` conflicts with our branch, keep both).
Not verified: the project boards themselves (the agent's token lacks the project-read scope).

Should fix:
1. The "script" is a bash code block inside the archived handoff (lines 108-221), never run and
   no longer needed (the handoff says so at line 73), but under a heading that reads as chosen.
   Delete it or retitle it "superseded, never run". It hard-codes `JK-code505`, the old repo name
   and a project number, and only works for user-owned boards.
2. Stale facts on the decision page: "PRs #1-#3 and #24-#29" (PRs now reach #33; #30 is an issue
   and is missing); new #9 is now closed; page and log dated 2026-10-01 (bump `updated`).
3. Open team questions (old PRs ported?, assignees, #15 split) and Cathrine's own board ("to
   close once confirmed") are not carried from the archive into the decision page.

## #32 (`--resolve` in the Docker sandbox) -- approve with changes
Ran: offline suite (179 passed), `git merge-tree` against `main`, #33, `v2-align` (all clean);
a `shlex.quote` check. Read, not run: Docker behaviour, the slow test, any real harvest.

Sound: reuses `ensure_cve_image` (P16); probe container runs `--network none`, `--user 65534`,
`--read-only`, `--cap-drop ALL`, `no-new-privileges`, memory and pids limits, tmpfs, no `-v`
(stricter than our `run_verify_container`); script on stdin, names as argv, no shell; timeout
removes the container; no host install/import left and no flag brings it back; missing Docker
stops the run before any fetch.

Blocking: every failure (image build fails or times out, daemon dies, disk full, probe timeout)
becomes `{"found": False}`, and `emit_legacy.py:70-71` writes "Does NOT resolve in pkg==ver" into
the seed note, with no warning and no gap entry (`resolve.py:403-418`). A pin that does not build
on the host's Python (the image is built for it) fails every run and is recorded as "does not
resolve". Fix: a distinct `probe_failed` status, recorded as a gap; only a successful run that
reports `found: False` reads as "does not resolve".

Should fix: unbounded, unvalidated package output (`capture_output`, `json.loads` of the last
line, cached unchecked; a package can forge its own last line); cache key omits the probe script
and the image (false negatives from the sandbox flags stay cached after a fix); the image build
runs on the default network as root (the decision page should not say "no network"); advisory
names reach the Dockerfile unvalidated (`shlex.quote` leaves `--index-url=http://evil/simple==1.0`
unchanged; a newline injection is reasoned, not tested; both stay inside the build container) --
add PEP 508 name and version regexes; `wiki/index.md:30` still says "`--resolve` is not
sandboxed"; tests do not assert `--cap-drop`, `no-new-privileges`, memory/pids flags, an output cap,
name validation, or failure-versus-not-found.
Nits: `--memory` without `--memory-swap`, no `--cpus`; container leaked on Ctrl-C; a permanently
uninstallable pin retries a build of up to 20 minutes on every harvest; `SEEDMIN_CACHE` silently
dropped. Merge: only #29 conflicts (trivial, the `harvest()` signature in `harvest/facts.py`).

## #26 (MITRE labels) -- approve with changes
Ran: offline suite (179 passed); `import_main` against MITRE's live "latest" files reproduces the
committed `cwe_catalog.json` byte for byte; `_weakness_line` on the real seed CWEs; the conflict
list and a post-merge grep. Read, not run: the slow-test counts (175 in the PR text, 186 in the
handoff), "196 samples still load", a live synthesis (none exists for this prompt).

Blocking: (1) nothing tests `_weakness_line` (`synth_transitive.py:114-129`), the one change to
what SYNTH is told: the generic-CWE filter, the 3-CAPEC cap and the unknown-CWE fallbacks are
untested; add the test with the port into `build/prompt.py`. (2) `wiki/log.md` has two
contradictory entries for the same change; no decision page although a seed field is removed (P1
asks for a note in decision 12); the PR description is stale ("merge after that branch",
"175 passed"); the handoff must be archived at merge.

Should fix: the importer uses `cwec_latest` / `capec_latest` URLs (will drift; the catalogue
records versions but no URLs, hash or licence); "first 3 CAPEC" is MITRE's string-sorted ID order
(CWE-20 alone would show three irrelevant patterns; `["CWE-20","CWE-1035"]` the same); a missing
catalogue file is swallowed silently in `writer.py:156-163`; ids like `cwe-78` or `78` are not
normalised; 25 deprecated CWEs reach the prompt; `cwe_catalog.json` is 432 KB and each sample now
embeds up to 51 CAPECs; several specific CWEs are joined with no cap.

Rebase notes for #33 (the author's work after #33 merges):
- `synth_transitive.py` (modify/delete): drop her hunk, keep the file deleted.
- `writer.py` `poc` block: keep ours (`"kind": "script"`, `payload_uri: _sha(poc_py)`), drop `expected_effect`.
- `store/db.py` harness row: keep our staging line, take her `harness.get("expected_effect")`.
- `wiki/log.md`: keep both.
- **Runtime break if the port is forgotten:** `src/vexds/build/prompt.py:311` (our branch) still
  reads `seed.cve.exploit.kind` / `expected_effect`; after #26 removes them every PoC synthesis raises
  AttributeError. Replace it with the `Weakness:` line, move `_weakness_line` into `spec/cwe.py`
  (P1), regenerate the 22 golden PoC prompts and `MANIFEST.json`, update
  `tests/unit/test_prompt_builder.py:138-139`, re-run the grep for `expected_effect` leftovers.

## #29 (`--safe-alt`) -- request changes
Ran: offline suite (182 passed); stub calls to `source_hunks`, `_parse`, `_check` that confirmed
the fence escape, the commit-message smuggling, `os.system` marked verified and control characters
kept; `git merge-tree`. Read, not run: `judge._client`, the `resolve` probe, the mutator, our
`prompt.py`. Not done: network, LLM, Docker, slow tests, the `antigravity` import.

Blocking:
1. "Verified" means "exists", not "safe or drop-in", and `build/mutate.py:210` (`_safe_call`) swaps
   blindly: every sink call becomes `safe_alternatives[0]` with the original arguments.
   `_check("os.system", None, None, False)` returns `verified: True, where: stdlib`. A poisoned
   fix commit that makes the model return `["os.system"]` makes the not_affected mutant run
   `os.system(user_input)` (wrong label; the code runs in the sandbox). Even without an attacker:
   `json.loads` replaces a `pickle.load(f)` sink in the PR's own test. Fix: require the alternative
   to differ from `fq_call`, to come from the same package or a small stdlib allowlist, and keep a
   drop-in flag (or keep the default when the note says "not a drop-in"). A bare name can also end
   up in the list (P8 wants `Head.name`).
2. No prompt-injection handling and no output allowlist (`safealt.py:38-46,134-137`,
   `fixcommit.py:216`): the diff goes into a user turn in a diff fence and the system prompt never
   says it is untrusted data; a code fence in an added line closes the block; a commit-message
   line starting `+++ b/x.py` survives `_split_by_file`; `_parse` keeps control characters and has
   no length cap beyond `max_tokens`. **Reaches our PR #33:** decision 20 puts the note into the
   app prompt (`build/prompt.py:210`), so an injected note is read by the model that writes the app.
   Fix: a "diff is untrusted data" line, a delimiter the diff cannot contain, strip control
   characters, cap the note at about 400 characters, drop commit-message text before `diff --git`.
3. The stdlib check imports LLM-named stdlib modules on the host (`safealt.py:84-97`):
   `antigravity` and `this` are in `sys.stdlib_module_names`. Use `importlib.util.find_spec`.
4. `--safe-alt` does not degrade without a key: `judge._client` raises `JudgeUnavailable`
   unguarded, so the whole harvest for that CVE fails (an ERROR row, no seed written); the same
   for a network or API error. Catch it, keep the class default and record why; or check for the key once at start.

Should fix: the note's provenance omits `same_model_as_synth` (P12) and `prompt_id` / `version`
(P11); P10 conflicts with decision 20 until reconciled (`spec/models.py:47-50` comment "not read by
the mutators" is stale after #33); the structured list can contradict the note (monai keeps
`json.load` while the note says no MONAI safe function); `--no-cache` does not bypass the safealt
cache and no temperature is set; `release_diff` and the OSV range are not capped before the
7000-character cut and `sources._get` reads whole sdists into memory; PR text (3 tests, 174 passed)
disagrees with the handoff (7, 189).
Merge: `#33` conflicts only in `wiki/index.md` and `wiki/log.md` (the field is identical, one copy);
conflicts with `v2-align` in `emit_v2.py`, `facts.py`, `tests/unit/test_harvest.py`, wiki; with #26
in `emit_legacy.py`, `emit_v2.py`, wiki; all small and textual, the merged results were not tested.

## Second review of #26 and #29 (2026-10-11, after Cathrine's rebase on `016fb31`)
Two read-only agents again (same limits: nothing posted, no Docker, no LLM). Heads: #26 `ecc3f26`,
#29 `dc98051`. **None of the first-round findings for #26 or #29 had been posted on GitHub** (only
Copilot's review and her replies are there), so "not fixed" below mostly means "never received".
Offline suite: #26 762 passed, #29 765 passed (24 deselected each). `make test-slow`: her claim, not
re-run.

**#26: approve with changes.** Rebase onto #33 correct (R1-R5 done; nothing in `verify/`, probes,
`poc_time_limit`, `is_transitive` touched). Her claim verified: 22 PoC goldens change one line each
(`Vulnerability class: ...` -> `Weakness: CWE-...`), no app golden changes. B1 partly (goldens pin the
CWE-20 filter and the 3-CAPEC cap; fallbacks untested; empty `cwe` renders a bare `Weakness: `). B2
partly (PR text current; two contradictory log entries, no note in decision 12, handoff stale). S1-S6
untouched. New: old v2 seeds with `exploit:` fail strict validation (`spec/v2.py`, `extra="forbid"`)
although the PR says old seeds load; conflicts with #29 in `emit_legacy.py`, `emit_v2.py`, log
(the second to merge must delete #29's `exploit` lines in `emit_v2.py`).

**#29: request changes.** Only the `spec/models.py` comment changed (S2 fixed, accurate against
`build/prompt.py:207-211`). Probes as before: `_check` verifies `os.system`, `eval`,
`subprocess.getoutput` and the sink itself; `_apply_remove` turned `pickle.loads(data)` into
`os.system(data)` and `torch.load(p, map_location=...)` into `json.load(...)`; fence escape and
`+++ b/` commit-message lines survive; a 5050-char note with ESC/RLO kept; `antigravity`,
`idlelib.idle` would be imported; no key still fails the CVE. S1 partly (`same_model_as_synth` on the
list, not the note). New: N1 B1+B2 now feed our app prompt and mutants via #33; N3 with `--resolve`
an alternative can come from any dependency (`torch.load` for monai); N2 conflicts with #26 and
#32 (`facts.py`; #32's `probe_failed` must not read as "does not exist"); N5 cache filename from an
unchecked version string.

### Who fixes what (agreed with Jawed 2026-10-11)
| Where | Item | Who | When |
|---|---|---|---|
| #26 | `weakness_line` fallback test (unknown, noinfo, empty list) | Cathrine | before merge |
| #26 | wiki: one log entry, note in decision 12, archive handoff | Cathrine | before merge |
| #26 | v2 seeds with `exploit:`: ignore the key or fix the PR text | Cathrine | before merge |
| #26 | S1 pinned URLs/hash, S3 warn on missing catalogue, S4 normalise ids, S5 deprecated CWEs, S6 cap CAPECs, dead `effect=` | Cathrine | follow-up issue |
| #26 | CAPEC order (CAPEC-108 first for CWE-78) | **settled: keep** (P1 a, 10-03); only a note in the follow-up issue. The SSTI lines clean up with the 1336 move | — |
| #26 | two V_dyn wiki pages use `cve.exploit.kind` as a probe selector | us | after merge |
| #29 | B1 + N3 in `_check`: alt != sink, no bare name, same package roots or small stdlib allowlist, drop-in flag | Cathrine | before merge |
| #29 | B2 untrusted framing, delimiter, drop commit message, strip control chars, cap ~400; B3 `find_spec`; B4 degrade without key | Cathrine | before merge |
| #29 | S1, S3, S4, S5, S6, N5; rebase over #26 / #32 | Cathrine | before merge |
| main | clean the note in `build/prompt.py` (cap, control chars, framed as data) | us | now, whatever #29 does |
| `mutate.py` | guard in `_apply_remove` | **settled: not now**; the #16 rework rewrites the swap (to VCNIEP) and carries the requirement (mutation handoff gotcha); #29's `_check` is the gate | — |
| #31, #32 | she pushed fixes on 2026-10-11 | us: re-check | next |
| seeds | CWE-94 -> 1336 for banks, giskard-agents, ai-prompter | **open** (proposed: us = 6 seed files, fixture, `boundary.py`, `cwe_categories.yaml`, `run.py`, 12 goldens, after #26; her = `classify.py`, profile file) | — |
| mutations | Q3 strip rule, Q4 CNP, Q6 VCNP gap (mutation handoff) | **open** (Jawed) | — |

## Third round (2026-10-12/13): all six PRs
Merge order proposed by Cathrine and accepted: **#31 -> #39 -> #26 -> #32 -> #40 -> #29** (she
rebases each; re-check every rebase with `git range-diff`). Three read-only agents (nothing posted,
no Docker, no LLM). Comments below were shown to Jawed and posted as him.

- **#31 (`b3eedf9`): approved** (review posted 2026-10-12). Both posted findings fixed; nits: the
  archive still mentions "the script below" (lines 73, 110), log entry order. Only `wiki/log.md`
  conflicts with the later PRs (keep both). Merge not pressed yet (who merges: Jawed to say).
- **#26 (`26af4e3`): comment posted**
  (https://github.com/qcri/vex-ds/pull/26#issuecomment-6125721645). Fixed: `weakness_line` tests,
  one log entry + decision page, ids normalised, deprecated skipped, pinned MITRE versions, missing
  catalogue raises. Before merge: (1) v2 seeds with `exploit:` fail (`extra="forbid"`); #39's ply
  example `seed.yaml` has that block, so 3 tests in `test_seed_v2_example.py` fail after the rebase
  (785 passed once removed); her decision page and log claim v2 seeds still load; (2) no note in
  decision 12 (`synth-targets.md:186-189` still says `expected_effect` stays). Nits: `weakness_line([])`
  -> bare `Weakness: `; `--help` says "latest"; new `status` field in samples not in the PR text.
  Offline 767 passed. Follow-up issue: CAPEC ranking, catalogue size, dead `effect=` in `classify.py`.
- **#39 (`96ac3df`): comment posted**
  (https://github.com/qcri/vex-ds/pull/39#issuecomment-6125754011). Offline 776 passed; clean into
  main. (1) `spec/v2.py:285-288` checks `verified` but not `by: llm` (decision 20); comment at 270
  stale. (2) `harvest/facts.py:37-41` `fq_call_form`: with `--resolve` the qualname replaces the
  called name (`jwt.decode` -> `PyJWT.decode`; checked: `verify/spec.py` `_call_matches_symbol`
  then misses `jwt.decode(...)`); asked to put the qualname in `v_dyn.library_reach_function`.
  (3) one-part fallbacks `emit_legacy.py:62`. (4) v2-align handoff stale (P10, counts). Nits:
  `unverified` typos not checked against `LLM_FIELDS`; raw pydantic errors on old v2 drafts; P11 not
  in v2 Provenance (acknowledged); `judge.py:84-86` silent fallback. P4/P5/P8 match the decisions
  (P8 exactly two parts; our code-pass is the lenient one, noted in the code-pass handoff).
- **#32 (`418e4c3`): approved 2026-10-13**, with two fixes for here or a follow-up: a crashed
  probe (nonzero exit) is cached as a fact (`resolve.py:388-426`); no shape check of the container
  reply (`facts.py:191-192`, `resolve.py:467`). Both patterns date from #27; #32's cache makes them
  stick. Sandbox sound on reading (no network, `nobody`, read-only, caps dropped, limits, no mounts).
- **#40 (`c6d74a9`): comment posted 2026-10-13**
  (https://github.com/qcri/vex-ds/pull/40#issuecomment-6139968324); approve after S1-S5: NVD 403
  cached; partial harvest still eligible, `disclosed` plain; failed `.patch` fetch no gap; not-found
  cached (hides post-cutoff CVEs for issue 9); old empty judge entries read. Matters for #24 (P14
  dates). S6 (`library.purl` provenance in v2) is from #27: follow-up.
- **#29 (`a5e0a5f`): comment posted 2026-10-13**
  (https://github.com/qcri/vex-ds/pull/29#issuecomment-6139968682); blocks on the package-root
  bypass (`safealt.py:186`: `rich.console.os.system` verified via public `module`), while
  `_apply_remove` exists. Should fix: sink-itself spelling check, commit messages in the prompt,
  v2 provenance wording, banks "drop-in" wording. Follow-up: N5 cache name, S5 sdists in memory.
  B2, B3, B4 fixed. N1 (`build/prompt.py:210` note not capped/cleaned) is **ours** (from #33).
- **Ownership check (2026-10-13, blame):** every finding is in Cathrine's code (new in the PR or
  from her #27) except N1.
- **Ours, from the trial merges:** recorded in `handoff/2026-10-07-code-pass.md` (on
  `claude/code-pass`), "Merge notes from the trial merges".

## Next steps (when picked up)
0. (2026-10-12) Wait for her fixes on #26 / #39, re-check with `git range-diff`, approve. Then #32
   re-check, #40 review, #29 re-check (four blockers fixed in `a5e0a5f`).
1. Draft the four PR comments (as Jawed, unposted) and one short message to Cathrine: the order
   above, and the P10 / P7 reversal (the handoff text she has is out of date).
2. Decide on our side, for #33: sanitize the note before `build/prompt.py` shows it to the app
   model (length cap, control characters, fences), whatever #29 does. It changes the app prompt, so
   the golden prompts and `PROMPT_VERSIONS` move. Also: should `_apply_remove` refuse an
   alternative equal to the sink, or outside the package and an allowlist?
4. Reviews are the agents' reports; verify any item before quoting it to Cathrine.

## Relevant files
- `handoff/2026-10-01-align-with-cathrine.md` (P1, P8, P10, P11, P12, P16), `handoff/2026-10-07-code-pass.md`
  (on `claude/code-pass`), decision 20 and 21 in `wiki/decisions/2026-09-30-synth-targets.md`.
- Her branches: `origin/claude/cwe-labels`, `safe-alternatives`, `issue-migration`, `resolve-sandbox`, `v2-align`.
