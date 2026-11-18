---
topic: fill sink.vulnerable_functions automatically
status: in-progress
owner: Cathrine (issue #146, 2026-11-18)
created: 2026-11-18
branch: vex-ds-v4-53/vulnerable-functions-auto
---

## Goal
Fill the seed field `sink.vulnerable_functions` (schema v2, tagged `[human]`; `file: Class.method`
entries) automatically, with provenance, instead of by hand. The field names the library functions
where the harmful operation runs (rule 4 in `wiki/concepts/mutations.md`). Readers: VCNP's dummies
(`build/vcnp_dummy.py`, `build/mutate.py`), V_spec for VCNP (`verify/vcnp.py`), the witness text
(`build/writer.py`), and, with PR #143 (P5), the VCCA probe `vulnerable_function_reached`
(`verify/dyn.py`). With PR #138, VCNP no longer falls back to fq_call's own def, so every seed with
VCNP needs this field. PR #138 also adds `library.upstream_fix` ([human], required when the list
is set): the release (`"9.9.1"`) or fix commit (`"commit bcd90f0daf"`) whose diff the list was read
from, or `none` when there is no upstream fix (the list then names the def holding the dangerous
line, from the advisory and the code). It is separate from `fixed_version`, which only says a fixed
image can be built (templated_dictionary, linuxfabrik-lib). Until it is automated it is a hand-picked input to the ground truth: a threat
to validity for the paper.

## Current state
- Nothing coded. Issue #146 ("Seeds: fill `sink.vulnerable_functions` automatically").
- Today the lists are filled by hand from the fix diff: PR #138 for 8 synthetic seeds, PR #125 for
  the real-world seeds. Wrong lists gave wrong labels in NAT 3.0.0 (issue #136, P7 and P10).
- Seeds with a list on origin/main `9794aa55`: paper10-direct monai, pyjwt, pyyaml-cve-2020-14343,
  snorkel, terminal-controller, utcp-cli; their 6 transitive copies in paper10; realworld
  plagiarism-detection, titiler-multidim, ats-resume-analyzer, legalassistant.
- PR #138 adds copier, dulwich, flask-reuploaded, linuxfabrik-lib, owlmixin, redshift-connector,
  templated_dictionary, transmute-core. PR #144 changes pyjwt (direct and transitive) to
  `PyJWKClient.fetch_data`. Copier's list is being changed on #138 to `Worker._render_file`,
  `_render_folder`, `_render_symlink` (Mohannad's review, 2026-11-18).
- No list even after #138: paper10-direct banks, numexpr, pyyaml-cve-2017-18342; the four pyarrow
  14.0.1 real-world seeds (cirrocumulus, dtale, featurebyte, openml.org).
- Mohannad has a ~60-line `ast` diff script over two wheels (his #138 review,
  https://github.com/qcri/vex-ds/pull/138#issuecomment-6971884318) and offered to share it.

## Next steps
The approach proposed in the issue (open to discussion):
0. **`upstream_fix` picks the source.** A release or commit: steps 1 to 3. `none`: no diff exists,
   only step 2 (the library frame that runs the harmful operation).
1. **Diff candidates.** AST diff of affected vs fixed wheel (or the fix commit): functions changed,
   added, removed, as `file: Class.method`. Reuse Mohannad's script. The harvester already fetches
   fix diffs (`harvest/fixcommit.py`: `gather_fix`, `release_diff`, `_release_py_files`) but only
   names functions from `@@ ... def` hunk headers, as bare names.
2. **Execution candidates.** The seed library's functions on the call stack when the PoC's harmful
   effect happens in the attack run. The app's audit hook in `verify/dyn.py` already walks the
   stack for some events (`_in_seed_lib`, `_via_lib`) but records only a `via_lib` flag (see the
   stack-capture gotcha).
3. **Combine.** Keep diff candidates on the effect stack. A check-only fix (diff candidate on the
   stack above the effect that does not run the harmful op itself) maps to the functions it
   protects (rule 4). No upstream fix: the def holding the dangerous operation.
4. **Output with provenance** (`by: auto`, source: diff / stack / both) and a flag for a human when
   the two sources disagree. The tool writes `upstream_fix` with the list; finding the fix (release
   or commit) from the advisory is part of the job (`gather_fix` is a start).
5. **Acceptance.** Reproduce the hand-filled lists and `upstream_fix` values of the current seeds (`datasets/paper10-direct`,
   `datasets/paper10`, `datasets/realworld-*`, each under `spec/seeds/`), report agreement per
   seed, explain every disagreement. Compare against the lists after #138 and #144 merge.
6. **Entry point:** a `vexds` subcommand (AGENTS.md), e.g. `vexds seed vulnerable-functions`,
   registered in `src/vexds/cli/commands.py` next to `seed harvest`, `seed recipe`,
   `seed advisory`.
7. File the result in the wiki (decision or source page, index, log) and archive this handoff.

## Gotchas / do not repeat
- **Multi-CVE releases.** dulwich 1.2.5 changes 25 functions and adds 11 (it fixes several CVEs);
  CVE-2026-42563's advisory covers only `ProcessMergeDriver`. The diff alone cannot pick it.
- **Refactors mixed with the fix.** copier 9.9.1 mixes the fix with PurePath refactors
  (`_pathjoin`, `_render_context` hunks).
- **Check-only fixes.** pyjwt 2.13.0 adds the URL-scheme check in `PyJWKClient.__init__`, the
  harmful `urlopen` runs in `PyJWKClient.fetch_data` (#144). copier 9.9.1 adds the
  `ForbiddenPathError` check in `Worker._render_template`, the writes run in `_render_file`,
  `_render_folder`, `_render_symlink`. The diff candidate is not the answer here.
- **No upstream fix** (snorkel, terminal-controller): the def holding the dangerous line. Only the
  execution source applies.
- **templated_dictionary**: the fix never reached PyPI. Diff the fix commit `bcd90f0daf`
  (github.com/xsuchy/templated-dictionary), not two wheels. The seed has no `fixed_version` (it is
  commented out).
- **linuxfabrik-lib 5.0.0 changes the API** (`shell_exec` takes only an argv list), so the seed
  leaves `fixed_version` out on purpose and no fixed run is possible; the wheel diff still works
  but `get_command_output` is removed (it only wraps `shell_exec`).
- **Stack capture today is partial.** The hook walks the stack only for `_AUDITED` events
  (subprocess, os.system, pickle.find_class, ...) and the `file_read` witness's `open`; it never
  does for `socket.connect`. Every committed seed except pyjwt (`file_read`) uses the `filesystem`
  witness (probe `fs_region`), a check of the watched directory after the run, with no stack. So
  the execution source needs a new record: the seed-library frames at the write into the watched
  directory (e.g. the audit hook's `open` event in write mode), not only a flag.
  When the PoC's payload runs a command (pyyaml, snorkel, terminal-controller), the marker file is
  written by a child process: the stack to keep is the one at the spawn or exec event.
- **pyarrow 14.0.1 seeds**: check where the fix lives before relying on a `.py` AST diff (pyarrow
  is largely compiled code).
- **Docker**: do not use it without asking Jawed, and always through the lock recipe:
  `flock /run/user/1000/vexds-docker.lock bash -c '/home/user/Documents/Vex-DS/freeze-test/docker-fresh.sh && <run>'`.
- `datasets/` is git-ignored except the committed seed specs; do not commit run outputs.

## Relevant wiki pages and files
On origin/main (`9794aa55`):
- `wiki/concepts/mutations.md` (rule 4; the reworded rule is on #144's branch)
- `wiki/concepts/mutation-vcnp.md` (updated on #138 and #144)
- `wiki/decisions/2026-10-25-vcnp-vulnerable-functions.md`
- `wiki/sources/2026-10-21-vcnp-target-test.md`
- `wiki/decisions/2026-11-10-realapp-mutants.md`
- `wiki/concepts/vdyn-flow.md` (updated on #143)
- `src/vexds/spec/v2.py` (`Sink.vulnerable_functions`), `src/vexds/spec/adapt.py`
- `src/vexds/build/vcnp_dummy.py`, `src/vexds/build/mutate.py`, `src/vexds/verify/vcnp.py`,
  `src/vexds/build/writer.py`
- `src/vexds/verify/dyn.py` (audit hook, `_via_lib`), `src/vexds/resources/probes.yaml`
- `src/vexds/harvest/fixcommit.py`, `src/vexds/harvest/facts.py`
- `src/vexds/cli/commands.py` (the `seed` group)
- `tests/unit/test_vcnp_dummy.py`
- Seeds: `datasets/paper10-direct/spec/seeds/`, `datasets/paper10/spec/seeds/`,
  `datasets/realworld-direct/spec/seeds/`, `datasets/realworld-transitive/spec/seeds/`

Only on open PR branches:
- `wiki/decisions/2026-11-17-vcnp-check-only-fix.md` (PR #144, `vex-ds-v4-53/p10-pyjwt-fetch-data`)
- probe `vulnerable_function_reached`, `tests/unit/test_vcca_vulnerable_reach.py` (PR #143,
  `vex-ds-v4-53/p5-vcca-reach-vulnerable`)
- the 8 synthetic seeds' lists, the removed fq_call fallback and `library.upstream_fix` (PR #138,
  `vex-ds-v4-53/p7-vulnerable-functions`)

Not yet anywhere: a threats-to-validity section (`paper/latex/` is empty on origin/main).
