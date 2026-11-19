---
title: vulnerable_functions from the upstream fix (vexds seed vulnerable-functions)
type: concept
status: draft
sources: [../../src/vexds/harvest/vulnfuncs.py, ../../tests/unit/test_vulnfuncs.py, ../../src/vexds/harvest/fixcommit.py, ../../src/vexds/harvest/classify.py]
updated: 2026-11-19
updated_by: claude (CathrineShalby)
---

`vexds seed vulnerable-functions SEED_DIR...` proposes a seed's
`sink.vulnerable_functions` and `library.upstream_fix` from the upstream fix,
with provenance and a `needs_human` reason when the pick is not clear-cut
(#146, first version). Until now both were read off the fix diff by hand (#125,
#138), and a wrong list gave wrong VCNP labels (#136, P7 and P10). The rule the
list follows is rule 4 of [[mutations]]: the library functions where the harmful
operation runs; usually what the fix changes; for a fix that only adds a check,
the functions the check protects.

## Method (`src/vexds/harvest/vulnfuncs.py`)

1. **The fix.** The seed's `upstream_fix` when set; else the advisories' first
   fixed release (OSV/GHSA `fixed`), then the seed's `fixed_version` (which
   only says a fixed image can be built, so it comes second: for pyyaml
   CVE-2020-14343 it is 6.0.1 while the fix is 5.4); else a fix commit linked from
   the advisory; else `none`. A fixed release that is not on PyPI
   (templated_dictionary 1.4.1) falls back to the linked fix commits.
2. **Candidates: an AST diff**, function by function, of the affected and the
   fixed code. Releases are read from their wheels, so paths are installed paths
   (`owlmixin/util.py`) and names are qualified (`Worker._render_file`): the
   seed's `file: Class.method` form. A commit is read from GitHub at the commit
   and its parent, and its repo paths are mapped onto the wheel's
   (`src/copier/_main.py` -> `copier/_main.py`). Kinds:
   - `changed`: the code differs (docstrings and formatting do not count);
   - `referenced`: module- or class-level code the fix removes or changes refers
     to the def. PyYAML 5.4 fixes CVE-2020-14343 this way: it removes
     FullConstructor's registrations of `construct_python_object` and friends
     and changes none of their bodies;
   - `added` (not a candidate: it did not exist in the affected version), `removed`.
   A nested def is dropped when its enclosing def is listed (the enclosing stub
   covers it). Every def under one name is compared (`@overload` stubs and the
   implementation, a property's getter and setter). A file that does not parse on
   either side is skipped and flagged, not read as "every function removed". A
   commit whose files could not all be downloaded counts as unread (an added file
   missing at the parent, or a removed one at the commit, is expected), and is not
   cached.
3. **Pick.** A release diff spans every change between two versions, so the
   candidates are narrowed by what links them to this CVE, strongest first:
   changed by a fix commit linked from the advisory; named in the advisory (a
   plain word such as `load` or `target` only when written as code: `` `load` ``,
   `load(`, `.load`); else all. Among those, when some but not all have changed
   lines that match the CVE class's keywords (the harvester's `classify._RULES`,
   e.g. `yaml.safe`/`pickle` for CWE-502), those are kept.
   **Check-only fixes (rule 4):** a change that only adds code, including a
   `raise`, is a guard; it is replaced by the same-file functions called after
   the guard in the same block (copier 9.9.1: the check in
   `Worker._render_template`'s loop -> `_render_file`, `_render_folder`,
   `_render_symlink`).
4. **Output.** The list, why it was picked, every candidate with its signals
   (`--json`), and `needs_human` when: nothing links the changed functions to the
   CVE; more than 3 are picked; it is a check-only fix (confirm what it guards,
   or name it when the guard calls nothing after it, as in pyjwt); there is no
   upstream fix; the advisory links several fix commits and one was read; a fix
   commit or a wheel could not be read (with no `GITHUB_TOKEN`, GitHub allows 60
   API calls an hour, and an unread commit would otherwise silently drop its
   signal); a file did not parse. A commit fix with no readable affected wheel
   stops there: its repo paths cannot be mapped to installed paths.
   `--check` reads both seed spellings, `{path: qualname}` and
   `{file: ..., function: ...}`.

## Agreement with the hand-filled lists (#146 step 5)

`vexds seed vulnerable-functions --check` over the 20 seeds with a list in
`datasets/paper10-direct`, `datasets/realworld-direct` and
`datasets/realworld-transitive` (the `paper10` transitive copies repeat the
direct seeds), with the seeds' own `upstream_fix` hidden, on main after #138
and #144 merged (2026-11-19, `GITHUB_TOKEN` set; same result as two identical
runs on #138's head the day before):

- **Same list: 13/20.** dulwich, flask-reuploaded, linuxfabrik-lib, owlmixin,
  pyyaml, redshift-connector, transmute-core, utcp-cli, and the five pdfminer
  apps (plagiarism-detection, ats-resume-analyzer, legalassistant, docsifer, studlyf).
- **Hand list among the candidates: 18/20.** The other 5 are all flagged:
  - copier: the three writes plus `Worker.jinja_env` and `match_exclude`, also
    called after the check (check-only flag);
  - monai: the linked fix commit changes 6 other functions, all matching CWE-502
    keywords; `pickle_operations` is a candidate from the release diff but not
    in the commit (flag: pick the security change);
  - pyjwt: picks `PyJWS.encode` (named as `.encode` in the advisory, a
    check-only change that guards nothing after it); the hand list,
    `PyJWKClient.fetch_data` (#144), is a candidate (flagged);
  - templated_dictionary: read commit 0740bd0ca8 of the two linked; gives
    `__render_string` and `__init__` (flag: check the other commit; the seed
    uses bcd90f0daf);
  - titiler (fsspec): the fix commit changes 8 functions (flag).
- **No candidate: 2/20**, snorkel and terminal-controller, which have no
  upstream fix (`upstream_fix: none`); the tool says so. These need step 2 of
  #146, the library frames on the call stack when the PoC's effect happens.
- **`upstream_fix` agrees on 19/20**; templated_dictionary differs as above.

No seed got a wrong list without a flag: every unflagged proposal equals the
hand list.

## Not done yet

- Step 2 of #146 (execution stack in V_dyn) as a second source, and combining
  it with the diff (step 3).
- The command does not write seeds; it prints the proposal. A human copies it
  with `by: auto` provenance, or it is wired into `vexds seed harvest` later.

## See also
- [[mutation-vcnp]] - the consumer of the list
- [[mutations]] - rule 4
- [[2026-10-25-vcnp-vulnerable-functions]] - the decision, and `upstream_fix`
