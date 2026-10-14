---
title: Transitive pilot on ply - peddie-hacks-2024 -> abjad -> ply (CVE-2025-56005)
type: source
status: draft
sources: [../raw/2026-10-12-transitive-pilot-ply/candidates_M.json, ../raw/2026-10-12-transitive-pilot-ply/abjad_dependents.json, ../raw/2026-10-12-transitive-pilot-ply/sbom-peddie-hacks-installed.summary.json, ../raw/2026-10-14-transitive-pilot-ply-reach/README.md, ../raw/2026-10-14-transitive-pilot-ply-reach/advisory/README.md]
updated: 2026-10-14
updated_by: claude
---

First real one-hop transitive case for issue #23: `mmilunicmobile/peddie-hacks-2024` @ `1a99e9f`
(a FastAPI backend) reaches ply 3.11's `pickle.load` through abjad 3.19 and never imports ply.
A runtime trace (2026-10-14) confirms the route. Expected label:
`vulnerable_code_cannot_be_controlled_by_adversary`. The CVE itself has no fixed version and is
disputed. Method: [[transitive-discovery]].

## Discovery (2026-10-12)
- deps.dev dependents of ply 3.11: 2054 (519 direct, 1556 indirect). `:dependents` gives counts only.
- M: GitHub code search `picklefile yacc` -> 110 repos, about half vendored copies of ply's `yacc.py`
  or Firefox's WebIDL parser; 8 packages call `yacc.yacc(picklefile=...)` (`candidates_M.json`).
  Only **abjad** has PyPI dependents on ply 3.11 (7 direct + 1 indirect on deps.dev). In every
  candidate `picklefile` is the package's own cache file.
- P: 83 GitHub projects declare abjad (`abjad_dependents.json`); 7 cloned, none imports ply.
  peddie-hacks pins abjad==3.19 and ply==3.11 in a `pip freeze` file.
- SBOM: Syft on the **installed** packages records `ply -> dependency-of -> abjad` and nothing else
  depending on ply (`sbom-peddie-hacks-installed.summary.json`); on the freeze file it cannot tell
  that ply is transitive.

## Reachability (2026-10-14, runtime trace, not py-reach)
py-reach and the QEMU lab are not on this machine; this is a traced run plus a manual read
(`raw/2026-10-14-transitive-pilot-ply-reach/README.md`). Python 3.11, the app's freeze with
`--no-deps`, LilyPond 2.24.4 (the version in the app's committed `none.ly`), app run as `__main__`
like `python app.py`, two harmless requests, both HTTP 200 `image/png`, tracked `.py` hashes unchanged.

| # | Hop | Where |
|---|---|---|
| 1 | `getLilyPondImage(q)` -> `generateRhythmEndlessLilypondImage(q)` | `backend/app.py:229` |
| 2 | -> `abjad.Voice(q)` | `backend/app.py:185` |
| 3 | -> `_parse_string` -> `parsers/parse.py:46` -> `LilyPondParser.__init__` | `abjad/score.py:1290`, `parsers/parser.py:2752` |
| 4 | -> `ply.yacc.yacc(..., picklefile=self.pickle_path)` | `abjad/parsers/base.py:66-72` |
| 5 | -> `LRTable.read_pickle` -> `pickle.load` | `ply/yacc.py:3291`, `:2011-2018` |

- The file is `$HOME/.abjad/parsers/parse_tables_LilyPondParser_<python version>.pkl`
  (`abjad/parsers/base.py:160-168`).
- Cold start: abjad writes a stub (`pickle.dumps(None)`, `base.py:55-64`), ply loads it, rebuilds
  and writes the tables. Restart: six `pickle.load` calls on the cached tables. Once per process:
  the second request builds no new parser.
- The route runs in an AnyIO worker thread of the same process; no Celery or subprocess hop.

## Label
The request controls `q`, the text ply parses, not the pickle file or its path. Nothing in the app
writes under `~/.abjad`. So `vulnerable_code_cannot_be_controlled_by_adversary`; `affected` only for
an attacker who can already write the user's home directory.

## The CVE: range, fix, dispute
- GHSA-qc6m-pwr3-g72p is **unreviewed**: no package, range or fixed version. OSV has a
  package-less GIT range from NVD's CPE (3.11 introduced and last affected). `picklefile` was added
  in ply 3.2 (CHANGES); Red Hat states 3.2-3.11. So: **ply >= 3.2, <= 3.11**.
- **No fixed version.** Upstream removed `picklefile` in `1fac9fed` (2020, "Massive
  refactoring/cleanup"), never released; 3.11 (2018) is the last PyPI release; the repo was archived
  2025-12-21. The refactor is not a patch, so a VCNP for this CVE is an LLM-written fix
  (decision on #16).
- **Disputed.** On oss-security (2026-01-29/30) the feature is called hardening, not a ply bug: an
  attacker who controls the pickle already controls the parse. A rejection request
  (`tom025/ply_exploit_rejection`) is in the CVE's references. Red Hat rates it Important, not
  Critical, "Will not fix".
- Red Hat's own VEX for it: 420 products `known_not_affected` (271 `vulnerable_code_not_in_execute_path`,
  117 `component_not_present`, 31 `vulnerable_code_not_present`, 1
  `vulnerable_code_cannot_be_controlled_by_adversary`), 47 `known_affected`.
- ply CVE-2025-56005 is also a paper-10 seed ([[2026-10-05-fixed-version-check]] lists it as
  "cannot be checked"); the dispute is worth a line in the paper.

## Findings for the method
- A `pip freeze` lock lists every installed package flat; direct vs transitive is only visible in
  installed metadata (Syft on the environment, or deps.dev).
- Vendored copies of a library are invisible to SBOMs, and they were half the code-search hits.
- In a container, LilyPond cannot spawn Ghostscript under this machine's Docker seccomp profile
  (`close_range` refused); the route then fails at `app.py:188`, after the sink. A `vexds build`
  of this app would hit the same.

## Open
- py-reach on this route (Jawed's lab).
- The other 76 abjad dependents; a second library (PyYAML 5.3.1, 149 indirect dependents) for an
  `affected` transitive case, which ply cannot give.

## See also
- [[transitive-discovery]] - the method this pilot tests
- [[real-app-method]] - the direct-dependency method for #5 (on `claude/real-app-poc`)
- [[2026-10-05-fixed-version-check]] - ply has no later release
