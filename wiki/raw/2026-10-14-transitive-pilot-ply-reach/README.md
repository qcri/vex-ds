# Runtime trace: peddie-hacks-2024 -> abjad 3.19 -> ply 3.11 (CVE-2025-56005), 2026-10-14

Follow-up to `../2026-10-12-transitive-pilot-ply/` (issue #23). **Not a py-reach result**: py-reach
and Jawed's QEMU lab are not on this machine. This is a runtime trace of the real route plus a manual
read of each hop.

## What was run
| Item | Value |
|---|---|
| App | mmilunicmobile/peddie-hacks-2024 @ `1a99e9f` (`evidence/provenance.txt`), backend only, mounted read-only |
| Closure | `backend/requirements.txt` (a pip freeze, copied as `evidence/requirements.lock.txt`), `pip install --no-deps --target`, Python 3.11.17 (`python:3.11-slim`) |
| LilyPond | 2.24.4 from Debian (`Dockerfile`), the same version as the app's committed `none.ly` |
| Container | `--network none`, non-root, `--security-opt seccomp=unconfined` (Docker's default profile here blocks the `close_range` call LilyPond needs to spawn Ghostscript; with it the route returns 500 at `app.py:188`, after the sink) |
| Entry | `drv_peddie.py` runs `app.py` as `__main__`, as `python app.py` does (`app.py:240-242`, `uvicorn.run(app)`), with a profiler on every thread |
| Input | two harmless `GET /api/set/image/?q=<rhythm>` (`c4 r8 c8 c4 c4`, `c8 c8 r4 c4 c4`), both HTTP 200 `image/png` |
| Runs | run 1: empty `$HOME`; run 2: restart with the tables abjad wrote in run 1 (`run_in_container.sh`) |
| Integrity | sha256 of every tracked `.py`, identical before and after |

## Result
The route (worker thread `AnyIO worker thread`, same process):
`app.py:229 getLilyPondImage` -> `app.py:185 abjad.Voice(q)` -> `abjad/score.py:1290 _parse_string`
-> `abjad/parsers/parse.py:46` -> `abjad/parsers/parser.py:2752 LilyPondParser.__init__`
-> `abjad/parsers/base.py:66 ply.yacc.yacc(..., picklefile=self.pickle_path)` -> `ply/yacc.py:3291`
-> `read_pickle` -> `pickle.load` (`ply/yacc.py:2011`).

- File: `$HOME/.abjad/parsers/parse_tables_LilyPondParser_3-11-17-final-0.pkl` (name from
  `sys.version_info`, `abjad/parsers/base.py:160-168`).
- Run 1: abjad writes a stub (`pickle.dumps(None)`, `base.py:55-64`), ply loads it once, finds a
  version mismatch, rebuilds and writes the real tables (`pickle_table`).
- Run 2: six `pickle.load` calls on the cached tables (`ply/yacc.py:2011-2018`).
- Once per process: the second request in each run builds no new parser.

## Mechanism and input
GHSA-qc6m-pwr3-g72p (critical, CWE-502): `yacc(picklefile=)` deserializes the file with `pickle.load`
without validation. The advisory lists no package range. ply 3.11 is the last release, so there is
no fix. The request controls `q`, the text the parser reads, not the pickle file or its path.
Nothing in the app writes under `~/.abjad`.
