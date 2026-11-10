---
title: A file_read witness - the app's audit hook sees the seed library open a planted file
type: decision
status: draft
sources: [../../src/vexds/verify/probes/fs.py, ../../src/vexds/verify/probes/registry.py, ../../src/vexds/resources/probes.yaml, ../../src/vexds/verify/dyn.py, ../../tests/unit/test_file_read_witness.py, ../../datasets/paper10-direct/spec/seeds/pyjwt-cve-2026-48522/]
updated: 2026-11-10
updated_by: claude
---

V_dyn gets a third witness, `file_read`, for a vulnerability whose effect is a READ: a path
traversal that reads a file outside the allowed folder, or a URI scheme that reads (pyjwt's
`file://`). Designed on #98 and decided by Jawed on 2026-11-10 (issuecomment-6763189297), before
the freeze, because without it pyjwt (the paper's only CWE-918 CVE) leaves the dataset.

## Why
- The two witnesses see a write (`fs_region`: a new file in the watched folder) or a request
  (`ssrf_canary_hit`). A read writes nothing and calls nothing.
- pyjwt CVE-2026-48522 is `PyJWKClient` passing any URI scheme to `urlopen`; 2.13.0 allows only
  http(s). Its http canary fired on both versions, so since #111 (the fixed run runs on pyjwt) the
  parent is rejected, and the direct seed was never admitted.
- About 25 of the 82 path-traversal candidates harvested on 2026-11-03 read through a name
  (template lookup, include, static files); mako CVE-2026-41205 and mistune CVE-2026-59924 failed
  only `fs_region`.

## What was decided
1. **`verification.v_dyn.witness: file_read`** (a third value, both seed formats), mapped in
   `probes.yaml` `witness_probes` to **`file_read_canary`** (family witness, check `file_read`,
   `probes/fs.py::FileReadCanaryProbe`). Not chosen by CWE: CWE-based selection stays postponed
   ([[2026-10-27-probe-taxonomy]]), and pyjwt is CWE-918. The harvester's rule (CWE-918 ->
   `ssrf_canary`, else `filesystem`) is unchanged; `file_read` is set by hand.
2. **The file.** `prepare` writes `/tmp/vexds_read/secret.txt` (0644, fresh content each run)
   before the app starts. The path is the catalogue's, the same for every seed, as the canary
   port is, so a replay looks at the same file. It must exist: urllib's file handler stats it
   before it opens it.
3. **What fires: only an `open` from inside the seed library.** The app's audit hook in the
   coverage runner (`VEXDS_APP_READ_CANARY`) writes one record per `open` FOR READING of the
   file, matched by identity (device and inode, so a traversal like
   `templates/../../tmp/vexds_read/secret.txt`, a relative name after a `chdir`, a symlink or a
   hard link all count; a write-only open does not; Copilot's review of #119), marked `via_lib`
   when a frame of the seed library's own RECORD files is on the stack (the #105 check). The
   probe fires on a `via_lib` record only, so the app's own code opening the file is not the
   library's read; the library's opens and the app's own have separate caps (5 each), so the
   app cannot crowd the library's out. **No answer channel** (Jawed's choice): the content is not looked for in the
   app's answer. pyjwt 2.12.1 opens the file and then fails with `JSONDecodeError`, so the content
   never leaves the app anyway. A read made in C (libxml2, XXE) raises no audit event and cannot
   be admitted.
4. **Measured** when the file was created and the runner left its record. A runner that found
   none of the library's files still measures: on a CNP mutant the library is uninstalled and
   reads nothing, so a clean reading is honest (unmeasured would reject a correct CNP mutant,
   the witness deciding both directions). A wrong distribution name can only make the parent
   miss its effect.
5. **The PoC is told the path** in the effect line ("The app reads the file
   /tmp/vexds_read/secret.txt. It exists before your script runs; your script must not open
   it."), as it is told the canary's URL. An attacker always knows which file it is after. The
   PoC audit flags the PoC opening it itself (`VEXDS_POC_DENY_PATHS`, event `read_canary`), as it
   flags a connection to the canary port. `registry.read_canary_paths` feeds both hooks.
6. **The benign and fixed runs need nothing new**: `benign_no_effect` and `fixed_no_effect` read
   the witness's reading in those runs.
7. **pyjwt direct and transitive** move to `file_read` (the transitive v2 folder came with #117). The path-traversal seeds (mako, mistune, python-liquid, linuxfabrik-lib
   CVE-2026-73974) come later, with that batch, not before the freeze.

## Checked
- 2026-11-10, a venv per version: `PyJWKClient("file:///.../secret.txt").get_jwk_set()` opens the
  file on 2.12.1 (then `JSONDecodeError`); 2.13.0 raises `PyJWKClientError` ("Invalid JWKS URI
  scheme 'file'") in `__init__` and opens nothing.
- `tests/unit/test_file_read_witness.py`: both runners run for real with an installed reader
  library: a traversal through it fires, the app's own open is recorded but not `via_lib`, a
  harmless template is not recorded, a PoC reading the file (directly or through `..`) is flagged.
  Unit suite 1824 passed, 4 skipped. Full suite on fresh images (6a192b9): 1880 passed, 5 skipped.
- **pyjwt direct rebuilt** with `vexds build --synthesize` (6a192b9, 2026-11-10; output outside
  the repo, `~/Documents/Vex-DS/freeze-test/file-read/`): parent admitted on the first SYNTH
  attempt ($0.06), `file_read_canary` fired with one `via_lib` open (25 seed-library files
  matched), the benign run clean, **the fixed run on 2.13.0 clean** (it fired before #98); all 4
  mutants admitted (CNP with `seed_files: 0`, measured and clean, as decided in 4) and 9/9
  obfuscations: 14 samples, 0 disagreements.
- **pyjwt transitive** built from a local rehearsal of main + #98 + the direct lock + #99 + #109
  (2026-11-10, fresh images): admitted on the first attempt ($0.07), the app calls M
  (`token_verifier.verify_token`), which calls `jwt.PyJWKClient`; one `via_lib` open of the file
  inside pyjwt, `fetch_data` reached, **fixed run on 2.13.0 clean**; all 4 mutants and 9
  obfuscations admitted: 14 samples, 0 disagreements. The full suite on that merged tree: 1882
  passed, 5 skipped.

## See also
- [[vdyn-flow]] - the witness families
- [[2026-11-05-poc-native-lib]] - the `via_lib` check this reuses
- [[2026-11-09-transitive-seeds-no-app-block]] - #111, where pyjwt's fixed run started running
