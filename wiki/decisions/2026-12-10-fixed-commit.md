---
title: The fixed run installs the fix commit when no fixed release is on PyPI
type: decision
status: draft
sources: [../../src/vexds/spec/models.py, ../../src/vexds/sandbox/__init__.py, ../../src/vexds/sandbox/docker.py, ../../src/vexds/verify/gate.py, ../../src/vexds/harvest/sources.py, ../sources/2026-12-10-unset-fixed-version.md]
updated: 2026-12-10
updated_by: claude (vex-ds-v4-ea)
---

Jawed, 2026-12-10 (relayed): when a fix never reached PyPI, the fixed run installs the
library from the fixing commit, as x.js does (arXiv 2610.18585, §3.2.2: with no patched
release named, they use the patching commit). The fixed run stays "same consumer, same
PoC, only the library changes". Case in point: templated_dictionary CVE-2023-6395, fixed
in 1.4.1, which PyPI never had ([[2026-12-10-unset-fixed-version]]).

## What changed (branch vex-ds-v4-ea/fixed-version-resolve, part E)

- **Seed.** `library.fixed_commit: {repo, commit}` (schema v2 and the pipeline's `Seed`,
  passed through `spec/adapt.py`). `repo` is an `https://` URL, `commit` a full 40-hex hash
  (a short hash names no single tree, and it goes in the image tag). Never together with
  `fixed_version`: the fixed run installs one. `Library.fixed_install` is what it installs:
  `fixed_version`, else `git+<repo>@<commit>`, else None (unavailable, as before).
  A new field, not a special `fixed_version` string: code that reads `fixed_version` as a
  release (the safe-alt prompt, `upstream_fix`'s fallback in `vulnfuncs`) keeps seeing one.
- **Requirement.** `sandbox.library_requirement`: `dist==version` (unchanged) or
  `dist @ git+<repo>@<hash>` (PEP 508 direct reference; pip refuses a commit whose package
  has another name). The harness base image already has git.
- **Tags.** `sandbox.version_tag`: a commit's tag part is `git_<full hash>`
  (`vexds-cve:templated_dictionary_git_bcd90f0d..._py3_11_v0-2-0`). Needed: the fix commit's
  setup.py still says version 1.2, the affected release. An app closure's key uses the
  name and the hash, not the repo URL, to stay within Docker's 128 characters.
- **App closure.** The commit pin is installed over the lock with
  `--force-reinstall --no-deps` (pip could otherwise keep the locked 1.2; the closure stays
  the lock's), and resolved.json checks the installed commit from the dist's
  `direct_url.json` instead of the version; a mismatch fails the build.
- **Evidence.** The fixed run's `evidence.fixed_version` is what was installed: the release,
  or `git+<repo>@<hash>`. metrics.json keeps it as `fixed_run_installed`; `vexds report
  paper` lists it in numbers.json `fixed_run.installed` and `fixed_run.from_commit`.
- **Harvester.** With no fixed release on PyPI, `sources.fixed_commit` fills
  `library.fixed_commit` from the OSV repository range's `fixed` event, else a commit link in
  the references; full hashes only; when PyPI names the project's GitHub repository, only
  commits in it. Provenance `library.fixed_commit` says which.

## templated_dictionary's commits (GitHub API, 2026-12-10)

Repository https://github.com/xsuchy/templated-dictionary (PyPI's home page for the project).
History from the 1.2 tag (`python-templated-dictionary-1.2-1`, `ad8f591cca`):
`11ecb712ac` "update releasers", then **`bcd90f0dafa365575c4b101e6f5d98c4ef4e4b69`**
"Use a sandboxed jinja2 environment" (2023-11-30, the fix; the seed's `upstream_fix`), then
`0740bd0ca8d487301881541028977d120f8b8933` "Make the TemplatedDictionary objects picklable"
(2023-12-11, OSV's `fixed` event). Both touch only `templated_dictionary/__init__.py`;
setup.py at bcd90f0 still says `version="1.2"`. The harvester picks 0740bd0 (the advisory's
boundary); the seed is not changed on this branch (datasets/ untouched).

## Not verified

- No image was built: the real `pip install` from the commit, the forced reinstall over a lock
  and the resolved.json commit check run only in `make test-slow` (Docker lock).
- Whether templated_dictionary's PoC stops firing on the commit.

## See also
- [[2026-12-10-unset-fixed-version]] - why the 4 seeds had no fixed_version
- [[2026-10-05-fixed-version-check]] - the earlier fixed-version runs
