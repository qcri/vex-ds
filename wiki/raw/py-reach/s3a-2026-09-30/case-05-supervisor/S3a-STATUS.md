# Case 05 — home-assistant/supervisor + GitPython 3.1.29 (CVE-2022-24439) — S3a NOT COMPLETED

**Status: stopped before a dump was taken. No py-reach verdict exists for this case.**
Paused deliberately; the decision whether to continue is left to the user.

## What was done

| Step | Result |
|---|---|
| Clone @ `83265c4dc5b111a7ee57580ea4d25342c0f25598` in lab guest | done (`evidence/git-head.txt`) |
| Integrity | 436 tracked .py files fingerprinted; sha256 identical after install; `git status` clean |
| Dependencies | supervisor's own `requirements.txt` (25 exact `==` pins) → **gitpython 3.1.29** |
| Deviation 1 | `requirements.txt` pins only direct deps; transitive ones resolved to 2026 versions. `urllib3`/`requests` constrained to 1.26.13 / 2.28.1 (their Dec-2022 versions) because `docker 6.0.1` fails with urllib3 2.x (`Not supported URL scheme http+docker`). |
| Deviation 2 | `pip install -e .` fails on modern pip (version string is the placeholder `'DEV'`); the app is run from the checkout with `PYTHONPATH` instead, so the executing code is the clone. |
| System packages added to the guest | `libpulse0` (required at import), `docker.io` 26.1.3 (supervisor cannot initialise without a Docker socket) |
| First start attempt (no Docker) | process exits during initialisation: no Docker socket / urllib3 incompatibility |

## Lab side effects

- Installing Docker in the guest broke host → guest SSH (subnet clash); fixed by moving the guest's
  Docker bridge to `10.199.0.0/24`. See `../LAB-GOTCHA-docker-in-guest.md`.
- The VM was reset once (user-approved) during that recovery.
- `/data` was created in the guest (owned by `lab`) for supervisor's data directory.

## What S3a would still need

A successful start of the real Supervisor (`python -m supervisor`) in the guest, a benign
add-on repository added through its API, a dump of that process, then py-reach with
`--app supervisor --target git.repo.base.Repo.clone_from` and manual verification of the
unresolved hops (the clone runs through `sys_run_in_executor(functools.partial(...))`,
`store/git.py:98–101`, the same kind of hop py-reach could not follow in case 04).
