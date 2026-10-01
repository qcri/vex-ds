# Case 06 — nautobot/nautobot + GitPython (CVE-2022-24439) — **affected**

| Field | Value |
|---|---|
| Application | `nautobot/nautobot` — 1616 stars; "Network Source of Truth & Network Automation Platform" |
| Vulnerable-state ref | `13aff79f9a74b635d6db30c781409cb9cd993e10` (2023-01-13) |
| Fix evidence | `a3dce17496b6` — *"Bump gitpython from 3.1.29 to 3.1.30 (#3082)"*, 2023-01-13 |
| CVE / CWE | CVE-2022-24439 — **CWE-20, CWE-94** → `taint_style` |
| Library as pinned | `pyproject.toml:95` → `GitPython = "~3.1.29"` — a caret/tilde range whose **resolved** version is vulnerable |

## Criterion check — all four PASS

| # | Criterion | Evidence |
|---|---|---|
| 1 | CWE maps | CWE-94 → `taint_style` |
| 2 | Uses the library | `nautobot/utilities/git.py` wraps GitPython in a `GitRepo` helper |
| 3 | Addressed | Bump `a3dce17496b6` to 3.1.30 |
| 4 | Reachable | Sink on the Git-datasource path — below. **py-reach not run** (`REACH-STATIC`) |

## Sink and taint path

    nautobot/extras/datasources/git.py:278   repo_helper = GitRepo(to_path, from_url)
    nautobot/utilities/git.py:57             class GitRepo.__init__(self, path, url, clone_initially=True)
    nautobot/utilities/git.py:65                 self.repo = Repo.clone_from(url, to_path=path)   <-- c.loc

`from_url` is the `remote_url` of a **`GitRepository` record created by a Nautobot user**
through the web UI or REST API — Nautobot's "Git as a data source" feature. The taint source
is an authenticated user with permission to add a data source.

## Difference from Cases 04 and 05

The pin is a **range** (`~3.1.29`), not an `==`. That makes this the one case of the three
where `AppSpec.library_pin` is doing real work: the lockfile must be generated and then
`gitpython==3.1.29` forced, exactly the pattern the `banks` seed comment describes.

It is also a useful *contrast* sample: same CVE, same sink, three different applications and
three different taint sources (inventory YAML, add-on store URL, database record). If the
paper wants one CVE exercised across several real apps, CVE-2022-24439 gives three.

## Notes

- Witness `filesystem`, payload `ext::sh -c touch% /tmp/vexds_pwned`.
- Django app: needs a database to stand up. Heaviest of the three GitPython cases.
