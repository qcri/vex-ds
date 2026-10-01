# Case 02 — python-docx-template + jinja2 (CVE-2024-22195) — **not_affected**

| Field | Value |
|---|---|
| Application | `elapouya/python-docx-template` (2635 stars) |
| Vulnerable-state ref | `d43c6debbf40c6526862e5298adf030b767c95f2` (2023-05-08) |
| Fix evidence | `24de22bfc6c67d3f959f6715e0c15a691019314c` (2024-02-10), *"regen pipfile.lock with newer jinja2 dependency version"*, touching `Pipfile.lock` only — jinja2 **3.1.2 → 3.1.3** |
| CVE | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95, **CWE-79** → `taint_style` |
| Vulnerable range | `< 3.1.3`, first patched `3.1.3` |
| Source of the pair | `lib-db` MCP catalog (`repos.patch_commit_sha`) — the only row in that catalog carrying a recorded bump |

## Criterion check

| # | Criterion | Verdict |
|---|---|---|
| 1 | CWE maps to a supported category | PASS — CWE-79 → `taint_style` |
| 2 | GitHub project uses the vulnerable library | PASS — jinja2 pinned in `Pipfile.lock`, imported in `docxtpl/template.py:19` |
| 3 | Evidence the vulnerability was addressed | **PASS — strongest of any case found**: a single-file lockfile bump, exact sha and date |
| 4 | Vulnerable function reachable | **FAIL** |

## Why criterion 4 fails

CVE-2024-22195 is in jinja2's `xmlattr` filter (`jinja2.filters.do_xmlattr`). The
string `xmlattr` does not occur anywhere in the repository at the pre-bump ref.
The app's jinja2 surface is `Environment`, `Template`, `meta` and
`exceptions.TemplateError` (`docxtpl/template.py:19-20`).

    $ grep -rn xmlattr <clone>          # no output

## Verdict

A clean **`not_affected` / `vulnerable_code_not_in_execute_path`** real-world sample,
with unusually crisp fix evidence. It is *not* usable as an `affected` sample, and it
has no V_dyn witness in any case: CWE-79 produces neither a filesystem artefact nor an
SSRF canary, so `VDynSpec.witness` has no value that fits.

Recommend keeping it on the same shelf as docling-serve CVE-2026-24009 — a real
not_affected candidate, blocked on the same missing witness machinery.
