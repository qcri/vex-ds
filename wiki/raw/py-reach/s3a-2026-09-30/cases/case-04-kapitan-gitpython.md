# Case 04 — kapicorp/kapitan + GitPython (CVE-2022-24439) — **affected** ★ best candidate

| Field | Value |
|---|---|
| Application | `kapicorp/kapitan` — 1928 stars, active, not a fork |
| Vulnerable-state ref | `9921d31253f763a70097e985af0dee4b996a3069` (2023-01-14) |
| Tree sha | `33fdc6e996b0f7c873ff3c5b8a8c129261f26422` |
| Fix evidence | `079866284dda` — *"Bump gitpython from 3.1.24 to 3.1.30 (#921)"*, 2023-01-14 |
| CVE | CVE-2022-24439 / GHSA-hcpj-qp55-gfph |
| CWE (GHSA) | **CWE-20, CWE-94** → `taint_style` |
| Vulnerable range | `<= 3.1.29`, first patched `3.1.30` |
| Library as pinned | `requirements.txt:63` → `gitpython==3.1.24` — an **exact pin inside the vulnerable range** |
| Shape | `P → L` (direct dependency) |

## Criterion check (issue #5, step 1) — all four PASS

| # | Criterion | Evidence |
|---|---|---|
| 1 | CWE maps to a supported category | CWE-94 ∈ `cwe_categories.yaml: taint_style` |
| 2 | Project uses the vulnerable library | `gitpython==3.1.24` pinned; `from git import Repo` (`kapitan/dependency_manager/base.py:16`) |
| 3 | Vulnerability was addressed | Dependabot bump `079866284dda`, 3.1.24 → 3.1.30 (the first patched version) |
| 4 | Vulnerable function reachable | Sink present and on a live path — see below. **py-reach not yet run** (see caveat) |

## Sink and taint path

    kapitan/targets.py:131                  fetch_dependencies(output_path, target_objs, dep_cache_dir, force_fetch, pool)
    kapitan/dependency_manager/base.py:47     dependencies = target_obj["dependencies"]        <-- SOURCE: inventory YAML
    kapitan/dependency_manager/base.py:51         source_uri = item["source"]                  <-- no sanitisation anywhere
    kapitan/dependency_manager/base.py:85     git_worker = partial(fetch_git_dependency, save_dir=save_dir, force=force)
    kapitan/dependency_manager/base.py:99       source, deps = dep_mapping
    kapitan/dependency_manager/base.py:104      fetch_git_source(source, cached_repo_path, item_type)
    kapitan/dependency_manager/base.py:141          Repo.clone_from(source, save_dir)          <-- c.loc

`source` is the `source:` field of a **dependency declared in the inventory YAML**.
`kapitan/remoteinventory/fetch.py:72` reaches the same sink for *remote inventories*, so a
kapitan run over a third-party inventory drives an attacker-chosen string into `clone_from`.

CVE-2022-24439 is exactly this: GitPython passed the URL to `git clone` unsanitised, so an
`ext::sh -c <cmd>` URL executes `<cmd>`.

## Why this is the strongest candidate

- The sink is *the reason* kapitan depends on GitPython — not a transitive pin it never calls
  (contrast Case 03, where four apps bumped Pillow and none call `ImageMath`).
- The pin is an exact `==` inside the vulnerable range, so the lockfile is honest with no
  `library_pin` override needed: `app.library_pin: gitpython==3.1.24`.
- The fix mutation is a one-token change: `gitpython==3.1.30`.
- **Witness: `filesystem`.** The canonical payload
  `ext::sh -c touch% /tmp/vexds_pwned` leaves a file — `VDynSpec.witness: filesystem`
  needs no new machinery.
- **Transport: `argv` or `file`.** kapitan is a CLI (`kapitan compile`) reading an inventory
  from disk, so `PocSpec.transport: file`/`argv` covers it. **No MCP-stdio blocker**
  (contrast Case 01).

## Suggested seed skeleton

    category: taint_style
    library: {purl: "pkg:pypi/gitpython", version: "3.1.24"}
    cve:
      id: CVE-2022-24439
      cwe: [CWE-94]
      location: {module: git, symbol: Repo.clone_from, fq_call: Repo.clone_from,
                 reach_via: ["dependency_manager.base.fetch_git_source"], transitive: true}
      exploit: {kind: argument_injection, expected_effect: arbitrary_code_execution,
                canonical_payload: "ext::sh -c touch% /tmp/vexds_pwned"}
    app:
      source: <clone of kapicorp/kapitan @ 9921d31253f7>
      library_pin: gitpython==3.1.24
    verification:
      v_dyn: {library_reach_file: git, library_reach_function: clone_from,
              require_library_reach: true, witness: filesystem}

## Caveat

Criterion 4 is met here by **static evidence** (pin + import + call site + a traced caller
chain), not by a py-reach run. py-reach needs a memory image of the live process and its
11-stage lab; that was not run for this case. Marked `REACH-STATIC` in `SUMMARY.md`.
