---
title: Transitive pilot on PyYAML (CVE-2020-14343) - no affected case; whispers as a not_affected M
type: source
status: draft
sources: [../raw/2026-10-15-transitive-pilot-pyyaml/README.md, ../raw/2026-10-15-transitive-pilot-pyyaml/pinned_versions.txt, ../raw/2026-10-15-transitive-pilot-pyyaml/m_sink_check.txt]
updated: 2026-10-15
updated_by: claude
---

Second library of the #23 pilot ([[transitive-discovery]]), chosen to find an `affected` one-hop
case after ply gave a VCCA one ([[2026-10-14-transitive-pilot-ply]]). None found. One real M for a
`not_affected` case: **whispers 1.3.3-1.4.3 pins PyYAML ==5.3.1 and only ever calls `safe_load`**,
so every app installing it carries the vulnerable PyYAML without reaching FullLoader
(`vulnerable_code_not_in_execute_path`). No app (P) in that window could be found.

## L
GHSA-8q59-q68h-6hv4, reviewed: PyYAML < 5.4, fixed 5.4, CWE-20. Sink: `full_load`, `FullLoader`,
and on 5.1-5.3.1 a bare `yaml.load` (its default is FullLoader). Below 5.3.1 CVE-2020-1747 also
applies, so 5.3.1 is the clean target.

## Route 1: M's own metadata pins L
- Code search for PyYAML `==5.3.1` / `<5.4` in setup.py, setup.cfg, pyproject.toml: 228 repos, 92
  names on PyPI, 22 with deps.dev dependents. Most hits are forks or apps that reuse a name.
- Released metadata (deps.dev `:requirements` per version) caps PyYAML < 5.4 for three packages
  only: whispers 1.3.3-1.4.3 (14 releases, 2020-11-14 on), ocean-lib (22), OpenNMT-py 2.0.0-2.0.1.
- None calls the sink (`m_sink_check.txt`): whispers and OpenNMT-py use `safe_load`; whispers'
  multi-constructor is registered on `SafeLoader`; ocean-lib imports no YAML.
- whispers scans untrusted files (it is a secret scanner), so the attacker controls the data, and
  the safe loader is what keeps the CVE out: a clean VCNIEP, not a VCCA.

## Route 2: M's code calls the sink on its argument
- `return yaml.full_load(...)`, `Loader=yaml.FullLoader`, `full_load(stream|text|content)`,
  `class YAMLParser`: 840 repos, test paths dropped, ranked by stars.
- The libraries among them load configuration (Robot Framework variable files, py-junos-eznc
  tables, pyrallis, hbmqtt, elastalert2): the app's own files, a VCCA shape again. Those loading
  outside data (AutoGPT's forge file operations) are 2023 code on PyYAML 6, where FullLoader is fixed.

## P for whispers
Users of whispers as a library today (postleaks, Postlook, Fediseer projects) are on whispers 2.x
and PyYAML 6. The one 1.x pin, `whispers~=1.4.9` in cortex-xpanse-python-sdk's dev requirements,
is after the PyYAML pin ended and is a dev tool. GitHub code search only indexes default branches
as they are now, so 2020-21 users that have since upgraded are invisible.

## Findings for the method
- **The time window is the hard part.** L's vulnerable range, M's sink-calling versions and P's
  lock must overlap; for PyYAML that is 2019 to early 2021. Code search sees the present.
- **A library calling an unsafe parser on request data is rare.** Most library uses of a YAML
  loader are configuration; ply's was a cache file. Both pilots give `not_affected` real cases
  (VCCA, VCNIEP), not `affected` ones.
- **Metadata pins are a cheap M filter**, but most hits are forks; deps.dev's per-version
  requirements decide. deps.dev dependents count PyPI packages only, not GitHub apps.

## Open
- A historical source for P (commits or old lockfiles in the 2020-21 window), or another L whose
  sink processes data by nature (GitPython `clone_from` behind a wrapper, Jinja2 templates behind a
  templating library).

## See also
- [[transitive-discovery]] - the method
- [[2026-10-14-transitive-pilot-ply]] - the first pilot (VCCA)
