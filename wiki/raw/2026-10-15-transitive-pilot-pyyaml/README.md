# Transitive pilot on PyYAML (CVE-2020-14343), 2026-10-15

Second library for issue #23, looking for an `affected` one-hop case (ply gave a VCCA one).
L: GHSA-8q59-q68h-6hv4 (reviewed), PyYAML < 5.4, fixed 5.4; sink `full_load`, `FullLoader`, and on
5.1-5.3.1 a bare `yaml.load` (default FullLoader). Below 5.3.1 CVE-2020-1747 also applies.

| File | What |
|---|---|
| `scripts/search.sh` | GitHub code search, 100 per page, 7 s apart |
| `code_search_results.json` | every query: total count and (repo, path) hits; no code |
| `candidates_M_pins.json` | 228 repos whose setup.py / setup.cfg / pyproject.toml pin PyYAML ==5.3.1 or <5.4: package name, deps.dev dependents (`scripts/candidates.py`) |
| `pinned_versions.txt` | released versions whose published requirements cap PyYAML < 5.4, with deps.dev dependents (`scripts/pinned_versions.py`) |
| `sink_repos_50stars.json`, `sink_repos2_50stars.json` | repos with a `return yaml.full_load(...)` / FullLoader sink outside tests, >= 50 stars (`scripts/rank.py`) |
| `m_sink_check.txt` | every YAML load in the pinned releases of whispers, OpenNMT-py, ocean-lib (wheels from PyPI, grepped, not installed) |

## Result
- Route 1 (M pins L): 228 repos, 92 names on PyPI, 3 packages whose released metadata caps PyYAML
  < 5.4: whispers 1.3.3-1.4.3 (`==5.3.1`, Nov 2020 - 2021), ocean-lib (22 releases), OpenNMT-py
  2.0.0-2.0.1. None calls the sink: whispers and OpenNMT-py use `safe_load` only (whispers adds a
  multi-constructor to `SafeLoader`), ocean-lib loads no YAML.
- Route 2 (M's code calls the sink): 840 repos from 10 queries. The libraries among them
  (robotframework variable files, py-junos-eznc tables, pyrallis, hbmqtt, elastalert2) load
  configuration; the ones loading outside data are from 2023, on PyYAML 6.
- P for whispers: today's users of whispers as a library (postleaks, Postlook, Fediseer projects)
  are on whispers 2.x and PyYAML 6; the one 1.x pin (`~=1.4.9`, cortex-xpanse SDK, a dev tool) is
  after the PyYAML pin. Code search only sees default branches as they are now.
