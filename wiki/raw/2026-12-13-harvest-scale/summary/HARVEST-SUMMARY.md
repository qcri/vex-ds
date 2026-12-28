# Harvest scale test: time and cost to 20 / 50 / 100 accepted CVEs (2026-12-13)

Full harvester (`--format v2 --judge --recipe --transitive`), PR #183 @ f5244de0, model claude-opus-4-6 (Foundry),
cold caches, ranked list (OSV PyPI, CVE year >= 2025, one CVE per package, random.Random(20261213)).
Accepted = disposition eligible + valid v2 seed. Times are harvest time (lock waits excluded). Cost at Opus 4.6 list.

| Milestone | CVEs harvested | Accepted | Harvest time | LLM calls | LLM cost |
|---|---|---|---|---|---|
| 20  | 40  | 22  | 55 min  | 59  | $1.53 |
| 50  | 100 | 55  | 147 min | 217 | $3.64 |
| 100 | 190 | 103 | 322 min | 414 | $7.41 |

- Per accepted CVE: ~3.1 min, ~$0.072. Acceptance rate ~54% throughout.
- 190 harvested: 104 eligible (103 with a valid v2 seed), 84 rejected_buildable, 1 incomplete, 1 crash
  (IncompleteRead on a 75 MB download, CVE-2026-33045), 1 skipped "no fix".
- 0 LLM errors (no rate limiting on the shared key), 0 GitHub 403 (gh token from batch b031 on), NVD timeouts
  only in the first batch (3), all but one recovered by the retry.
- Tokens 839k in / 129k out (judge 172 calls, recipe 242).
- Accepted CWE mix: 22 x42, 918 x14, 94 x12, 79 x12, 502 x10, 78 x6, 89 x6, others x1-2.
