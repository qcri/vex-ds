# Code-first crawl, rerun with the #65 review fixes (2026-11-02)

The four crawls of `raw/2026-10-22-codefirst-maintained/` (pyarrow) and `raw/2026-10-25-codefirst-reading/`
(pyjwt, fsspec, fsspec-services), redone with Mohannad's three fixes from the #65 review:

1. hits in a committed `site-packages/` or `dist-packages/` are dropped (the library's own code, not the app's);
   a repo left with no hit is counted as `vendored_only_repos`, not crawled;
2. pip-compile `--generate-hashes` files are read (continuation lines joined, `--hash` options dropped);
3. bot commits (dependabot, renovate, github-actions, any `[bot]` account) do not count towards "maintained".

Same searches, same cache (`~/.cache/vexds-crawl`), the rule judged on the original dates
(`vexds crawl codefirst --on 2026-10-25`, pyarrow `--on 2026-10-22`). 27 GitHub calls were new: the 3 pyjwt
repos below whose repo lookup had failed on 10-25, so their facts are from 2026-11-02.

| Crawl | Repos found | Maintained (deps checked) | With a pin | Vulnerable and maintained | Repos only in site-packages |
|---|---|---|---|---|---|
| pyjwt | 2,415 → 1,275 | 1,029 → 818 | 251 → 248 | 171 → 167 | 1,140 |
| fsspec | 1,496 → 278 | 238 → 127 | 33 → 30 | 22 → 19 | 1,218 |
| fsspec-services | 1,050 → 825 | 584 → 567 | 110 → 110 | 50 → 50 | 225 |
| pyarrow | 1,580 → 1,559 | 560 → 554 | 120 → 120 | 1 → 1 | 21 |

Where the candidates moved:

- pyjwt, 171 → 167: −13 repos whose hits were all in a committed virtualenv (the 13 `jku` hits of the 10-25
  reading); +6 pins found only in hashed requirement files (`--hash` lines; the old parser read no pin);
  +3 repos whose GitHub repo lookup failed on 10-25 (no data then; maintained now).
- fsspec, 22 → 19: −3 repos whose hits were all in a committed virtualenv.
- fsspec-services and pyarrow: unchanged.
- The bot rule took 4 (pyjwt), 1, 3 and 2 repos out of "maintained"; none of them had a vulnerable pin.

Files per crawl: `funnel.json`, `candidates.json` (vulnerable and maintained), `codefirst.jsonl.gz` (every repo).
