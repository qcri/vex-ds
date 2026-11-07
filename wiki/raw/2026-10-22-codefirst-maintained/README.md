# Code-first with the maintained bar: pyarrow (CVE-2023-47248), 2026-10-22

`vexds crawl codefirst --library pyarrow` (all pages, up to 1,000 per query; dependency files read for repos with
10+ stars; bar 50+ stars, a push within 365 days, not archived; `funnel.json`, `codefirst.jsonl.gz` with stars,
last push, archived and pins of every repo).

| Step | Repos |
|---|---|
| a file with an upload and `read_parquet`/`read_feather` (7 queries, 2,714 files) | 1,580 |
| 10+ stars (dependency files read) | 85 |
| maintained under the bar | 27 |
| an exact pin or lock of pyarrow < 14.0.1 today | **0** (`candidates.json` is empty) |

The vulnerable pins are all below the bar (one-shot-learning/shots 37 stars, gyan42 19, argmaxml 15, ml4ai/skema 12).
Above it, apps pin a current pyarrow (19 to 25) or none at all, getting it through pandas or streamlit, so a fresh
install takes a fixed release. The CVE is from November 2023: a maintained project is no longer vulnerable today.
At a commit before then, an app that gets pyarrow through pandas resolved a vulnerable one: the case for stage 3
(the version at a commit). Asked on #23 whether a maintained project at a past commit counts.
