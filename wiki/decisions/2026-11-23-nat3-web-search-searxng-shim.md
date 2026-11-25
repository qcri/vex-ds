---
title: nat3 web search through a self-hosted SearXNG and a Tavily-compatible shim
type: decision
status: draft
sources: [../../configs/generators.yml, ../../configs/nat/searxng/compose.yml, ../../configs/nat/searxng/settings.yml, ../../src/vexds/evaluate/generators/nat3/tavily_shim.py, ../../src/vexds/evaluate/generators/nat3/runner.py, ../../src/vexds/evaluate/generators/nat3/README.md]
updated: 2026-11-23
updated_by: claude (e9, for vex-ds-v4-53)
---

**Decision (2026-11-23, to be confirmed in review).** A new registry entry,
`nat3-cisa-gemma4-26b-a4b-searxng`, gives NAT web search without a Tavily API key. It is
`nat3-cisa-gemma4-26b-a4b` (same blueprint at 501a448, config, Gemma model and server) with
search through a self-hosted SearXNG. A small Tavily-compatible shim, `nat3/tavily_shim.py`,
sits in front of SearXNG, and NAT reaches it through its own `TAVILY_API_BASE_URL`. The
blueprint is not changed. The existing entry keeps its `generator_version` ("no web search"),
so the rows already stored stay attributable to it.

## Why not paid Tavily

- No key is needed, so any machine can run the entry, with no account and no cost per query.
- Tavily's terms allow one free account per person, so one free key cannot be shared
  across the team or across parallel runs (https://tavily.com/terms §4.1, "one per Customer";
  checked 2026-11-23). A full Gemma rerun needs about 13,700 credits, about 14 free 1,000-credit keys.
- The Gemma runs had no search at all. NAT's `web_search` answered "No web search:
  TAVILY_API_KEY is not set" (`vuln_analysis/tools/web_tools.py:169-170` in
  `vuln-analysis:pr218-501a448`). In one no-search run Gemma called `web_search` 541 times
  on one sample, until the 600 s stage timeout.

## How

- NAT builds `TavilyClient(api_key=TAVILY_API_KEY, api_base_url=TAVILY_API_BASE_URL)`
  (`web_tools.py:114-123`, tavily-python 0.7.23).
  - `web_search` posts `{query, search_depth: advanced, max_results: 5}` to `/search` and
    reads `results[].url` and `.content`.
  - `web_fetch` posts `{urls: [url]}` to `/extract` and reads `results[0].raw_content`. On
    an error it falls back to its own httpx fetch.
  - The shim implements those two endpoints, plus `GET /usage`.
- SearXNG: `searxng/searxng:2026.11.9-57ff753ad@sha256:287af61f…` with its default engines,
  JSON output on and English as the default language (`configs/nat/searxng/settings.yml`).
  Both containers sit on `vexds-llm`, the network of the vexds-vllm server.
- The registry entry's new `env:` block passes settings by value. It gives each sample run
  its own dummy key, `vexds-<opaque>-<nonce>`.
  - The shim caps each key at 40 searches and 40 extracts. A refused call gets HTTP 429,
    and NAT reports that to the agent as a failed search.
  - The shim paces all upstream searches to one a second.
  - It drops results that have no host, such as the `http:///go/v1/...` links some Brave
    results come back with.
- Every call is logged to `results/tavily-shim/queries.jsonl`: time, key, query or URLs,
  number of results, status. The log is there to check for answer leaks; the run's
  `manifest.json` maps each opaque id to its sample.
- `requires_containers:` makes preflight refuse to run while SearXNG or the shim is down.
  That way no row of this entry is ever scored without search.

## For the paper

The search engine is **not** the blueprint's default. The blueprint uses Tavily (advanced
depth, about 5 results with extracted content). This entry uses SearXNG metasearch, which
gives the engine snippets as `content`, plus the shim's own page fetch. Any result from
this entry must say that. It should also say that the engines answer in their own way
over time, so search results are not reproducible bit for bit. The query log is kept for
that reason.

## Smoke test (2026-11-23)

The entry was run on one sample of a scratch copy of `rebuild-2026-11-22/synthetic-direct`:
`vexds-20261122-3a8ee5` (banks, CVE-2026-44209). It took 86 s, with rc=0.

- NAT made 5 `web_search` calls and 1 `web_fetch`. Every call answered 200 with 5 results
  (opencve, SentinelOne, the GitHub advisory GHSA-gphh-9q3h-jgpp, a CISA bulletin).
- No "TAVILY_API_KEY is not set" appeared.
- The verdict was affected/none, mapped to affected; truth is affected.

## See also
- [[2026-11-19-nat3-cisa-pr218-and-run-command]] - the entry this one copies
- [[2026-11-11-nat-redesign]] - nat3 design
