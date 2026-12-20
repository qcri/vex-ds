# Step 20 harvest (2026-12-13, 14:37-15:08 +03)

Command: `vexds seed harvest --format v2 --judge --recipe --transitive` on PR #183 @ f5244de0, judge/recipe model
claude-opus-4-6 (Foundry), cold advisory/resolve caches, Docker images fresh (docker-fresh.sh), nice 10.

- Wall 30:53 (1853 s): 93 s/CVE mean, 74 s median; open-webui alone 559 s (image build). CPU 28 s.
- LLM: 46 calls (20 judge, 26 recipe), 113.0k in / 12.3k out tokens, 373 s.
  Cost $0.87 at Opus 4.6 list ($5/$25 per Mtok); Sonnet 4.6 would be $0.52 ($3/$15).
- Rest: ~1480 s network + Docker. Network alone ~13 s/CVE (smoke test without Docker/LLM), so Docker ~1200 s, ~65% (estimate).
- Outcomes: 9 eligible, 8 rejected_buildable (4 raw-sink c.api: msmcp-azure yaml.load, fickling pickle.loads,
  picklescan pickle.load, open-webui aiohttp; 4 low-confidence c.api: dosage, ckan, PlaywrightCapture, openhands-ai),
  3 incomplete (NVD TimeoutError: tornado, potato-annotation, cadwyn; harvest again).
- Recipe verified 6/20 (hydra-core, tornado, GitPython, dagster, octoprint, datasets); 5 of the 9 eligible.
- 0 skipped for "no fix" (the selection already required a fixed release).
- v2 seeds written 20, valid 19 (msmcp-azure: affected_version null); transitive written 19.
