---
topic: real apps beyond the paper's set (three-hop titiler-eopf, unmaintained fillet-flask) and leads for more
status: open
owner:
created: 2026-12-03
branch: claude/realworld-deep (and claude/realworld-unmaintained)
---

Cathrine is on break from 2026-12-03. Nothing here blocks the paper: both sets are outside its real-world set
(two hops, maintained apps). The repo is private; these apps are **not to be published or shared**.

## Goal
Keep the real apps that the pipeline admits but the paper's rules leave out, so the results are not lost, and
note where more could come from.

## Current state (what is done, what is verified)
- **realworld-deep** (branch `claude/realworld-deep`, no PR): titiler-eopf 208a4ce, app -> titiler.xarray -> zarr
  -> fsspec (3 hops), CVE-2026-104851. Admitted in build-12b (local branches), then twice on main's code (r1, r2 on
  2026-12-02). r2 builds every mutation form; the build refuses all four for reasons of the app (listed in
  `datasets/realworld-deep/README.md`). Seed v2 in `datasets/realworld-deep/spec/seeds/`.
- **realworld-unmaintained** (branch `claude/realworld-unmaintained` 6c7a664b, no PR): fillet-flask 042bf08,
  app -> pandas.read_parquet -> pyarrow (2 hops), CVE-2023-47248, admitted 2026-12-03 (run 3; 3 in D, 3 in D_obf).
  It fails only the maintained rule (last push 2022).
- **Archives** (team access, not in git): `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/`,
  folders `realworld-deep/titiler-eopf-208a4ce/` and `realworld-unmaintained/fillet-flask-042bf08/`;
  `README.md` and `SHA256SUMS` at the root (`sha256sum -c SHA256SUMS` passed 2026-12-03).
- **Screens of 2026-12-02**: `wiki/raw/2026-12-02-realworld-screens/` (redacted), summary in
  `wiki/sources/2026-12-02-realworld-deep.md`.
- No NAT or OWASP run on either set.

## Next steps (all optional)
1. If wanted as PRs: open one per branch against main. `wiki/log.md` and `wiki/index.md` will conflict with main
   (every open PR appends there); resolve by keeping both entries.
2. Leads for more three-hop apps: App C's upload route (langchain PDFPlumberLoader -> pdfplumber -> pdfminer) as a
   separate three-hop sample; apps that pass a request URL to titiler.xarray `FsReader` / `fs_open_dataset` without
   a scheme check (a new crawl target); niteshchavan/RAG_Application (MAYBE, unmaintained).
3. More unmaintained two-hop apps: the other STRONG leads of the simple-transitive screen (DataQualityTool 59448fb,
   luna-waystation e959bf1, wizledger 8853bb4).
4. titiler-eopf mutants: VCNP needs `vulnerable_functions` in the seed, added by a pipeline tool (harvester), not
   by hand (rule: no human in the pipeline). The harvester does not fill it for this CVE yet.

## Gotchas / do not repeat
- Build runs of real apps stay out of git (`.gitignore` lines 77-89, #107 review); archive them on the shared disk.
- Live apps are App A-D only, never by name or commit, in anything committed.
- `vexds realism` raises PermissionError on the read-only frozen datasets: run it on a writable copy.
- Use Docker from one code version at a time: the harness image tag is shared between worktrees.

## Relevant wiki pages and files
- `wiki/sources/2026-12-02-realworld-deep.md`, `datasets/realworld-deep/README.md`
- `datasets/realworld-unmaintained/README.md` (on `claude/realworld-unmaintained`)
- `wiki/raw/2026-12-02-realworld-screens/README.md`
