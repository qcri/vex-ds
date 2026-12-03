# Screen: fsspec CVE-2026-104851 (GHSA-27vj-qcqg-25rc), real apps reaching fsspec in 3 or more hops

Context: VEX-DS (a research dataset of vulnerable/not-vulnerable programs, verified by running an exploit in a
local sandbox) has one admitted real-world app whose call path to the vulnerable library has MORE than one
intermediate package: titiler-eopf 208a4ce, app -> titiler.xarray -> zarr (FsspecStore.from_url) ->
fsspec.url_to_fs. We want more such cases. This is a READ-ONLY screen: you read code and write verdicts.
Authorized: past commits of maintained apps may later be run LOCALLY only; nothing is ever sent to a live
deployment or to the owners, and you run nothing.

## The bug (same as the earlier screen: ~/vexds-work/screen-fsspec-2026-11-05/BRIEF.md, read it first)
fsspec >=0.9.0,<2026.6.0: `fsspec.implementations.reference.ReferenceFileSystem` renders fields of a Kerchunk
reference JSON with unrestricted `jinja2.Template(...).render(...)` (`_process_gen`, `_process_templates`,
`_render_jinja` in fsspec/implementations/reference.py). A reference document the ATTACKER controls (inline, or
fetched from an attacker URL) executes Python when the reference filesystem is opened. Ways in:
- a chained URL `reference::http://attacker/ref.json` reaching `fsspec.url_to_fs` / `fsspec.open` /
  `fsspec.filesystem` / zarr `FsspecStore.from_url` / xarray `open_dataset(..., engine="zarr")` / `open_zarr`;
- `xarray.open_dataset(<attacker url or dict>, engine="kerchunk")`, `fsspec.filesystem("reference", fo=<attacker>)`.
Worked example (admitted): ~/vexds-work/realapps/NOTES.md lines 20-45 (titiler-eopf, route /dataset/keys?url=).
The earlier screen's 32 verdict files in ~/vexds-work/screen-fsspec-2026-11-05/ show the standard of evidence.

## Hops (the point of this screen)
Count the packages on the call path from the app's own code to the fsspec function that renders the template,
fsspec included: app calls fsspec itself = 1 hop; app -> M -> fsspec = 2 hops; app -> M1 -> M2 -> fsspec = 3 hops
(titiler-eopf: titiler.xarray, zarr, fsspec). Count from the code, frame by frame with file:line, not from the
lockfile's "required by". An app's own package and its own sub-packages are the app, not a hop (a monorepo's
`titiler.application` calling its sibling `titiler.xarray` from the SAME repo: say so explicitly, and count
`titiler.xarray` as a hop only if it is installed as a separate distribution at that commit). Report the hop
count of every route you find; we want 3 or more, but record 2-hop routes too.

## Your repos
leads.json in this folder: "past" (3 repos; past_pin.commit pins an affected fsspec at a past commit; screen
these first) and "current" (48 repos whose CURRENT default branch pins an affected fsspec; these are live).
Skip a repo already screened in ~/vexds-work/screen-fsspec-2026-11-05/ (none should be).
For titiler-multidim: VEX-DS already admitted it at 1f31282 on a 1-hop route (GET /variables with a client
`reference` -> fsspec.filesystem("reference")). Look for a DIFFERENT route at the leads' commit that goes through
titiler.xarray/zarr.

## For each repo, decide
1. Is it an APP (web service/API, server, or a CLI/worker that takes outside input), not just a library,
   notebook, example or test?
2. At the commit (past_pin.commit for "past"; the default branch head for "current", record its sha): does input
   an attacker could control in a normal deployment (HTTP param/body, uploaded file, a URL a user submits, a queue
   message) reach one of the sinks above, with the attacker choosing the URL/protocol (so `reference::` or a ref
   document) and no check that blocks it? Give the route and the full call chain with file:line, and the HOP COUNT.
   Note auth needed.
3. Runnable in a sandbox? Python version, heavy deps, services or cloud credentials needed at start. The fsspec
   version pinned at that commit.
Verdict: STRONG-3 (3+ hops, route found, attacker picks the URL, runnable), STRONG-2 (same, 2 hops), STRONG-1,
MAYBE (one open question: say which), NO (why).

## Rules
- Clone with `git clone --filter=blob:limit=200k <url> ~/vexds-work/realapps/<owner>__<name>` (reuse if present;
  then `git fetch` and `git checkout <commit>` in that clone, or a `git worktree` if the clone is in use). Never
  clone into /tmp. Read only: do not edit tracked files in existing clones, do not run Docker, do not install
  packages, do not run the apps or any exploit, do not contact any deployment or owner.
- Write one file per repo: ~/vexds-work/screen-fsspec-deep-2026-12-02/<owner>__<name>.md (verdict on line 1,
  then the evidence). Be exact: only claim a route you read in the code at that commit.
- Write REPORT.md in this folder at the end: a table `repo | past/current | commit | VERDICT | hops | route
  (<=25 words)`, STRONG ones first.
- Final answer: the STRONG and MAYBE lines only, plus counts per verdict.
