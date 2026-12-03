# Screen: pdfminer.six CVE-2025-64512 in real apps, reached in 3 or more hops

Context: VEX-DS (a research dataset of vulnerable/not-vulnerable programs, verified by running an exploit in a local
sandbox) wants more real-world apps whose route to the vulnerable library has MORE than one intermediate package
(app -> M1 -> M2 -> L). Earlier screens rejected such leads because the paper keeps to 2 hops; now we want them.
This is a READ-ONLY screen: you read code and write verdicts. Authorized: past commits of maintained apps, and live
apps (disclosed to their owners afterwards), may later be run LOCALLY only; nothing is ever sent to a deployment or
to the owners, and you run nothing.

## The bug
pdfminer.six < 20251107: `pdfminer.cmapdb.CMapDB._load_data(name)` unpickles `<CMAP_PATH>/<name>.pickle.gz`, where the
name comes from the PDF (a font's `/Encoding` CMap name), and a name with path parts escapes the cmap folder. So an
attacker who can (a) place a gzip-pickle file at a path they know on the server and (b) make the app parse a PDF
whose CMap name points at that file, runs code when the PDF's text is extracted. (a) is usually an upload stored
under the CLIENT's file name (or another attacker-known name); random/uuid names, deleted-after-parse files,
extension whitelists that block `.pickle.gz`/`.gz`, or in-memory parsing block it. Worked examples (admitted, 2
hops: app -> pdfplumber -> pdfminer): ~/vexds-work/realapps/NOTES.md lines 160-190 (App C, App B),
and the earlier screens ~/vexds-work/screen-pdfminer-2026-11-05/REPORT.md, ~/vexds-work/screen-pdfminer-wrappers-2026-11-12/REPORT.md
and ~/vexds-work/screen-pdfminer-saved-2026-11-12/ (read them first for the standard of evidence and the pitfalls).

## 3-hop shapes to look for (count packages from the app's own code to pdfminer, pdfminer included)
- app -> langchain_community `PDFPlumberLoader` -> pdfplumber -> pdfminer (3)
- app -> langchain_community `UnstructuredPDFLoader` / `UnstructuredFileLoader` -> unstructured -> pdfminer (3)
- app -> llama_index / haystack / other loaders -> pdfplumber or unstructured or pdfminer-wrapping libs -> pdfminer (3+)
- app -> markitdown? (2: markitdown calls pdfminer directly) - record but it is 2 hops.
Count from the code, frame by frame with file:line (installed package versions at the app's pin), not from the lockfile.

## Leads
1. App C (App C, ~/vexds-work/realapps/<App C clone> and the staged copy under
   ~/vexds-work/realapps/<App C staged>/): its upload path create_document -> vector_database.index_pdf ->
   langchain PDFPlumberLoader -> pdfplumber -> pdfminer fired the exploit on 2026-11-06 (NOTES.md ~line 177). Work out
   what a seed for THAT route would need (entry point, request, reach_via, whether the 2-hop risk-analysis path can be
   kept out, as the 2-hop sample kept the 3-hop path out), with file:line. It is a live app.
2. The PDFPlumberLoader / Unstructured leads the earlier screens set aside as "3 hops": grep their verdict files and
   search data (screen-pdfminer-2026-11-05/search/, its clones/ e.g. easy-physics-snu_physics-tutor, pt287_PTPMMNM,
   blas1n_metacode_study; screen-pdfminer-wrappers-2026-11-12: EddyGiusepe/Exploring_..., xiaomingtx12/niceagent;
   ~/vexds-work/crawl-transitive-2026-11-04/pdfminer-uploads, crawl-transitive-2026-11-12/pdfminer-wrappers and
   pdfminer-saved-uploads). Re-judge each for 3 hops.
3. The "~25 unpinned search leads that could work at a pre-2025-11-07 commit, not screened" of the 2026-11-05 screen,
   if you can identify them from its search data.
4. If time allows: a few new leads from the crawl data already on disk (search results under the crawl folders);
   do not run new GitHub searches beyond a handful (rate limits; use `gh` only if needed).

## For each repo, decide
1. An APP (web service/API, bot, server, worker taking outside input), not a tutorial, notebook or library?
2. At a commit pinning pdfminer.six < 20251107 (record the commit and the pins of pdfminer.six, pdfplumber,
   langchain(-community)/unstructured): can an outside attacker (a) place the pickle at a known path and (b) get a PDF
   parsed through the 3-hop chain? Route with file:line, HOP COUNT, auth needed.
3. Runnable in a sandbox (Python version, services at start: DB, vector store, cloud keys; LLM calls that would have
   to be stubbed before the parse)? Note what the parse needs to happen BEFORE any LLM call.
Verdict: STRONG-3 (3+ hops, both conditions, runnable), STRONG-2, MAYBE (one open question: say which), NO (why).

## Rules
- Clone with `git clone --filter=blob:limit=200k <url> ~/vexds-work/realapps/<owner>__<name>` (reuse if present;
  use a `git worktree` for another commit so existing clones are not changed). Never clone into /tmp. Read only: do
  not edit tracked files in existing clones, do not run Docker, do not install packages, do not run apps or exploits,
  do not contact any deployment or owner.
- Live apps: refer to App C by that alias in REPORT.md; repo names of other leads are fine in the verdict files.
- One file per repo: ~/vexds-work/screen-pdfminer-deep-2026-12-02/<owner>__<name>.md (verdict on line 1, then evidence).
- REPORT.md at the end: table `repo | commit | VERDICT | hops | route (<=25 words) | live?`, STRONG first.
- Final answer: the STRONG and MAYBE lines, App C's 3-hop seed requirements in 5-10 lines, and counts per verdict.
