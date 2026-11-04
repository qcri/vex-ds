---
title: A file-format CVE cannot pass the PoC audit (pyarrow CVE-2023-47248 on a real app)
type: source
status: draft
sources: [../raw/2026-10-21-real-app-convolve-pyarrow/README.md, ../raw/2026-10-21-transitive-crawl-pilot/harmless-runs-direct/README.md]
updated: 2026-10-21
updated_by: claude
---

The first real app from the transitive crawl run through the pipeline with a **generated** PoC (`vexds synth --target
poc --app-from`, then `vexds build` staging the app): hemanthm1234/Convolve, a Flask app whose `/api/upload` passes the
uploaded file to `pandas.read_parquet`, pinned to pyarrow 13.0.0. Live project: local only, disclosure rule (#23).

## What happened
- The upload reaches pyarrow's reader (`library_reach` triggered), as the harmless run had shown.
- **Not admitted.** The effect did not occur (`fs_region`), and the PoC audit failed (`poc_client`: a `ctypes.dlopen`).
- V_spec failed on a seed error: the call is matched after resolving import aliases, so it is `pandas.read_parquet`,
  never `pd.read_parquet`.

## The finding
`poc_client` forbids the PoC from loading native libraries, so the effect cannot come from the PoC instead of the app.
For a CVE whose attack **is a file in a binary format** (Parquet, Arrow IPC, Feather), the PoC has to write that file,
and only the format's library (pyarrow) can reasonably do it. So no PoC for such a CVE can pass the audit, however
often SYNTH retries. Jawed's F07 (MegaTTS3, torch, on `claude/real-app-poc`) met the same audit; a stdlib pickle got
around it there because a torch checkpoint's first step is a plain pickle. It proposed an allow-list for the
file-format library; asked on #5, 2026-10-21. Writing the file is not the vulnerable operation (reading it is), so
allowing the library on the PoC side does not let the PoC cause the effect itself, as long as the effect is still
observed in the app's process.

Also: in the staged (`app:`) mode a build makes one attempt with the staged PoC; generating several PoCs means several
`vexds synth` calls, with no feedback from the failed run.

## See also
- [[real-world-labelling]] - step 6 (the PoC) is where this case stops
- [[transitive-crawl]] - where Convolve came from (code-first, pyarrow)
