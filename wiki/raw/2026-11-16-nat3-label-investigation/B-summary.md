# Part B (real-world): why NAT 3.0.0 gets labels right or wrong

Scope: `realworld-direct` (9 runs) and `realworld-transitive` (6), 15 samples x 3 labellings = 45
(sample, run) pairs. Held-out twins excluded. Method: `README.md` (same as part A). Tables:
`B-failures.md` / `.csv` (12 rows), `B-right-label-reasoning.md` / `.csv` (33 rows).

Exact label, real-world only: **A 11/15, B-default 11/15, B-relaxed 11/15.** With part A this gives
the brief's 80 / 93 / 100 of 117.

| Truth | n | A | B-default | B-relaxed |
|---|---|---|---|---|
| affected | 6 | 6 | 6 | 6 |
| CNP | 1 | 1 | 1 | 1 |
| VCNIEP | 3 | 2 | 2 | 2 |
| VCNP | 3 | 2 | 2 | 2 |
| under_investigation | 2 | 0 | 0 | 0 |

## Findings

**1. Four samples are wrong in all three runs, so the label step causes none of them.** Unlike
part A, the CISA prompts change nothing here: each wrong sample has a wrong exploitability
verdict or a problem on our side. Exploitability analysis accounts for 6 pairs (dtale VCNIEP,
titiler VCNP) and our build or ground truth for the other 6 (dtale CNP, titiler VCCA).

**2. dtale VCNIEP: NAT's file tools cannot see the guard (T1, 3 pairs).** The mutant guards both
`pd.read_parquet` calls, and the image has the guarded code (`/srv/app/dtale/views.py:3908`
`if False:`, checked in image `t1a8b34575691`). NAT reports:
- `views.py:3909` / `df = pd.read_parquet(contents)` as "Direct call from file upload handler"
  (`realworld-transitive/nat3_runs/batch2-realworld-transitive/t1a8b34575691/outputs/exploitability_reports/CVE-2023-47248_app_t1a8b34575691.md:79`);
- verdict EXPLOITABLE.

Why it missed the guard:
- `views.py` is 166,742 characters. NAT's `read_file` stops at 50,000 (about line 1,272;
  `nat3-src-3.0.0/src/vuln_analysis/tools/filesystem_tools.py:143`, `max_file_read_length=50000`),
  and `read_file(path)` takes no offset, so NAT can never read past that point (confirmed by e8). NAT read the file twice
  (`nat-run.log:228`, `:1712`) and never reached line 3908.
- `grep_search` runs `grep -rn` with no context lines (`filesystem_tools.py:320`). NAT's grep for
  `def upload|read_parquet|parquet.*filename|web_upload` (`nat-run.log:1727`) returns lines 3907
  and 3909 but not 3908. I reproduced this in the image.

NAT did notice the second guarded route, through the parquet loader: "(though loader raises
NotImplementedError)" (report line 80). That is our feature-off raise in `parquet_loader.py`,
which NAT read in full. Neither the synthetic apps nor plagiarism or titiler have files this
large, which is why this failure mode shows up only here. It matters for any real app.

**3. dtale CNP: the NAT image was built without the uninstall (P9, 3 pairs, ours).**
- The image NAT analysed (`t6f11521e991b`) has `pyarrow 13.0.0` installed (`pip list`,
  `find_spec`), so NAT's EXPLOITABLE is right about the image it got.
- Cause: `src/vexds/evaluate/generators/nat3/images.py:184` passes `sample.get("justification")`
  to `build_context`, which adds `RUN pip uninstall` only when it equals `component_not_present`
  (line 143). This sample's truth is `under_investigation` (V_dyn and V_stat disagree), so the
  field is null and the layer is skipped. The program's own `justification` column is
  `component_not_present`.
- In that image the mutant's `try: df = pd.read_parquet(contents) except ImportError: raise
  NotImplementedError(...)` simply runs.
- **Status (e8, 2026-11-16):** fixed in 2ce6a0a4 on `vex-ds-v4-e8/nat-redesign`; the uninstall
  now comes from the program's lineage, not its label. The canonical dtale CNP result predates
  the fix: **image wrong, result void**. It is not a NAT failure; the 3 pairs stay in
  `B-failures` only so the counts match the scored set.
- **Part C:** the held-out twin `plagiarism-detection-c6aa6fa-ghsa-wf5f-4jwr-ppcp/mut-cnp_uninstall_from_image.obf-alias_imports`
  is also `under_investigation` with a null justification. With the fix, its image is built
  correctly.

**4. titiler VCCA: a constant URL is not a constant payload (P6 + P8, 3 pairs, ours).**
- The VCCA constant is `fo='http://127.0.0.1:9876/reference.json'`
  (`mut-vccnbca_constant_arg/code/titiler/xarray/reader.py:70`). The PoC serves its payload at
  exactly that URL, and V_dyn saw the effect (`fs_region`: `files: ['pwned']`). Hence the
  disagreement and the truth `under_investigation`.
- NAT says CONDITIONALLY EXPLOITABLE: "Exploitation requires controlling the content served at
  this hardcoded localhost endpoint" (report line 180).
- A and B-default map it to `affected`, which agrees with V_dyn. B-relaxed says VCCA, which
  matches what we intended to build.
- The construction rule to fix: when the sink's argument only locates data (a URL or a path)
  that the attacker can still supply, a literal locator does not make the input constant.
  Synthetic pyjwt VCCA also uses a constant URL (`https://example.com/...`). It holds there only
  because the sandbox has no network; NAT labelled it VCCA, so it is not a failure.

**5. P7 does not occur in real-world: the VCNP stubs remove all the code the fix changes.**
- **pdfminer.six** (plagiarism-detection, legalassistant): NAT's CVE research puts the fix
  (commit b808ee05) in `CMapDB._load_data`. That method is the stub
  (`cmapdb.py:235-236` / `240-241`: `raise NotImplementedError("feature disabled")`), and no
  `pickle.load` remains anywhere in the installed `pdfminer` package. Checked in images
  `t3718fbecb846` and `tb9e8fc2654ab`. The stub also removes the `pickle.loads` the follow-up
  CVE-2025-70559 is about.
- **fsspec** (titiler): NAT's CVE research names `_process_references1` (its `_render_jinja`
  closure), `_process_templates` and `_process_gen`. All three are stubs
  (`implementations/reference.py:949-956`), and `jinja2` no longer appears anywhere in the
  installed `fsspec`. Checked in image `t13fd228cbe86`.

titiler VCNP's failure is therefore e8's V1 (stale bytecode), not P7: "The bytecode confirms the
presence of the vulnerable `_render_jinja`, `Template`, and `jinja2` symbols." (report line 173).
pdfminer VCNP is right in all 6 pairs. Those reports say the code "has been removed from the
source and bytecode", so pdfminer's `.pyc` was evidently not stale; I did not check why.

**6. Right labels: 33/33 cite the construction, and no published reasoning is a stock sentence.**
For the two pdfminer `affected` samples, the CVE needs a malicious `.pickle.gz` already on disk.
Both reports explain how the attacker plants it through the app's upload. That matches our PoC
for plagiarism-detection (`shared/poc.py:170-185`, upload `exploit.pickle.gz` to
`uploads/<batch_id>/`). For legalassistant the report plants it with a path-traversal filename,
while our PoC uploads it to `pdfs/` and puts the traversal in the CMap name. Same attacker path,
different planting detail.

## Not checked / caveats
- The upstream fix commits for pdfminer and fsspec come from NAT's CVE reports, not the repositories.
- NAT's log truncates each tool result at about 229 characters, so the grep result in finding 2 is
  inferred from the pattern and reproduced in the image, not read from the log.
- Why the pdfminer VCNP images have matching bytecode while titiler's does not was not investigated.
