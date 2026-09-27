# seeds/

This clean repo ships **no seeds**. A seed set describes one dataset, so it belongs
with that dataset (see `wiki/suggestions/repo-restructure.md`).

The two files kept here are framework data, not seeds:

- `xi_cwe.yaml`: curated sanitizer sets per CWE, read by the verifier (`verify.py`).
- `cwe_categories.yaml`: CWE-to-category table.

They stay at this path because the code loads `seeds/xi_cwe.yaml`. They move to
`src/vexds/resources/` in the restructure.
