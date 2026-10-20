# Step 1 of the transitive crawl: advisories x popularity, 2026-10-20

`advisories_ranked.json`: every **reviewed** GitHub advisory for PyPI (`/advisories?ecosystem=pip&type=reviewed&cwes=<n>`,
`--paginate`; the filter takes the bare CWE number) for the CWEs of `resources/mutation_profiles.yaml`
(22, 23, 35, 78, 79, 89, 90, 91, 94, 502, 77, 915, 918, 1336), withdrawn ones dropped: one row per
(advisory, package) with CVE, affected range, first patched version, CWEs, severity, publication date,
summary, plus `rank` and `downloads_30d` from hugovk/top-pypi-packages (30 days to 2026-10-01 12:40:51,
15,000 packages; `raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json`),
and `observable` (a CWE whose effect V_dyn can see today: 502, 78, 77, 94, 1336, 22, 23, 35, 918).

- 2151 rows, 765 packages; 581 packages with an observable-CWE advisory, of which
  289 are in the top 15,000 by downloads.
- Rows per CWE of interest (an advisory can list several): CWE-79 538, CWE-22 515, CWE-94 272, CWE-918 272, CWE-502 253, CWE-78 136, CWE-89 120, CWE-77 78, CWE-1336 36, CWE-23 26, CWE-915 15, CWE-91 6, CWE-90 5, CWE-35 3.
- Most downloaded with an observable advisory: setuptools, pygments, pyyaml, numpy, pyjwt, fsspec, jinja2, starlette, uvicorn, aiohttp, pillow, tqdm, pip, pydantic-settings, wheel, python-multipart, pyarrow, virtualenv, werkzeug, scikit-learn.
