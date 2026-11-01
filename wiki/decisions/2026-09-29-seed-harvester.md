---
title: The seed harvester lives in vexds.harvest and writes both seed formats
type: decision
status: stable
sources: [../../src/vexds/harvest/, ../../src/vexds/spec/v2.py, ../../tests/unit/test_harvest.py, ../../handoff/archive/2026-09-29-seed-harvester.md]
updated: 2026-10-25
updated_by: claude
---

**Decision.** The CVE-to-seed harvester (issue #7) is part of the framework, as
`src/vexds/harvest/` with two commands, `vexds seed harvest` and `vexds seed validate`.
Seed schema v2 (the proposal on issue #12) is ported as `src/vexds/spec/v2.py`, beside the
current `vexds.spec.models.Seed`, not in place of it. The harvester writes both formats from
one set of facts. Decided by Cathrine on 2026-09-29.

**Why.** The harvester was a set of loose scripts on qcri/vex-ds branch `cshalby/seed-schema-v2`
(`tools/enrich/`, `tools/cve2seed/`, `tools/seedschema/v2/`) that patched `sys.path` and read v3
paths, which [[2026-09-27-src-layout]] rules out. Schema v2 is not decided yet, and
`vexds build` still reads the current format, so a harvester that only wrote v2 would produce
seeds nothing can build.

## What goes where

| Old (qcri/vex-ds `cshalby/seed-schema-v2`) | New |
|---|---|
| `tools/enrich/sources.py`, `tools/cve2seed/advisory.py` | `harvest/sources.py` |
| `tools/enrich/fixcommit.py` | `harvest/fixcommit.py` |
| `tools/enrich/capi.py`, `capi_v2.py`, `reanchor.py` | `harvest/capi.py` |
| `tools/enrich/cwe_infer.py`, `tools/cve2seed/derive.py` (profiles) | `harvest/classify.py` |
| `tools/enrich/eligible.py` | `harvest/facts.py` (`_disposition`) |
| `tools/cve2seed/build.py`, `emit.py`, `model.py`, `tools/enrich/to_seed.py` | `harvest/emit_legacy.py` |
| `tools/seedschema/v2/models.py`, `validate.py`, `from_draft.py` | `spec/v2.py`, `harvest/emit_v2.py`, `harvest/cli.py` |

Also ported, after the first commit: `tools/seedmin/resolve.py`, `callshape.py` and
`tools/enrich/capi_resolve.py` as `harvest/resolve.py` plus `capi.ground` (`--resolve`), and
`tools/enrich/capi_llm2.py` as `harvest/judge.py` (`--judge`).

Added after the port: `--safe-alt` (`harvest/safealt.py`, `fixcommit.gather_fix`) writes `safe_alternatives_note` from each seed's own fix, issue #18; see [[2026-10-01-safe-alternatives-run]].

Not ported yet: the rest of `tools/seedmin/` (PoC extraction, recon, verification), and the
crawl, funnel, slurm and shortlist scripts.

`--resolve` (and `--judge`, which implies it) reads the library **in the Docker sandbox**, never
on the host (#28, 2026-10-04). Importing a known-vulnerable package runs its code, so each of the
three probes runs in a throwaway container of the per-CVE image V_dyn uses
(`sandbox.docker.ensure_cve_image`): no network, no host mount (the script goes in on stdin),
user `nobody`, read-only root filesystem, no capabilities, a time limit. Every probe result is
cached under `$VEXDS_RESOLVE_CACHE` (default `~/.cache/vexds-resolve/<image version>/`), so a
repeated harvest starts no container. Without Docker the command stops with a message; there is
no host fallback, and the venv code (`venv_for`) is gone. The old tools' venv cache
(`~/.cache/vexds-seedmin`, 149 GB) is no longer read. `resolved.file` is now a path inside the
image. The image is built for the host's Python version, as the venv was.

A probe that could not run (the image did not build, a timeout, no output, output too large or of
the wrong shape) is not an answer: `resolve` returns `probe_failed`, `public_api` returns None,
the harvest records a gap ("not checked in the installed library"), and the drafts say "could not
be checked" rather than "does not resolve" (PR #32 review, 2026-10-11). The probe script is part of
the cache key, and a package name or version that is not a valid PyPI name never reaches
`docker build`. Building the image needs the network once per library and version, to install
the package; the probes run without it.
A probe that exits nonzero, or whose result does not have the expected fields and types, is a
failed probe too (PR #32 review, 2026-10-13).

## Behaviour

- **One record, two writers.** `harvest.facts.harvest()` returns a `Harvest`; `emit_legacy`
  and `emit_v2` only format it, so the two outputs cannot disagree on a fact.
- **Nothing harvested is final.** Legacy: every value the harvester chose or inferred carries
  an inline `# NEEDS_HUMAN: AUTO-FILLED(harvest): … VERIFY` comment (facts copied verbatim
  from the advisories, such as the CVE id, CWEs, link and dates, do not), and the fields no harvester fills
  (synth prompt, PoC, sink_recipe) carry type-legal placeholders, so the draft still loads.
  v2: harvested values go in `provenance`, the [llm] fields in `unverified`, so no harvested
  v2 seed is buildable as written.
- **v2 invents nothing.** When a required fact is missing (no version, no CWE, CWEs that map
  to no class), the v2 files are still written and validation reports the gap.
- **Disclosure date (new).** Every publication date found is kept, keyed
  `<source>:<advisory id>` (CVE.org, NVD, OSV including alias records, GitHub advisories).
  `disclosed` is the earliest; ties go to the vulnerability's own id, then alphabetically.
  v2: `advisory.disclosed`, `disclosed_by`, `dates`, checked by the model, and a seed with no
  date is not buildable (it cannot be placed against a model's cutoff; issue #9). Legacy:
  `cve.disclosed`, `cve.disclosed_by`, `cve.dates`, which the Seed model ignores.
- **v2 against the live code.** The CWE map comes from `resources/cwe_categories.yaml` and the
  allowed justifications from `build.mutate._REGISTRY` (the old copy predated IMAE and CNP).
  The harvester skips CNP by default (V_dyn cannot observe absence yet, issue #11), and IMAE
  when the CWE has no `xi_cwe.yaml` sanitizer.

## Fixed while porting

- `yaml.load` was re-anchored away for PyYAML: the raw-sink test compared the call's root with
  the dist name (`pyyaml`). The import name now comes from the fix commit's paths, else the
  dist name with `py`/`python-` stripped as extra candidates.
- NVD's CPE product was used as the PyPI name (monai became `medical_open_network_for_ai`);
  it is now a last resort after OSV and GitHub.
- gemnasium-db tags nearly every entry CWE-937 and CWE-1035; those are no longer read as the
  advisory's CWEs.
- File names (`powershell.exe`), namespaces (`Microsoft.IdentityModel.Tokens`) and one-letter
  roots (`p.text`) are no longer c.api candidates.

## Fixed after review (PR #27, Jawed, 2026-10-04)

- OSV `related` ids are other vulnerabilities: only `aliases` are followed.
- Versions come from PyPI-ecosystem entries. A package-less GIT range (NVD-converted records;
  it can name another project's repository) fills in only where they say nothing, and only with
  a value that is a PyPI release of the package. A pin at or above the fix is dropped.
- A raw sink (`pickle.loads`, `eval`) is never a confident c.api, so it cannot make a CVE eligible.
- With `--resolve`, a pick that resolves outside the package (`pickle.loads` -> `_pickle`) is
  marked `resolved.outside_package` and does not set `import_name` / the reach module.
- `vexds seed validate <missing path>` fails; `GITHUB_TOKEN` is not re-sent on a redirect; the
  advisory cache is `~/.cache/vexds-harvest` (was shared `/tmp`).
- Done in #30 (2026-10-12): a fetch that failed for a reason other than "not there" (no network,
  a timeout, HTTP 429 or 5xx, a GitHub 403 rate limit) is recorded in `fetch_failures` and as a
  gap, and the record is not cached; the cache key carries `CACHE_VERSION` (2), so records cached
  before this are not read. `--no-cache` also bypasses the judge and fix-patch caches, and a judge
  reply with no usable ranking is not cached. A GHSA id pulls its CVE alias's CVE.org and NVD
  records, so `disclosed` is the earliest date across all of them. NVD's CPE product becomes the
  PyPI name only when the PyPI project's GitHub repository is one the advisory points to, or, for
  a project that links none (ply), when the advisory points to `<cpe vendor>/<product>` and the
  project's pages are the vendor's; the drafts say where the name came from.
- Round 2 of the #40 review (2026-10-13): NVD's 403 rate limit counts as a failure; a harvest
  with any failed fetch, the fix patches included, is `incomplete` (never `eligible`, so
  `--eligible-only` does not write it) and its legacy `disclosed` is flagged for review; a record
  with no PyPI package is not cached (a fresh CVE OSV or GitHub has not ingested yet); the judge
  cache key has the version; the GitHub-repo pattern needs the host itself and the CPE vendor must
  be a whole host label or path segment; the v2 draft records where `library.purl` came from.
- Follow-ups from the #39, #40, #29 and #32 approvals (2026-10-14, `claude/harvester-followups-2`):
  - a record with a package that is not *settled* (NVD, OSV and GHSA all answered and a CWE is
    assigned) is reused for 24 hours only, so a fresh CVE does not stay `rejected_buildable`.
    A CVE that never gets a GitHub advisory (or a CWE) is therefore refetched once a day; that is
    expected, not a bug;
  - the v2 draft of an `incomplete` harvest says so at the top of `seed.yaml` and in the
    `advisory.disclosed` provenance (an earlier date may be missing);
  - a GHSA whose CVE alias is REJECTED is excluded; the CPE vendor is not matched on the
    top-level domain; an id must be a CVE, GHSA, PYSEC or AIKIDO id before it names a cache file
    (`CACHE_VERSION` 3);
  - a bare c.api pick is written `<module>.name` with or without `--resolve` (`jwt.decode`, not
    the qualname's `PyJWT.decode`), except a method the resolver found only inside a class
    (`via_class`), which keeps its defining class (`FullConstructor.construct_python_object_apply`,
    #43 review);
  - safe alternatives: a stdlib name that walks through another module (`pathlib.os.system`) is
    refused; the fix is fetched as GitHub's `.diff` (no commit messages); a failed resolver probe
    is a gap and is named as such in the provenance;
  - `--no-cache` also reruns the resolver probes.
- A CVE tagged `disputed` by CVE.org (`containers.cna.tags`) or NVD (`cveTags`) is excluded like one
  whose description starts `** DISPUTED` (2026-10-15): disputes are mostly only a tag now.
  CVE-2025-56005 (ply, a paper-10 seed) carries it on both; whether ply stays in the paper is
  asked on #46. `CACHE_VERSION` 4.
- **A run-verified `sink_recipe` (#54, 2026-10-20, `claude/sink-recipe`).** `--recipe` (implies
  `--resolve`; needs Docker and the judge's model) and `vexds seed recipe <seed>` (an existing seed,
  current format or v2; prints the YAML to paste, does not rewrite the file). The judge's model sees
  the sink's signature and source (and its class's `__init__`), read in the per-CVE image, plus the
  advisory, and writes a short call form with `INPUT` in the attacker's slot and two different
  harmless values for `INPUT`. The recipe runs in the same locked-down container once with each
  value bound to `INPUT`, under a profiler. It is kept only if, in both runs, the sink's own code
  object was entered and the seed's reach function ran (by name inside the library's directory, or
  `module.function` outside it, such as `pickle.loads`, seen on its C call: `--reach`), nothing
  raised, the sink got `INPUT` itself (not a value the recipe made from it), its text reached the
  reach function's arguments, and the two runs returned different results. Matching the code object
  means a recipe that re-implements the call cannot pass. Each step came from a wrong result
  (`sources/2026-10-25-recipe-generation`): the 20 Oct utcp-cli recipe used `{message}`, which the
  library never substitutes, so the input was dropped while the call was entered (#57 review); the
  20 Oct monai recipe crashed in `pickle.loads` after entering and passed, and looking for the input
  in the result failed decoders and shells (#56 review, hence two inputs whose results differ); a v5
  monai recipe pickled `INPUT` itself (hence the as-is rule). `INPUT` must be read as a name in the
  code, and each value needs text of 3+ characters to follow. A reach outside the library is wrapped
  for the run and counts only while the sink is running and with `INPUT` itself among its arguments,
  and a third run repeats the first input: when its result differs from the first run's (a duration,
  a timestamp), the results are not compared and `INPUT` must have been followed into the arguments
  instead (Jawed's review of #56 at `15a0161`; `checked` says which test was used). Known limit (Jawed, #64 review): the outside reach is matched on `INPUT` itself, so it fails
  closed when the library copies or decodes the input before the call (`bytes(bytearray(d))`, base64) or
  bound the function at import (`from pickle import loads`); none of today's seeds does, and accepting an
  equal copy is the planned follow-up. Before the run, a recipe is also refused when it catches exceptions (`try`/`except` hid
  pyjwt's error from the no-error rule; `contextlib.suppress` too, while `try`/`finally` alone hides
  nothing and is allowed) or writes a file at a path made from `INPUT` (snorkel's recipe wrote the
  pickle itself); prompt v7 says both (#54 step 4, `raw/2026-10-26-recipe-step4/`). That static pass is
  only the fast first check (Jawed's #76 review: `os.open`, `shutil.copy`, `torch.save` or a mode held in
  a variable get past any list): during the run, an audit hook flags any open for writing at `INPUT`'s
  path outside the sink, and an error raised in a thread the recipe starts counts as the run's error. A
  recipe that imports `unittest.mock` (or `mock`) is refused too: pydantic-ai CVE-2026-25580's recipe
  patched the http client (the sandbox has no network), SYNTH copied it, and no request could leave the
  app (2026-10-29). So is any other faking of an imported module (Jawed's #86 review): an assignment to
  an attribute or item of an imported name, `setattr`/`delattr` on one, or a write to `sys.modules`;
  attributes of an object the recipe built itself stay allowed. owlmixin CVE-2017-16618's verified
  recipe replaced `yaml.load` with one forcing `yaml.Loader` (owlmixin 1.2.0 cannot run on a current
  PyYAML), SYNTH copied it, and the seed was admitted on 1 Nov for a flaw the app made: the rule refuses
  that recipe, and the seed needs the PyYAML of its time instead. A fake passed as an argument is not
  seen statically; for SSRF seeds the structural fix is a reach on the network call itself. Prompt v8
  says so. Not
  covered yet: `INPUT` in the wrong parameter, which needs the seed to name the attacker's parameter
  (`taint_param`, agreed on #54). The step-4 example was ai-prompter, since dropped; banks has the same
  shape (the attacker's text is `Prompt.__init__`'s, not `.text()`'s). 2026-10-29 adds Pillow
  CVE-2023-50447 (`INPUT` only in `ImageMath.eval`'s environment, the expression fixed) and py7zr
  CVE-2022-44900 (`INPUT` as the extraction folder, not the archive). When the reach is the sink itself, the
  check cannot tell which path ran inside it, and `checked` says so. A failed run, a timeout or a
  crashed check goes back to the model with the reason, up to two more times. The prompt (v7; v5 plus no unused imports or prints, then no try/except and no writing INPUT's file) shows
  the source of the reach function and of the library functions the sink calls directly (utcp-cli's
  placeholder form is only there) and names the step the run must reach. On Jawed's three
  hand-written seeds, all three recipes are generated in his call forms and verified on the first
  attempt (`raw/2026-10-25-recipe-generation/`).
  Kept recipes go to v2 `synth.yaml` and the current format with `by: llm, verified: true`, which
  decision 20's `verified_recipe()` reads; an unverified one is never written, only named as a gap.
- **Run a batch with `GITHUB_TOKEN` set.** Without it GitHub's unauthenticated limit (60
  requests an hour) is reached within a few CVEs; its 403 counts as a failed fetch, so every CVE
  after that is `incomplete` and must be harvested again.

## Fixed after the end-to-end run (2026-10-28)
- **A pre-release is not the version to build against.** OSV's newest listed affected PyYAML for
  CVE-2017-18342 is 5.1b1, a beta that already makes `yaml.load` default to FullLoader, so no PoC
  could fire (0 of 15); on 3.13, the last stable release, the parent was admitted on its first
  attempt. Both ways of choosing the pin (OSV's newest listed version, PyPI's highest release below
  the fix) now take the highest stable release, in PEP 440 order, and keep a pre-release only when
  nothing stable is affected; an explicit `last_affected` that is a pre-release becomes the stable
  release at or below it. Re-harvest of the 10 paper CVEs, main vs the branch: identical (versions,
  dates, fq_call, disposition); only CVE-2017-18342 moves, 5.1b1 -> 3.13. After Jawed's #84 review:
  no candidate comes from before `introduced` (a flaw only in pre-releases keeps its pre-release);
  the fix boundary is compared in PEP 440 order too (`5.1b1 < 5.1`, `2.1post1 > 2.0.1`), with `_vkey`
  only for a string PEP 440 cannot read, which no longer crashes the harvest; and `CACHE_VERSION` is 5,
  so a record cached before the change is fetched again. Re-harvest of 12 CVEs (the paper ones, two
  older and two of 10-29's), main vs the branch: only CVE-2017-18342 moves.

## See also
- [[2026-09-29-paper10-harvest]] - the first run, on the 10 paper CVEs
- [[2026-09-27-src-layout]]
