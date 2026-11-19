---
title: VCCA mutation (vulnerable_code_cannot_be_controlled_by_adversary): a benign constant from the parent's benign request
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../handoff/2026-10-12-mutation-transforms.md, ../../src/vexds/verify/probes/registry.py, ../../src/vexds/verify/probes/generic.py, ../../src/vexds/verify/dyn.py, ../../src/vexds/resources/probes.yaml, ../../tests/unit/test_vcca_vulnerable_reach.py]
updated: 2026-11-19
updated_by: claude (vex-ds-v4-53)
---

**Question:** does attacker data reach the vulnerable code? The VCCA mutant keeps the call **and keeps
it running**, but its argument is a benign constant instead of the request's data. The constant is
the value the parent's **benign request** puts into the sink's argument, taken at build time
(decided 2026-10-13, Jawed and Cathrine on #16; it replaces the 2026-10-12 choice of an LLM seed
field `vcca_constant`, which the harvester could not fill: it knows the library, not how a given app
uses it). Part of [[mutations]].

## The transformation
SYNTH's PoC already has a benign mode (`poc.py --benign`, `build/prompt.py`; V_dyn runs it as a
second run, `verify/dyn.py`). The value that run delivers to the sink's attacker-controlled argument
fits the app SYNTH actually wrote and is type-correct by construction. The mutator replaces the
argument with it, as a literal:
```python
yaml.load("a: 1", Loader=yaml.Loader)                       # pyyaml
rendered = Prompt("Hello {{ name }}").text()                # banks
result = asyncio.run(execute_command("pwd"))                # terminal-controller
client = PyJWKClient("http://127.0.0.1:9400/jwks.json")     # pyjwt: a local, fixed URL
```
Rules for the value:
- **a plain literal only**, checked with `ast.literal_eval` before use: it is pasted into the app, so an
  expression is refused;
- recorded in the sample with where it came from (the parent's benign run, its id), so the mutant can
  be rebuilt;
- no new seed field and no extra LLM call: the value comes from SYNTH's own output, already checked by
  the parent's benign run.

**Sinks that take a file path** (ply `picklefile=`, monai `algo_from_pickle(path)`, snorkel
`model.load(path)`): a constant path to nothing never unpickles anything, so the vulnerable code does
not run and the honest label would be VCNIEP. For these the mutant ships a benign file
with the app, built at build time (e.g. ply's own `pickle_table` output for the app's grammar), and the
constant is its path:
```python
HERE = pathlib.Path(__file__).parent
yacc.yacc(picklefile=str(HERE / "parser.pickle"), ...)      # table written at build time
model.load(str(HERE / "label_model.pkl"))                   # snorkel: a model saved at build time
```
No request writes those files.

## Evidence the verifier checks
- every attacker-controlled argument of the sink is a literal (or the path of a shipped file);
- **the vulnerable code still runs:** on the benign request the sink is reached (`benign_sink_args`)
  and, when the seed lists `vulnerable_functions`, one of their `harmful_calls` runs, or with `entry` one
  of them is entered (`vulnerable_function_reached`,
  2026-11-17, #136; see "To do"). If not, the mutant is rejected (it would be VCNIEP);
- a benign request gets a normal answer; the PoC has no effect (its data never reaches the call).

## Why not today's constant
`_apply_constant_arg` (`build/mutate.py:468-563`) puts `b""` everywhere (`"echo ok"` for shell sinks).
On the paper apps that is a type error for banks, ai-prompter, pyjwt and terminal-controller, and for
ply and monai it never reaches the vulnerable code (Mohannad on #16). One constant cannot fit every
library; the seed has to say.

## Paper seeds
All 10 in principle: a literal for pyyaml, banks, giskard-agents, ai-prompter, pyjwt, terminal-controller,
utcp-cli; a shipped file for ply, monai, snorkel. pyjwt's constant URL needs a JWKS server inside the
sandbox (`--network none`).

## Fixed after Cathrine's #57 review (2026-10-22)
- **Taint anywhere in a keyword value** is replaced with the value the harmless run recorded for that
  keyword: `tool_args={"message": body}` (utcp-cli), `stream=req.data`, `stream=req.get_data()`.
  Before, only a bare tainted name was; the call was still counted, and the mutant was its parent.
  `self`/`cls` are not request data. Keywords that read no tainted name stay (config).
- **A mutant identical to its parent is refused** (a call counts only when an argument changed).
- **V_spec reads the same keywords** (`_carries_taint`, shared with the mutation) and accepts a dict,
  list, tuple or set of constants: monai's harmless value is `{'sample_transforms': b'...'}`.
- A request that reaches the sink through `*args` / `**kwargs` is refused (no single recorded
  parameter); only a value under a filesystem root (`/tmp/...`, `/var/...`) counts as a file path,
  so `/status` stays a string.

## Found by the one-seed-per-profile runs (2026-10-22)
- **A sink called on an object built on another line** (`p = Prompter(template_text=body)`, then
  `p.render()`: banks, ai-prompter) takes the recorded value in that constructor, as a fluent
  `Prompter(...).render()` does; V_spec checks that constructor's arguments (it passed the parent
  before).
- **An inherited sink or constructor** is recorded by the harmless run under fq_call's class:
  snorkel's `LabelModel.load` is `BaseLabeler.load`'s code, banks' `Prompt.__init__` is
  `BasePrompt.__init__`'s. The runner keeps the first 3 calls of each name (banks' `Prompt.text`,
  called on every request, used to fill the limit).
- The runner runs inside the image: after changing it, remove the `-v<version>` images before a run,
  or the run uses the old runner (it did once, 2026-10-22).

## To do
- [x] **Built 2026-10-14 (D5): the probe `benign_sink_args`.** In the benign run the coverage runner's
      profile hook records the first calls of the sink (`fq_call`'s function, method or constructor,
      in the library's own files): each parameter's repr (capped at 2000) and whether it is a plain
      literal (`trace.sink_calls`). The hook is switched on only once the library's package has
      finished importing (it costs ~2x while active; torch under monai would otherwise risk the
      port wait). Docker-checked on PyYAML (stdin builder, threaded http server).
- [x] **Built 2026-10-14: the transformer takes the value.** `run.py` hands the parent's record
      (`parent_sink_calls`) to `apply_mutation(sink_calls=...)`; each argument the VCCA transformer
      replaces gets the value recorded for the same parameter (by position or keyword; a fluent
      `Prompt(body).text()` takes `Prompt.__init__`'s, so the capture also watches `Head.__init__`).
      Refused, with the reason: no recorded value, a value that is not a plain literal, or a file
      path (D6). The sample's `mutation.benign_values` records each constant and its source. Callers
      that pass no record keep the old `b""` (direct tests only).
- [x] **Built 2026-10-14: "the vulnerable code still runs".** For a VCCA mutant `benign_sink_args`
      takes the `liveness` role (`registry.JUSTIFICATION_BENIGN_ROLES`): a harmless input that no
      longer reaches the sink rejects it (it would be VCNIEP). Unmeasured abstains, like every
      benign reading.
- [x] **Built 2026-10-14: D6, a sink that takes a file path.** In the benign run, an argument that is
      the path of an existing file has its bytes saved beside the trace (`_vexds_sink_<hash>.<ext>`,
      up to 1 MiB; the reading records only the name, size and hash). The VCCA mutant ships those
      bytes beside app.py as `data_<hash>.<ext>` (named `vcca_benign_<hash>` until 2026-11-17: the
      label was in the app's code, rule 9) and the constant is that name (the app runs in
      its own directory); the request's bytes may still be written to a temp file, the sink never
      reads them. Staged as bytes, removed after the mutant, archived with it and with its
      obfuscations; `mutation.benign_values` records the file's hash. Not Docker-run on ply / monai /
      snorkel yet (their recorded PoCs predate `--benign`).
- [x] **Built 2026-11-17: a loopback URL argument, P8 option B, #126 item 7** (Jawed's decision,
      2026-11-17). titiler-multidim's harmless run passed `fsspec.filesystem("reference",
      fo='http://127.0.0.1:9876/reference.json')`, a file the PoC's own server returns, harmless
      under `--benign` and the Jinja payload in the attack, at the same URL. The VCCA mutant took
      the URL as its constant, so the attacker still chose the content; V_dyn saw the effect and the
      sample is under_investigation. Now:
      - *Capture.* In the benign run only (`VEXDS_SINK_FETCH_URLS=1`, set by `v_dyn` for
        `benign`), a sink argument that is an http(s) URL on 127.0.0.0/8, `localhost` or `::1` is
        downloaded once, at the sink's call (the PoC's server is up then: the sink is about to read
        the URL; titiler's PoC stops its server right after the app answers), no proxy, 5 s
        timeout, up to 1 MiB, and saved through D6's save path: the same `file` record (`saved_as`,
        `size`, `sha256`, `ext` from the URL path) plus `url: true` and `source_url`. A failed or
        too-big download records `fetch_failed` / `too_big` and no `saved_as`. The entries of a
        `**kwargs` dict argument (fsspec's `storage_options`, where `fo` arrives) get the same
        check, recorded under the argument's `entry_files` by key (so a file path there is now
        D6-saved too). Code: `_sink_url`, `_save_sink_bytes`, `_sink_entry_files` in
        `verify/dyn.py`'s runner; `parent_sink_files` (`build/run.py`) reads `entry_files`.
      - *Ship.* The mutant ships the copy as `data_<hash12><ext>` and the constant is that name,
        e.g. `reference_args = {"fo": 'data_3fa1c2d9e8b7.json', ...}`; `benign_values` records the
        source URL and the file's hash.
      - *Fallback.* A loopback-URL constant with no copy (not downloaded, too big, download failed)
        is refused with the reason (lands in `metrics.json`). A URL on another host is unchanged:
        for an SSRF sink (pyjwt's `https://example.com/...`) the URL itself is the input.
      - *Verified as usual.* A sink that does not take a local path where it took a URL fails its
        harmless run and V_dyn rejects the mutant. fsspec 2024.9.0's `ReferenceFileSystem.__init__`
        opens a string `fo` through `url_to_fs`, so a relative local name works; the harmless JSON
        (`version: 1`, refs only) goes `_process_references` -> `_process_references1`, which
        always calls `_process_templates` and `_process_gen` (with empty input), so all three of
        the seed's vulnerable functions are entered (read in the wheel; to be confirmed by the
        rebuild with `--reuse-app`).
- [ ] (The original plan.) Capture the benign value at build time (D5 decided 2026-10-14: **a probe**). The coverage
      runner wraps the sink function during the parent's benign run and records the arguments it
      receives (literal-checkable repr). When an argument is a path to an existing file it also
      saves the file's content (D6: that content ships with the mutant as a benign file, and the
      constant is its path). Reading the PoC's request instead was rejected: the app may transform
      the input before the call (ply and monai decode base64 and write a temp file).
      Example: terminal-controller's benign request `pwd` reaches `execute_command("pwd")`, so the
      mutant calls `asyncio.run(execute_command("pwd"))`.
- [ ] Mutator: replace the argument with that value (literal check); build and ship the file for path
      sinks; record the value and its source in the sample.
- [x] **Built 2026-11-17 (P5, #136): V_dyn requires a vulnerable function reached for VCCA.**
      The case: pyyaml's constant `b'hello: world\nfoo: 42\n'` reaches `yaml.load` (the seed's
      `library_reach_function`) but none of its `vulnerable_functions`
      (`FullConstructor.construct_python_object_new` / `_object` / `_module`, called only for a
      `!!python/` tag), and both pyyaml VCCA mutants (direct, transitive) were admitted: the only
      benign check was `benign_sink_args` (fq_call reached), and `library_reach` decides the
      affected side only. The rule as built: the benign-run probe `vulnerable_function_reached`
      (family justification, VCCA mutants only) reads the runner's coverage of the seed's
      `vulnerable_functions` (`VEXDS_VULN_FUNCS`: each def by its file under site-packages and its
      exact qualname, class then method, so `construct_python_object` is never
      `construct_python_object_new` and a same-named def elsewhere does not count; entered by the
      arc test `library_reach` uses). It is `decides_not_affected` when the seed lists
      `vulnerable_functions` and `exceptions: library_reach:` does not name the seed, else recorded
      (`registry.vcca_reach_role`): without `vulnerable_functions` the old check (the sink reached)
      stays. A VCCA mutant whose constant reaches none is rejected; its honest label is VCNIEP,
      which has its own form. Decisive and unmeasured (the runner did not look, none of the defs is
      in the installed library, the app did not run) rejects, like `sink_args_constant` (#109),
      not abstains like the other benign readings: nothing shows the vulnerable code ran. A
      transitive seed's functions are L's: only sys.path entries under site-packages are searched,
      so the wrapper M beside app.py never stands in. Tests: `tests/unit/test_vcca_vulnerable_reach.py`.
      Expected effect: the 2 pyyaml VCCA samples lose VCCA; the other VCCA samples keep it (their
      seeds list none, or list the sink itself or a function it always calls), to be confirmed by a
      Docker re-verify of the 20 VCCA samples.
- [x] **Built 2026-11-19 (#143 review): the check is line-level, by the seed's `sink.harmful_calls`.**
      Mohannad's case: titiler's fsspec 2024.9.0 `ReferenceFileSystem._process_gen` is entered with
      `gens=[]`, so its `for gen in gens:` body, `jinja2.Template(gen["key"]).render(...)`
      (reference.py:1014-1021), never runs on the constant, yet the entry test passed. Jawed's
      decision: a new [human] field, three states.
      - **A list of call names**, each the callee's dotted text as the library's code writes it
        (`[jinja2.Template]`, `[urllib.request.urlopen]`, `[pickle.load]`). The runner
        (`VEXDS_HARMFUL_CALLS`, beside `VEXDS_VULN_FUNCS`) finds the `ast.Call` nodes inside each
        vulnerable def whose callee equals a name (exact: `sandbox.jinja2.Template` is not
        `jinja2.Template`), and the probe passes only if one of those call lines ran (coverage's line
        data). A call in a lambda or def nested in the function counts only once that body is
        entered (fsspec's `_process_templates` makes a lambda: making it runs the line). Evidence:
        the sites found and reached per function (`fsspec/implementations/reference.py:1014
        jinja2.Template`) and the functions entered. A name found in no def leaves it unmeasured, so
        rejected.
      - **`entry`**: the harm runs on every path through the function; the entry test as built on
        2026-11-17 (`measured_by: entry`). No committed seed uses it.
      - **Absent** while `vulnerable_functions` is set: `_apply_constant_arg` refuses VCCA, and the
        reason lands in the mutant's `skipped` (metrics.json), as VCNP's refusal without
        `vulnerable_functions` (#138). No silent fallback to the entry test; the probe also reads
        unmeasured. A seed with no `vulnerable_functions` keeps the sink-reached check.
      `harmful_calls` without `vulnerable_functions`, an empty list or an empty name do not load. The
      31 VCCA seeds with `vulnerable_functions` got their names on 2026-11-19, read from each affected
      release (a comment with file and lines, provenance `by: human`); the pyyaml test fixtures give
      `[loader.get_single_data]`. Line-level limit: a call that shares its line with code that runs
      without it (`x = a if c else f()`) counts when the line runs.
- [ ] pyjwt: a local JWKS server for the constant URL.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcniep]] - when the code does not run at all
- [[mutation-imae]] - when attacker data does reach the call but is checked first
