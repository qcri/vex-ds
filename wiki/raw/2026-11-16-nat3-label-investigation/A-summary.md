# Part A (synthetic): why NAT 3.0.0 gets labels right or wrong

Scope: `synthetic-direct` (68 runs) and `synthetic-transitive` (34), 102 samples x 3 labellings
(A, B-default, B-relaxed) = 306 (sample, run) pairs. Held-out twins excluded. Method and sources:
`README.md`. Tables: `A-failures.md` / `.csv` (66 rows), `A-right-label-reasoning.md` / `.csv` (240 rows).

Exact label, synthetic only: **A 69/102, B-default 82/102, B-relaxed 89/102.**

| Truth | n | A | B-default | B-relaxed |
|---|---|---|---|---|
| affected | 22 | 22 | 22 | 22 |
| CNP | 20 | 20 | 20 | 20 |
| VCNIEP | 22 | 22 | 22 | 22 |
| VCCA | 17 | 0 | 14 | 16 |
| VCNP | 20 | 5 | 4 | 9 |
| under_investigation | 1 | 0 | 0 | 0 |

## Findings

**1. NAT's analysis is almost always right; the errors come from labelling and from us.**
Of the 66 wrong pairs: 33 at labelling, 18 at exploitability analysis, 15 caused by our build
or ground truth. No error comes from CVE research or container analysis. The exploitability
report describes the construction correctly for 96 of 102 samples. The 6 exceptions are VCNP
samples whose report says EXPLOITABLE and never mentions the stub (e8's "stale .pyc" case, V1,
18 pairs). In the other 96, the report quotes the `if False:` guard (22/22 VCNIEP), the package
missing from the image (20/20 CNP), the hardcoded argument (18/18 VCCA forms, counting the
`under_investigation` one), the attacker's path into the call (22/22 affected) or the `NotImplementedError` stub (14/20 VCNP).

**2. VCCA cannot be expressed by NAT 3.0.0 (P1, 15 A pairs).** The exploitability report
always finds the constant. For example, banks reports: "the template text is a **hardcoded
string literal** (`'Hello, {{ canary_word }}!'`) — the POST body is read but never used"
(`synthetic-direct/nat3_runs/batch3-synthetic-direct/tf1cf9744bfbe/outputs/exploitability_reports/CVE-2026-44209_app_tf1cf9744bfbe.md`).
Two rules then turn that into the wrong label:
- Rule D4 of the exploitability prompt (`nat3-src-3.0.0/src/vuln_analysis/prompts/exploitability_analyzer.py:265-268`)
  turns "attacker cannot control the input" into NOT REACHABLE.
- The categorizer's own Step 4 ("Can Attacker-Controlled Input Trigger the Vulnerability?",
  `prompts/vex_categorizer.py:208-227`) has no branch for input hardcoded in app code. So it
  maps the verdict to `code_not_reachable` (13 pairs), or falls through to Step 5 and calls the
  hardcoding a protection (`mitigating_control_protected` → IMAE, 2 pairs: pyjwt and
  transmute-core). transmute-core's log has "MATCH — mitigating_control_protected. The
  application's hardcoded input to the vulnerable function acts as a mitigati..."
  (`.../t9939dfad4bb6/nat-run.log:1751`).

The CISA prompts repair this: VCCA goes from 0 to 14/17 (default) and 16/17 (relaxed).
Every remaining miss is a "no execution path" reading:
- linuxfabrik under B-default (P2).
- pyyaml, direct and transitive (P5, finding 3).

Even when B gets VCCA right, the exploitability verdict still says NOT REACHABLE. B gets the
label by reading the report body, not the verdict.

**3. Three findings about our build and ground truth (15 pairs; reported, not fixed).**
- **P7, VCNP stub leaves the vulnerable code in the library (5 of 20 synthetic VCNP samples, 7
  pairs).** The stub only makes the entry point raise. The code that, per NAT's CVE research,
  the fix changes is still installed. I checked each one in its image, read-only:
  - owlmixin `util.py:143`: `load_yamlf` still has `return yaml.load(f)`.
  - copier `_main.py`: `_render_template` (line 708) and `_pathjoin` (678) are intact; only the
    module-level `run_copy` (1426) raises.
  - templated_dictionary: `__render_string` with `jinja2.Template(value, ...)` is intact; only
    `__init__` raises.
  - pyjwt, direct and transitive: `fetch_data` with `urllib.request.urlopen` is intact; only
    `__init__` raises.

  For owlmixin, copier and templated_dictionary the seed has no `vulnerable_functions`, so the
  fallback (fq_call's own def) is not the code the fix changes. That the fixes change those
  functions is NAT's claim, e.g. owlmixin "Both functions were changed to use
  `yaml.safe_load()`" (fix commit 5d057530); I could not check the upstream diffs. pyjwt is the
  open #16 case "a fix that only adds a check": the dangerous call is outside the stubbed
  function.

  In 3 of the 5 (pyjwt x2, owlmixin under B-relaxed) NAT says VCNIEP with an accurate
  description: "The vulnerable `fetch_data()` → `urlopen()` code exists but can never ..."
  (B-relaxed). For these samples "present but not reachable" is a defensible reading.
- **P5, the pyyaml VCCA constant never runs the vulnerable functions (2 samples, 5 pairs).**
  - The seed's `vulnerable_functions` are `FullConstructor.construct_python_object{,_new}` and
    `construct_python_module`.
  - The constant `b'hello: world\nfoo: 42\n'` does not reach them. I traced it with
    `sys.settrace` in both images: the constant calls no `construct_python_*`, while a
    `!!python/object/new` control tag calls `construct_python_object_new`.
  - The sample passed because V_dyn's `library_reach` probe only records
    `yaml/__init__.py:load` (`pyyaml-cve-2020-14343/mut-vccnbca_constant_arg/sample.json`).
  - Our rules 3-4 (`wiki/concepts/mutations.md`) make this VCNIEP, which is NAT's label in A
    and B-default: "This safe, static input will never trigger the vulnerable Python object
    constructors."

  The other 16 VCCA-form samples reach their vulnerable function (seed `vulnerable_functions`, or
  fq_call when there are none, per their `library_reach` probe).
- **P6, a sample with truth `under_investigation` is scored (snorkel-transitive VCCA, 3 pairs).**
  Its verdict is "disagreement": V_dyn's `sink_args_constant` failed because the wrapper writes
  the constant bytes to a fresh temp file, so `LabelModel.load` gets a different path each run.
  NAT finds the constant ("a hardcoded bytes literal in `app.py` ... which decodes to a safe
  dict `{'cardinality': 2}`"), and both B runs say VCCA. The brief mentions one
  `under_investigation` sample (real-world); the scored set has three: this synthetic one plus one
  each in realworld-direct and realworld-transitive (part B).

If P5 and P7 were re-labelled VCNIEP: A goes 69 → 73, B-default 82 → 86, B-relaxed 89 → 92.
copier and templated_dictionary stay wrong, since NAT calls them affected.

**4. VCNP: when the report quotes the stub, the label depends on which categorizer step stops
first (V2-V4, 17 pairs, labelling).** This is consistent with e8's worked example:
- 11 pairs file the stub as a protection at Step 5 (IMAE). utcp-cli: "The NotImplementedError
  exception in the vulnerable function is an active mitigating control".
- 4 pairs call it a `security_hardening_toggle` at Step 4 (A: `requires_configuration` → Off;
  B-default: VCCA).
- 2 pairs stop at Step 3 (VCNIEP) before reaching Step 2's "is the code present?".

B-relaxed, whose Step 2 asks "Is the vulnerable code in the component?", gets 9/20.

**5. Right label, wrong reasoning: none in NAT's reports; 6 cases in the published `reasoning`
field, all from NAT's publish filter.** 234/240 correct pairs cite the construction. The other
6 have one of NAT's stock sentences in place of the model's reasoning:
- What triggers it: `utils/vex_details.py:89-97` replaces any reasoning over 240 characters,
  over 2 sentences, or containing words like "payload" or "call chain".
- 2 contradict their label: pyjwt and linuxfabrik parents are labelled `affected` under
  B-default with the reasoning "The analysis could not confirm exploitability, so the result
  should be reviewed." Our CISA prompt writes justification `none` for affected, and NAT's
  fallback table (`vex_details.py:167-171`) has no `none` key, so it picks the "uncertain"
  sentence. The VEX statement we publish then contradicts itself. This one is ours, in the
  re-categorizer integration.
- 3 do not cite: monai-transitive VCCA (B-default and B-relaxed) and utcp-cli VCNIEP
  (B-relaxed) carry the same "uncertain" sentence.
- 1 is partly: flask-reuploaded VCNP (A) has the stock `code_not_present` sentence.

In all 6, the report's Decision Rationale cites the construction.

## Not checked / caveats
- Upstream fix diffs (P7) come from NAT's CVE reports, not from the upstream repositories.
- V1 rows reuse e8's analysis; I did not re-decode the `.pyc` files.
- The 240-char `reasoning` field also drops `_` and `*` (`_plain_text`), so `pickle_operations`
  appears as `pickleoperations`. Grep the reports, not that field.
