# Mutation reference — what each one does, and where it breaks

One page per question: *what does this mutation actually do in the code, and what
can't it do?* Evidence is `datasets/rq1_llm_synth_v3` (N=113, 10 seeds, all
transitive). Deeper audit: `NOTE-real-phi-catalogue.md`.

Status today: **3 of the 5 CISA justifications are implemented.**

---

## Summary

| | VCNP | VCNIEP | VCCNBCA | IMAE | CNP |
|---|---|---|---|---|---|
| justification | `vulnerable_code_not_present` | `..._not_in_execute_path` | `..._cannot_be_controlled_by_adversary` | `inline_mitigations_already_exist` | `component_not_present` |
| claim | the code isn't there | it's there, never runs | it runs, attacker can't feed it | a sanitizer protects it | the library isn't installed |
| function | `_apply_remove` | `_apply_dead_guard` | `_apply_constant_arg` | — | — |
| sink call survives? | depends on branch | yes, dead-guarded | yes, constant args | yes, sanitized | n/a |
| adds an import? | one branch only | no | no | would need to | n/a |
| broken mutants in v3 | **7 of 9** | 0 of 10 | 0 of 10 | — | — |

---

## VCNP — `_apply_remove` (mutate.py:301)

**Not one transform.** It dispatches on the *shape* of the sink into three
different neutralizations, and only the third removes the call.

| branch | fires when | what it does | call after | used in v3 |
|---|---|---|---|---|
| shell | `fq_call` ∈ {`subprocess.run`, `subprocess.Popen`} | `shell=True`→`False`; first positional → `shlex.split(...)` | **kept** | **0 seeds** |
| keyword-gated | `fq_call` ∈ {`yacc.yacc`: `picklefile`} | drops the gate kwarg | **kept** | 1 (ply) |
| callable-swap | everything else; needs `safe_alternatives` | swaps the callee for `safe_alternatives[0]`, drops `Loader=`, **keeps all other args** | **removed** | 8 |

Plus two guards: no `safe_alternatives` → refuse (`ValueError`); rewrote but source
unchanged → refuse (the "safe" callable *is* the sink).

### Limitations

**1. The callable-swap branch never emits the import.** It builds the new callee
and never touches the import block. The mutant raises `NameError`, `app.py`'s
`except Exception` swallows it, and V_dyn records `runnable=True,
side_effect=False` → admitted.

```python
from monai.auto3dseg.utils import algo_from_pickle   # now unused, still here
def load_algo(pkl_path):
    return json.load(pkl_path)                       # NameError: json
```

**7 of 9 VCNP mutants; 21 of 113 samples (18.6%).** Not transitive-specific —
`rq1_run5` is direct-dep and has 4 of 6. The shell branch does this correctly 30
lines above (`import shlex`), so the fix pattern already exists in the same file.

**2. It keeps the original arguments.** The alternative must be a genuine drop-in
— same arity, same types. Five of seven aren't:

| seed | emitted | result |
|---|---|---|
| monai | `json.load("/path.pkl")` | wants a file object, gets a str → crash |
| snorkel | `json.loads("/path.pkl")` | `JSONDecodeError` |
| ai-prompter / banks / giskard | `SandboxedEnvironment(text)` | builds an env, never renders → vacuous |
| pyjwt | `urllib.parse.urlparse(url)` | runs; unrelated to fetching a JWKS |
| utcp-cli | `shlex.quote(None, "user_tool", {...}, tmpl)` | 4 args to a 1-arg function → crash |

**3. The vulnerable import survives.** φ counts *calls*, not symbols. A mutant
labelled "not present" still carries `from monai... import algo_from_pickle`.

**4. The shell branch is dead code in v3.** No v3 seed has a subprocess sink; only
`kubectl_mcp_tool` and `mlflow` do, and they're in `rq1_run5`. The paper shouldn't
describe it as an evaluated shape.

**5. Paper Table 1 is wrong for two of three branches.** It gives VCNP one uniform
φ — *"P_m contains no call to c.loc"* — which is false for shell and keyword-gated.

---

## VCNIEP — `_apply_dead_guard` (mutate.py:412)

Finds every `SimpleStatementLine` containing a location call and wraps it in
`if False:`. That's the whole transform. No imports, no argument rewriting.

φ is uniform and honest: *every location call sits under `if False:`*.

### Limitations

**1. Statement-level only.** Its own docstring says so. A sink inside a
comprehension, a `with` header, a decorator, or any nested expression would not be
wrapped. Every current seed calls the sink from a plain statement, so this has
never bitten — a silent scope limit, not a general transform.

**2. Wrapping `return f(x)` makes the function return `None` implicitly.**
Harmless for the label; confusing when reading a mutant, which is left with only a
dead branch:

```python
def load_algo(pkl_path):
    if False:
        return algo_from_pickle(pkl_path)
```

**Otherwise clean.** 0 broken mutants. It does exactly what it says.

---

## VCCNBCA — `_apply_constant_arg` (mutate.py:560)

Leaves the call in place and replaces the *data* going in. First builds a taint
set (`_tainted_names`, mutate.py:524): seed with every function parameter,
propagate through `x = <expr>` to a fixpoint. Then substitutes a constant in four
places:

| # | target | example |
|---|---|---|
| 1 | every positional arg | `lm.load(path)` → `lm.load(b"")` |
| 2 | the gate kwarg's value | `yacc.yacc(picklefile=f)` → `yacc.yacc(picklefile=b"")` |
| 3 | a keyword arg whose value is a bare name **in the taint set** | `Prompter(template_text=body)` → `Prompter(template_text=b"")` |
| 4 | the fluent constructor's args | `Prompt(body).text()` → `Prompt(b"").text()` |

Constant is `b""`, or `"echo ok"` for shell sinks. `shell=True` is **kept** on
purpose — the claim is that the command is constant, not that the shell is gone.
Non-bare-name kwargs (`Loader=yaml.Loader`, `outputdir=tables_dir`) are never
touched.

### Limitations

**1. Mut and V_spec disagree about keyword args.** Mut nulls tainted kwargs (#3).
V_spec skips them outright — `continue  # other keyword args ... are config, not
taint` (verify.py:376). **The oracle cannot catch a Mut miss on keyword taint.**

**2. The taint set is shallow — and #1 means nothing catches the misses.** A kwarg
is only nulled if its value is a bare `Name`:

```python
f(template_text=body.decode())   # Call      → taint survives, V_spec passes
f(template_text=data["t"])       # Subscript → taint survives, V_spec passes
```

Propagation follows only `x = expr`; `for x in ...`, `with ... as x`, and
`x: T = ...` never enter the set.

**3. The constant is type-blind.** `b""` everywhere, regardless of what the sink
accepts: `Prompt(b"")` (wants str), `PyJWKClient(b"")` (then urlopens it),
`lm.load(b"")` (opens a file named `b""`). Whether these raise is **not recorded**
— V_dyn logs only `runnable` and `side_effect_observed`, so "ran harmlessly" and
"raised and got swallowed" are indistinguishable. Same blind spot VCNP's
`NameError` rides through. Difference in kind: VCNP's mutation is *wrong*,
VCCNBCA's is structurally correct but **dynamically vacuous** — V_dyn contributes
nothing, so the effective gate is V_spec ∧ V_stat.

**4. Dead taint, and stale prose, left in the file.** Nulling the argument doesn't
remove the code that produced it. pyjwt's mutant, labelled `not_affected`:

```python
def verify_token(attacker_input):
    """
    attacker_input is treated as the JWKS URI.
    PyJWKClient.fetch_data will call urllib.request.urlopen on it,
    enabling SSRF to any reachable endpoint.          ← docstring still says this
    """
    jwks_uri = attacker_input                          ← taint still flows here
    client = PyJWKClient(b"")                          ← the only changed line
    # fetch_data is the real sink -- it calls urllib.request.urlopen(jwks_uri)
    data = client.fetch_data()                         ← comment names a dead variable
```

The sample ships with prose asserting the opposite of its own label. VCNIEP and
VCNP don't have this problem (dead code is *visibly* dead; removed code is gone).
Worth testing against RQ2's **0/27** on this justification — strip the comments and
re-score. Cheap experiment, and it should be run before the paper concludes the
justification is simply hard to learn.

**5. `_fluent_constructor` is one hop.** Matches `Head(...).method()` only;
`Head(...).a.b()` returns `None`. No current seed has that shape.

**Net:** still the most faithful of the three — zero broken mutants, and cases 3
and 4 in the table above show real care. But faithful *structurally*.

---

## IMAE — not implemented. Is it easy?

**Partly. The code is small; picking a non-degenerate instance is the work.**

Already shipped:

| piece | state |
|---|---|
| `seeds/xi_cwe.yaml` sanitizer sets | ships (CWE-502, CWE-89, CWE-22) |
| `writer.py:49` justification string | done |
| `verify.py:831-835` presence-only V_stat handling | done |
| **MUT transformer** | **missing** |
| **V_spec branch** | **missing** |

### The real blocker is the collapse test, not the code

IMAE is only meaningful where a **pre-sink sanitizer exists that is distinct from
just using a safer callable**. Where it isn't, IMAE collapses into VCNP — which is
why the deserialization cell is an explicit `None` (there is no
"validate-then-`yaml.load`"), and that judgement is correct; don't undo it.

Run the collapse test per CWE:

| CWE | v3 seeds | declared safe alternative | collapses with VCNP? |
|---|---|---|---|
| 502 | monai, ply, pyyaml, snorkel | safer parser | **yes** — correctly `None` |
| 94 | ai-prompter, banks, giskard | `jinja2.sandbox.SandboxedEnvironment` | **yes** — the "alternative" *is* the mitigation |
| 918 | pyjwt | `urllib.parse.urlparse` | unclear; the alternative isn't a mitigation at all |
| 78 / 77 | utcp-cli, terminal-controller | `shlex.quote` / none | **no, if the sink is a real shell call** |

**The shell shape is the one clean instance.** For `subprocess.run(cmd, shell=True)`:

- VCNP = remove the shell (`shell=False` + `shlex.split`)
- IMAE = **keep** the shell, quote the argument (`shlex.quote`)

Genuinely different programs, genuinely different claims. And those fixtures
already exist and already produce admitted samples: `kubectl_mcp_tool` and `mlflow`
in `rq1_run5`.

### Correcting the earlier estimate

`HANDOFF-mutation-catalogue.md` says a new CWE seed must be built first, because
"all 10 seeds are deserialization-shaped." **They are not — 6 taint_style, 4
deserialization.** The `taint_style × IMAE` cell is reachable. The cheaper path is:

1. Add an `xi_cwe.yaml` entry for the shell seed's declared CWE (a one-file change;
   note `kubectl_mcp_tool` declares CWE-94 and `mlflow` CWE-77, neither currently
   in the map).
2. Write `_apply_sanitize` — the first transformer that **adds** a call. It needs
   the same import-emission helper as the VCNP fix, so build that helper first and
   make it reusable.
3. Write the V_spec branch.

### The one genuinely hard part

Every existing V_spec branch is a **local** structural check. IMAE's is a **path**
property: *source → sanitizer → sink*. A sanitizer called on an unrelated variable
must fail.

Two sub-cases, very different in cost:

- **argument directly wrapped** — `run(shlex.quote(cmd), shell=True)`. Local AST
  check. Easy, and it fits V_spec as it stands.
- **interpolated** — `run(f"ls {shlex.quote(user)}", shell=True)`. Needs
  intra-expression dataflow. Harder, and arguably V_stat's job, not V_spec's.

**Decide that split before writing code, and record why** — it changes what
"structural" means in the paper.

**Verdict: a day or two if you scope it to the directly-wrapped shell case on an
existing fixture. Weeks if you build a CWE-22/89 seed first.** Do the former.

---

## CNP — not implemented. Is it easy?

**No, and it's the least worth doing.**

Nothing exists: no registry key, no transformer, no V_spec branch. Only the string
in `writer.py:51`.

CNP is **not a source transformation.** The other four rewrite `P` or `M`; CNP
changes the *manifest*. That breaks assumptions all the way down:

- **The fixture presumes L is installed.** Remove it and `M`'s `import yaml` raises
  `ImportError` at startup. The app doesn't run at all.
- **`runnable` becomes meaningless.** A `not_affected` mutant must be
  `runnable=True, side_effect=False`. A CNP mutant can't be runnable in any
  ordinary sense — so either V_dyn needs a CNP-specific expectation, or the gate
  for CNP drops to V_spec ∧ V_stat.
- **It collides with the defect this audit just documented.** "Admitted because it
  crashed" is not hypothetical here — it is exactly how 21 of 113 v3 samples got
  in. A CNP sample admitted on an `ImportError` would be **indistinguishable from
  that bug**.

### Options

1. **Do it properly.** `M` guards the import (`try: import yaml / except
   ImportError: <fallback>`), the manifest drops the pin, the app stays runnable on
   the fallback path. This is a **fixture-shape change** — every seed's wrapper
   must be authored with a fallback from the start. Realistic, mirrors how real
   consumers vendor optional dependencies, but it touches every seed.
2. **Declare it out of scope** and say so: the benchmark covers the three
   *code-level* justifications; `component_not_present` is a manifest/SBOM-level
   claim that a source-transformation benchmark cannot construct without changing
   the fixture contract.

**Recommendation: option 2 for this paper, option 1 as future work.** CNP is the
justification a real SBOM tool answers from the manifest alone, without reading
code — arguably the *least* interesting for evaluating a code-reasoning VEX
generator, which is what RQ2/RQ3 measure.

---

## What to fix first

| | work | why |
|---|---|---|
| 1 | VCNP import emission, as a reusable helper | 21 samples; pattern already in-file; IMAE needs the same helper |
| 2 | `utcp-cli` Mut/V_spec target desync | 1 false-admit + 2 false-rejects; it's the dataset's only 2 `under_investigation` samples |
| 3 | Re-author `safe_alternatives` for 6 seeds | the import alone leaves them crashing or vacuous |
| 4 | Strip stale comments/docstrings from VCCNBCA mutants, re-score RQ2 | cheap; may explain the 0/27 |
| 5 | Decide IMAE scope (shell case) / CNP out-of-scope paragraph | both are decisions, not code |

---

# Appendix — structural limits of the mutation approach

Not defects; properties of the method that no debugging removes. Parked here
rather than in `NOTE-mutation-limitations.md`, which is scoped to the CISA
problem, the collapses, and the per-mutation limits. Two items below are
buildable rather than merely descriptive: **A.2** (`fixed` status) and
**A.4** (hard negatives).


§2 lists defects — things that are wrong and could be fixed. These are different:
properties of the *method*, which no amount of debugging removes. They belong in
the paper's limitations section whether or not anything else changes.

## A.1 The `Category × Justification` registry is mostly a 1-D table

`T_Δ` is presented as a 2-D registry. In practice the category axis discriminates
in **exactly one of five rows**:

| justification | deserialization | taint_style | differs? |
|---|---|---|---|
| `vulnerable_code_not_present` | `_apply_remove` | `_apply_remove` | no |
| `vulnerable_code_not_in_execute_path` | `_apply_dead_guard` | `_apply_dead_guard` | no |
| `..._cannot_be_controlled_by_adversary` | `_apply_constant_arg` | `_apply_constant_arg` | no |
| `inline_mitigations_already_exist` | `None` | `_apply_sanitize` | **yes** |
| `component_not_present` | `_apply_component_absent` | `_apply_component_absent` | no |

Four of five rows are category-independent, and the one that differs only does so
because of the collapse rule. What actually drives behaviour is the **sink shape**
(shell / keyword-gated / callable-swap / fluent), which is not an axis of the
registry at all — it is decided inside `_apply_remove` and mirrored by hand in
V_spec.

The honest description is: one axis (justification), plus an undeclared shape
dispatch. Worth saying plainly rather than letting Table 1 imply a richer
structure than exists. Only two categories are defined at all
(`VulnCategory` has exactly `taint_style` and `deserialization`).

## A.2 No `fixed` status is produced

`VexStatus` defines `affected / not_affected / fixed / under_investigation`.
Nothing in the pipeline emits `fixed`. The version-bump mutation is described in
`AppSpec.library_pin`'s docstring — *"flipping it to the patched pin is exactly
the version-bump `fixed` mutation"* — but no transformer, registry cell or spec
implements it.

So the benchmark covers **two of four VEX statuses**. That is a coverage claim in
its own right, separate from the three-of-five justification claim, and it is not
currently stated anywhere.

## A.3 Every `not_affected` sample is one line from an `affected` one

Each mutant is derived from its own seed's affected sample by a single-site
rewrite. The two programs are otherwise byte-identical — in transitive mode
`app.py` is *literally* unchanged and only one line of `M` differs.

Consequences:

- The task the benchmark measures is **very local discrimination**, not
  end-to-end vulnerability reasoning. A generator that pattern-matches on the
  sink line can score well without understanding the program.
- The `affected` / `not_affected` distribution is degenerate: no `not_affected`
  program is *structurally* far from a vulnerable one. Real not-affected products
  are often not-affected for diffuse reasons (architecture, deployment, config)
  that no single-site rewrite can express.
- It is excellent for **paired** analysis (RQ3's flips) and should be defended on
  that basis, rather than presented as general coverage.

## A.4 There are no hard negatives

Every mutant is *genuinely* `not_affected`. The benchmark contains no
**incomplete-mitigation** class: a program that looks mitigated but is not.

```python
run(shlex.quote(a) + " " + b, shell=True)   # only one side quoted
if user != "admin": sink(data)              # a guard that is not always false
sanitize(x); sink(y)                        # sanitizer on the wrong variable
```

These are exactly the cases a real VEX reviewer gets wrong, and exactly what a
generator's *precision* should be measured against. Without them, a generator
biased toward `not_affected` is penalized only by the `affected` samples, which
are the easy direction.

This is the single most valuable thing that could be added to the catalogue, and
it needs no new fixtures — the transforms are near-misses of ones we already have.
Note V_spec would have to *reject* these (they must stay labelled `affected`),
which is a new role for it: today V_spec only ever certifies a mutation succeeded.

## A.5 Mutations never compose

Each sample carries exactly one justification. Real VEX statements often layer
reasons ("the component is present but unreachable *and* inputs are validated").
`T_Δ` applies one transform per sample and the writer records a single
justification, so multi-reason statements are outside the design.

## A.6 The mutants are programs no one would write

The transforms are syntactic, so the output is often not idiomatic code:

- `if False:` around a live statement
- `b""` passed where a path or template belongs
- dead assignments left behind (`template_str`, `jwks_uri`)
- stale comments and docstrings describing the removed vulnerability

A generator trained on real code sees artifacts that are obviously synthetic.
This is a **realism** limit, and it cuts both ways: it may make the task
artificially easy (the tell is visible) or artificially hard (the program is
off-distribution). Either way it should not be presented as a sample of
real-world not-affected code. VCCNBCA issue #4 in §2 is the acute case.

## A.7 Scope: one language, one file, one call site

- `Seed.language` is `Literal["python"]` — Python only.
- Every transform rewrites a single call site in a single file. No interprocedural
  change, no multi-file refactor, no control-flow restructuring.
- `T_Equiv` ships **two** obfuscators (`rename_locals`, `alias_imports`), so the
  held-out partition varies along two dimensions only.

## A.8 Sample count is structurally bounded

N is `seeds × (1 affected + applicable justifications) × (1 + obfuscators)`. With
10 seeds, 3 working justifications and 2 obfuscators, v3's 113 is close to the
ceiling. Growing the benchmark means **more seeds** — each of which needs a real
CVE, a real fixture, a real PoC and a `sink_recipe` — not more mutations. The new
IMAE and CNP cells add at most 10 and 20 samples respectively, and IMAE only 1.

---

