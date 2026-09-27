# Mutation limitations — three things that need a decision

1. **Our labels do not match CISA's.** Our VCNP is their VCNIEP.
2. **Two justifications collapse into each other**, in two different places.
3. **Per-mutation limitations**, one short list each.

Evidence: `rq1_llm_synth_v3` (transitive, 10 seeds, N=113) and `rq1_run5`
(direct, 7 seeds). What each transform *does*: `NOTE-mutation-reference.md`.
What was built: `NOTE-new-mutations-status.md`.

---

# 1. The CISA label problem

## The short version

CISA separates "the vulnerable code is **not in the artifact**"
(`vulnerable_code_not_present`) from "it **is** in the artifact but is never
reached" (`vulnerable_code_not_in_execute_path`).

**Our VCNP never touches the artifact.** It rewrites the call site and leaves the
library installed at its vulnerable pin:

```python
# our "vulnerable_code_not_present" mutant
from monai.auto3dseg.utils import algo_from_pickle   # still imported
def load_algo(p):
    return json.load(p)                              # only this line changed
```

`monai` is still pinned. `algo_from_pickle` is still on disk, still vulnerable.
**Under CISA's definition this is `vulnerable_code_not_in_execute_path`.**

So our VCNP and our VCNIEP are **two mechanisms for one CISA justification** —
the call is removed, versus the call is dead-guarded.

## It is not one mislabel — the three VCNP branches land in three places

VCNP is three transforms sharing a name:

| branch | the mutant | what it actually is under CISA |
|---|---|---|
| callable-swap | `json.load(p)` replaces the sink | `vulnerable_code_not_in_execute_path` |
| keyword-gated | `yacc.yacc(...)` minus `picklefile=` | `vulnerable_code_not_in_execute_path` |
| shell | `subprocess.run(shlex.split(cmd), shell=False)` | **`inline_mitigations_already_exist`** |

The shell case is the clearest. Verified on `kubectl-mcp-tool`: the app builds
`cmd = f"kubectl {body}"`, and the mutant **still calls the sink, still reaches
it, and still feeds it attacker data**. It is safe only because argv form pins
the program to `kubectl` and blocks metacharacter chaining. That is an inline
mitigation by definition.

## Scorecard

| ours | what it really is | correct? |
|---|---|---|
| VCNP — callable-swap | `not_in_execute_path` | **no** |
| VCNP — keyword-gated | `not_in_execute_path` | **no** |
| VCNP — shell | `inline_mitigations` | **no** |
| VCNIEP | `not_in_execute_path` | yes |
| VCCNBCA | `cannot_be_controlled` | yes |
| IMAE | `inline_mitigations` | yes |
| CNP | `component_not_present` | yes |

**Four of seven are right. Every wrong one is a VCNP branch.**

A real `vulnerable_code_not_present` would have to change the **artifact** —
install a build of L without the vulnerable function. That makes it a sibling of
CNP, not of the source transforms. **We do not have that justification at all.**

## Decision

| option | cost |
|---|---|
| **(a) Document the divergence** — state that our VCNP means "call site removed" and CISA's means "code absent" | none; but the paper must stop claiming CISA conformance |
| (b) Rename — fold VCNP into VCNIEP, move shell to IMAE | invalidates every existing dataset label; loses a real mechanism distinction |
| (c) Build an artifact-level VCNP | new fixture shape + per-mutant image build |

**Recommendation: (a) now, (c) as future work.**

> Check the exact CISA wording against the primary document before publication —
> this is a claim about *their* definitions, not only about our code.

---

# 2. Where mutations collapse

Collapse = two justifications producing the **same program**, so the label is
arbitrary.

## 2.1 IMAE → VCNP — handled, in two mechanisms

IMAE collapses whenever the CWE's only mitigation **is** the seed's declared
`safe_alternatives`:

| CWE | safe alternative | mitigation | same? |
|---|---|---|---|
| 502 | `yaml.safe_load` | `yaml.safe_load` | **yes** → registry `None` |
| 94 | `SandboxedEnvironment` | `SandboxedEnvironment` | **yes** → no Xi_cwe entry |
| 78 / 77 | `shlex.split` + `shell=False` | `shlex.quote`, shell kept | **no** → entry added |

CWE-78 is the clean case: VCNP **removes** the shell, IMAE **keeps** it and quotes
the argument. Different programs, different claims.

Two guards enforce this: the registry's explicit `None` for deserialization, and
the absence of an `xi_cwe.yaml` entry for CWE-94/918. `_apply_sanitize` refuses
rather than minting a VCNP sample wearing an IMAE label. **No action needed.**

## 2.2 VCNP ↔ VCCNBCA on keyword-gated sinks — open

On `ply` the two mutants differ by a single keyword:

```python
yacc.yacc(debug=False, write_tables=False, outputdir=d)                  # VCNP
yacc.yacc(debug=False, write_tables=False, picklefile=b"", outputdir=d)  # VCCNBCA
```

Both leave `yacc.yacc(...)` in place.

RQ2 is evidence the distinction is currently unlearnable:
`cannot_be_controlled_by_adversary` scored **0/27 for both generators**.

**Recommendation: generalize φ to "no call remains in its vulnerable form" and
name the three shapes in Table 1.** The alternative — reclassifying
argument-neutralization as VCCNBCA — would give `ply` two VCCNBCA samples that
differ by one keyword and carry an identical label, and zero VCNP samples. That is
a degenerate duplicate pair, worse than the ambiguity it removes.

Note §1 partly resolves this: under CISA the keyword-gated shape is
`not_in_execute_path` and the shell shape is `inline_mitigations` — **neither is
VCNP or VCCNBCA.**

## 2.3 VCNP's shell branch ↔ IMAE — open

Both apply a `shlex` mitigation to the same sink. Same decision as §1.

---

# 3. Per-mutation limitations

## VCNP

- **Mislabelled** (§1). All three branches belong to other CISA justifications.
- **Keeps the original arguments**, so the alternative must be a true drop-in.
  5 of 7 are not: monai/snorkel crash on type, utcp-cli on arity (4 args to a
  1-arg function), the three jinja2 seeds run but never render.
- **The vulnerable import survives.** φ counts *calls*, not symbols — a "not
  present" mutant still has `from monai... import algo_from_pickle` at the top.
- **The shell branch is dead code in v3** (0 seeds use it).
- Refuses without `safe_alternatives`, so `terminal-controller` has no VCNP sample.
- *(The missing-import bug is fixed — see `NOTE-new-mutations-status.md`.)*

## VCNIEP

- **Statement-level only.** A sink inside a comprehension, a `with` header, a
  decorator or a nested expression would not be wrapped. No current seed hits it.
- Wrapping `return f(x)` leaves the function returning `None`.

Otherwise the cleanest of the three, and its label matches CISA.

## VCCNBCA

- **Mut and V_spec disagree on keyword arguments.** Mut nulls tainted kwargs;
  V_spec skips all non-gate kwargs as "config". **The oracle cannot catch a Mut
  miss.**
- **The taint set is shallow** — only bare names. `f(t=body.decode())` and
  `f(t=d["k"])` slip through, and because of the point above nothing catches them.
- **The constant is type-blind** (`b""` everywhere), so the sink usually raises.
  V_dyn records only `runnable`/`side_effect`, so "ran harmlessly" and "crashed
  and was swallowed" are indistinguishable. **V_dyn contributes no evidence for
  these samples.**
- **Dead taint and stale prose left behind.** pyjwt's mutant is labelled
  `not_affected` while its own docstring still says *"enabling SSRF to any
  reachable endpoint"*. Worth testing against RQ2's 0/27 — strip the comments and
  re-score.

## IMAE (new)

- Only the **directly-wrapped** case. `run(f"ls {quote(u)}", shell=True)` needs
  dataflow inside an expression and raises instead.
- **Yields 1 sample.** Constructible, not scoreable. Needs more shell-sink fixtures.
- `kubectl_mcp_tool` declares CWE-94 despite being a shell sink; if that label is
  wrong, fixing it buys a second IMAE fixture for free.

## CNP (new)

- **V_dyn cannot observe the component's absence** — one shared sandbox per seed,
  and the Dockerfile still pins the library. **Do not ship CNP samples yet.**
- Same applies to CodeQL V_stat: a reachability analyzer over a closure that still
  contains L will still find the path.
- Inapplicable to `eval`/`exec` sinks (3 of 7 direct seeds) — correct, the
  "component" is the interpreter.

## Affects everything

**"Admitted because it crashed" is structural.** The app wraps the sink in
`except Exception`, and V_dyn records only `runnable` and `side_effect`. So *any*
crashing mutant is admissible. That one fact is the root cause of VCNP's import
bug, VCCNBCA's vacuous dynamics, and CNP's V_dyn gap — three symptoms, one cause.

One seed-level bug remains: **`utcp-cli`'s Mut and V_spec target different
symbols**, so VCNP passes vacuously and VCNIEP/VCCNBCA are falsely rejected. Both
of v3's `under_investigation` samples are this.

---

# What needs a decision

| | decision |
|---|---|
| 1 | **CISA divergence** (§1) — document, rename, or build artifact-level VCNP |
| 2 | **VCNP ↔ VCCNBCA collapse** (§2.2) — generalize φ, or reclassify |
| 3 | **CNP** — per-mutant image build, or ship as V_spec ∧ V_stat with the limit stated |
| 4 | **`utcp-cli`** — which symbol is the sink |
| 5 | **VCCNBCA** — align V_spec with Mut on keyword taint |

1 and 2 are judgement calls. 3, 4, 5 are mechanical once decided.
