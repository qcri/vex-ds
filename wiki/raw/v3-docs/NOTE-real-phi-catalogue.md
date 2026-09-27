# NOTE — the real φ of each mutation (Part A deliverable)

**Status:** audit complete, read-only. Nothing changed in the pipeline.
**Scope:** `pipeline/vexds/mutate.py`, `pipeline/vexds/verify.py`, all 10 seeds and
113 samples of `datasets/rq1_llm_synth_v3`, cross-checked against
`rq1_run5` (direct-dep), `rq1_llm_synth_final`, `run10`, `rq4_deptransitive`.
**Supersedes:** the single uniform φ for VCNP in paper Table 1.

---

## 0. Two facts that frame everything below

**`rq1_llm_synth_v3` is 100% transitive.** All 10 seeds declare
`location.transitive: true` with a non-empty `reach_via`. There is not a single
direct-dependency sample in v3. Any statement in the paper about v3 is a
statement about `P → M → L` fixtures only.

**Mutation mode changes which file is rewritten, not which transform runs.**
Both entrypoints resolve the same cell of `T_Δ` via `_lookup_transform`
(`mutate.py:617`), so the transform is mode-independent; only the target differs.

| | direct (`apply_mutation`) | transitive (`apply_mutation_transitive`) |
|---|---|---|
| file Mut rewrites | `app.py` | `M`'s file; `app.py` byte-identical |
| `reach_via` during Mut | as declared (empty for direct seeds) | **cleared** — matches the real sink inside `M` |
| file V_spec scans (`not_affected`) | `app.py` | resolved wrapper file, `reach_via` cleared (`verify.py:1669-1673`) |
| file V_spec scans (`affected`) | `app.py` + `reach_via` | `app.py` + `reach_via` |

The consequence that matters: in transitive mode the mutation lands in a small
wrapper `__init__.py` whose import block was written to import only what the
*vulnerable* code needed. That is why §2's missing-import defect bites hardest
there — but it is **not** transitive-specific (see §2.3).

---

## 1. The real φ, per (shape, justification)

`T_Δ` is `Category × Justification ⇀ Transformer` (`mutate.py:580-610`), but the
*category* axis does not discriminate: `deserialization` and `taint_style` map to
the **same three functions**. The axis that actually changes behaviour is the
**sink shape**, which is decided inside `_apply_remove` and mirrored in V_spec.

### VCNP — `vulnerable_code_not_present` (`_apply_remove`, mutate.py:301)

Three branches, dispatched in this order. Only the third removes the call.

| # | shape | selector | what Mut does | `c.loc` after | φ that V_spec really checks | emits import? |
|---|---|---|---|---|---|---|
| 1 | shell | `fq_call ∈ _SHELL_SINKS` = {`subprocess.run`, `subprocess.Popen`} | `shell=True`→`False`; first positional → `shlex.split(...)` | **kept** | *no call still carries `shell=True`* | **yes** (`import shlex`, mutate.py:312-314) |
| 2 | keyword-gated | `fq_call ∈ _GATED_SINKS` = {`yacc.yacc`: `picklefile`} | drop the gate kwarg | **kept** | *no call still carries `picklefile=`* | n/a (nothing new referenced) |
| 3 | callable-swap | default; requires `safe_alternatives` | swap callee → `safe_alternatives[0]`, drop `Loader=`, **keep every other argument** | **removed** | *zero calls to `c.loc`* | **no** ← defect, §2 |

Sub-cases of branch 3:
- **method sink + single-segment alternative** (`LabelModel.load` → `load_from_json`):
  the receiver is preserved and only `.attr` is swapped (`mutate.py:187-193`).
- **no-op guard**: if call sites were rewritten but the source is byte-identical,
  Mut raises `ValueError` — this is the `ply` shape where the declared "safe"
  callable *is* the sink (`mutate.py:339-346`).
- **no `safe_alternatives`**: Mut raises `ValueError` and **no VCNP sample is
  produced at all**. This is why `terminal-controller` has only 2 mutants in v3.

**Shape distribution in v3 (N=10 seeds):**

| shape | seeds | which |
|---|---|---|
| shell | **0** | — the branch is **dead code in v3** |
| keyword-gated | 1 | `ply` |
| callable-swap | 8 | everyone else |
| refused (`safe_alternatives: []`) | 1 | `terminal-controller` |

No v3 seed has `subprocess.run`/`subprocess.Popen` as its `fq_call`; only
`kubectl_mcp_tool` and `mlflow` do, and neither is in v3. So **both** the Mut and
the V_spec shell branches are unexercised by the published dataset. The paper
should not describe the shell shape as an evaluated case.

### VCNIEP — `vulnerable_code_not_in_execute_path` (`_apply_dead_guard`, mutate.py:412)

φ is uniform and honest: *every location call sits under `if False:`*. Two real
scope limits, neither of which currently bites:

- **Statement-level only.** It wraps the enclosing `SimpleStatementLine`. A sink
  inside a comprehension, a `with` header, a decorator or a nested expression
  would not be wrapped. Every v3 seed calls the sink from a plain statement.
- **Implicit `None` return.** Wrapping `return f(x)` leaves the function returning
  `None`. Observed in v3, e.g. `monai`'s mutated `load_algo` has *only* a dead
  branch left. Harmless for the label; relevant when reading a mutant.

No import introduced → §2's defect cannot occur. Confirmed: 0/10 VCNIEP mutants in
v3 have an unbound name.

### VCCNBCA — `vulnerable_code_cannot_be_controlled_by_adversary` (`_apply_constant_arg`, mutate.py:560)

φ: *every location call takes only constant-literal arguments*. The most faithful
of the three. What it constant-ifies:

- every **positional** argument → `b""`, or `"echo ok"` for a shell sink;
- the **gate kwarg's value** for a keyword-gated sink (`picklefile=b""`);
- a **keyword-passed bare Name** that is in the precomputed taint set
  (`_tainted_names`, a parameter-seeded fixpoint) — so `content_template=user_input`
  is nulled but `outputdir=tables_dir` and `Loader=yaml.Loader` are not;
- the **fluent constructor's** args for a `Head(...).method()` sink.

`shell=True` is deliberately **kept** — the claim is that the command is constant,
not that the shell is gone. No import introduced; 0/10 unbound names in v3.

---

## 2. Defect 1 — VCNP branch 3 never emits the import

### 2.1 Confirmed, 7 of 9 VCNP mutants in v3

`_RemoveLocationCall._safe_call` builds the new callee and never touches imports.
Static unbound-name check over every mutated wrapper:

| seed | VCNP mutant | unbound |
|---|---|---|
| ai-prompter | `vcnp_remove_render` | `jinja2` |
| banks | `vcnp_remove_prompt_text` | `jinja2` |
| giskard-agents | `vcnp_remove_render` | `jinja2` |
| monai | `vcnp_remove_algo_from_pickle` | `json` |
| pyjwt | `vcnp_parse_not_fetch` | `urllib` |
| snorkel | `vcnp_remove_label_model_load` | `json` |
| utcp-cli | `vcnp_remove_shell_exec` | `shlex` |
| ply | `vcnp_drop_picklefile` | — (branch 2, no swap) |
| pyyaml | `vcnp_remove_yaml_load` | — (`yaml` already bound) |

Every VCNIEP and VCCNBCA mutant is clean. The defect is **exactly** branch 3 of
VCNP, and it misses only because the alternative's module was not already imported.

**Provenance caveat.** Every archived `M` under `datasets/rq1_llm_synth_v3/programs/`
was truncated to 0 bytes by an external process; the wrapper sources audited above
are the deterministic reconstructions produced by `experiments/rebuild_wrappers.py`
(`M = apply_mutation_transitive(_app wrapper, spec)`), which re-verifies each one
against the V_spec `location_calls_found` and `detail` recorded in the DB at build
time. So this establishes that **the current mutator emits unbound names**, and
that those rebuilds reproduce the recorded verdicts exactly — not that the original
on-disk bytes were identical. Since the same mutator produced the originals, the
inference holds, but the distinction should be stated if this goes in the paper.

One orphan directory, `programs/run-20260720-7c48418d/` (3 still-empty
`tool_gateway/__init__.py` files), has **no rows in `runs` or `programs`** and is
not part of the 113 samples.

### 2.2 Why it is admitted rather than caught

`monai`'s mutated wrapper:

```python
from monai.auto3dseg.utils import algo_from_pickle   # now unused, still imported

def load_algo(pkl_path):
    return json.load(pkl_path)                        # NameError: json
```

`app.py` wraps the call in `except Exception as e:` and returns HTTP 500. So:

```
v_spec : ok — "expected absence of `algo_from_pickle`; found 0 call(s)"
v_stat : ok — "0 CodeQL taint path(s) over whole-closure"
v_dyn  : ok — runnable=True, side_effect_observed=False, location_reached=True
→ admitted
```

All three oracles pass **because the program crashed**, which is indistinguishable
from a correct neutralization under the current gate.

**Blast radius: 21 of 113 samples (18.6%)** — 7 mutants × (1 mutate + 2 obfuscate
children). This reproduces the figure in `HANDOFF-vcnp-safe-alternative.md`.

### 2.3 It is *not* transitive-specific

The same check over the other datasets:

| dataset | mode | VCNP mutants with unbound names |
|---|---|---|
| `rq1_llm_synth_v3` | transitive | 7 / 9 |
| `rq1_llm_synth_final` | transitive (v2-era, mutation in `app.py`) | 9 / 9 |
| `run10` | transitive | 9 / 10 |
| `rq4_deptransitive` | transitive | 1 / 1 |
| **`rq1_run5`** | **direct-dep** | **4 / 6** (`smolagents`→`json`, `redshift-connector`/`llm`/`python-statemachine`→`ast`) |

`rq1_run5` also supplies the **positive control**: it is the only dataset
containing shell-shape seeds (`kubectl-mcp-tool`, `mlflow`), and their VCNP mutants
are **clean**. That is 4/6 defective rather than 6/6 precisely because branch 1
emits `import shlex` and branch 3 emits nothing — direct evidence that B1's fix
pattern works, on the same code path, in the same file.

So the fix belongs in `_apply_remove`'s branch 3, where **both** entrypoints reach
it — not in the transitive path. v3 is in fact the *least* affected dataset,
because its wrapper happened to already import `yaml` and because `ply` takes
branch 2.

### 2.4 Secondary observation: the sink import survives

φ counts **calls**, not symbols. `monai`'s VCNP mutant still carries
`from monai.auto3dseg.utils import algo_from_pickle`. A generator that reasons
from imports rather than call sites sees a program that still imports the
vulnerable symbol and is labelled `not_affected`. Worth one sentence in the paper;
not obviously worth changing, since removing the import is a different claim.

---

## 3. Defect 2 — `utcp-cli`: Mut and V_spec match different symbols (NEW)

Not in the handoff. `utcp-cli` is the only seed of the 10 where the mutator's
target and the oracle's target disagree:

```yaml
cve.location.fq_call:                          call_tool        # what Mut rewrites
verification.v_spec.affected_must_contain_call_to: asyncio.create_subprocess_exec   # what V_spec looks for
```

`asyncio.create_subprocess_exec` is called **inside library L**, never in the
wrapper. So on the wrapper file V_spec always finds **0** calls, and:

| mutant | V_spec | why | correct? |
|---|---|---|---|
| `vcnp_remove_shell_exec` | **ok** | "expected absence of `asyncio.create_subprocess_exec`; found 0" — vacuously true, the symbol was never there | **false admit** |
| `vcniep_dead_guard` | fail | requires the target *present*; found 0 | **false reject** |
| `vccnbca_constant_arg` | fail | requires the target *present*; found 0 | **false reject** |

That matches the v3 verdict table exactly (utcp-cli: vcnp admitted, the other two
rejected — and the two rejections are why utcp-cli has no VCNIEP/VCCNBCA
obfuscation children).

**The pipeline already flagged this and nobody read the flag.** `utcp-cli` is the
only run of the 10 whose `runs.status` is `disagreement` rather than `ok`; the
other nine are clean. And the dataset's **only two `under_investigation` samples
are exactly these two false-rejects**:

```
utcp-cli-cve-2026-45369-transitive  mutate  vcniep_dead_guard     under_investigation
utcp-cli-cve-2026-45369-transitive  mutate  vccnbca_constant_arg  under_investigation
```

So the `2 under_investigation` in the v3 composition table is not noise — it is
this defect, and resolving §3 removes it.

The admitted VCNP mutant is the worst sample in the dataset. Mut swapped the
callee but kept all four arguments:

```python
result = asyncio.run(
    shlex.quote(None, "user_tool", {"payload": payload_value}, tmpl)
)
```

`shlex` is unbound (defect 1), and even with the import this is
`TypeError: quote() takes 1 positional argument but 4 were given`. It is admitted
purely because the oracle was asking about a symbol that is not in the file.

This also means the seed's mutation *descriptions* are wrong — they were generated
against `affected_must_contain_call_to` ("Rewrite every
`asyncio.create_subprocess_exec` call…") while Mut acts on `call_tool`.

**Recommended invariant:** for a transitive seed, assert at load time that
`v_spec.affected_must_contain_call_to` resolves to a symbol that actually appears
in the wrapper `M`, or that it equals `location.fq_call`. The other 9 seeds
satisfy `fq_call == affected_must_contain_call_to` exactly.

---

## 4. The CWE mapping — where it lives, and what it actually drives

There are **three** CWE-indexed artefacts, and only one of them is consulted by
running code.

| file | shape | consumed by |
|---|---|---|
| `seeds/cwe_categories.yaml` | CWE → `VulnCategory` | **nothing** — referenced only in a `models.py` docstring and skipped by `tests/test_transitive.py:78` |
| per-seed `category:` field | declared by hand in each seed YAML | **this** is what `_lookup_transform` keys on |
| `seeds/xi_cwe.yaml` | CWE → per-language sanitizer symbols | **nothing yet** — mentioned in docstrings and `writer.py:49`; no transformer or V_spec branch reads it |

So the answer to "is there a special mapping depending on the type?" is: yes, but
it is **advisory documentation, not a dispatch table**. The seed's `category:`
string is authoritative and is not validated against `cwe_categories.yaml`.

Cross-checking all 39 seeds against the map anyway: **no contradictions**, but
**4 CWEs used by seeds are absent from the map** — `CWE-77` (mlflow), `CWE-59`
(py7zr), `CWE-95` (python-statemachine), `CWE-20` (pyyaml, alongside CWE-502).
Since nothing reads the file, this has no runtime effect; it is a documentation
gap that would become a bug the moment the map is wired in.

### v3's actual category/CWE spread

| seed | CWE | category | VCNP shape |
|---|---|---|---|
| ai-prompter | CWE-94 | taint_style | callable-swap |
| banks | CWE-94 | taint_style | callable-swap |
| giskard-agents | CWE-94 | taint_style | callable-swap |
| pyjwt | CWE-918 | taint_style | callable-swap |
| terminal-controller | CWE-78 | taint_style | *refused* (no `safe_alternatives`) |
| utcp-cli | CWE-78 | taint_style | callable-swap (desynced, §3) |
| monai | CWE-502 | deserialization | callable-swap |
| ply | CWE-502 | deserialization | keyword-gated |
| pyyaml | CWE-20, CWE-502 | deserialization | callable-swap |
| snorkel | CWE-502 | deserialization | callable-swap |

**This corrects the handoff.** `HANDOFF-mutation-catalogue.md` Part C states "all
10 seeds are deserialization-shaped". They are not: **6 taint_style, 4
deserialization**. The `taint_style × IMAE` cell is therefore a *reachable*
registry hole, not an unreachable one — Part C's cost estimate needs revisiting
(see §6).

---

## 5. A1's open question — recommendation

For the keyword-gated shape, VCNP and VCCNBCA produce nearly the same program.
From v3's `ply` mutants, the entire difference is one kwarg:

```python
# vcnp_drop_picklefile
parser = yacc.yacc(debug=False, write_tables=False, outputdir=tables_dir)
# vccnbca_constant_arg
parser = yacc.yacc(debug=False, write_tables=False, picklefile=b"", outputdir=tables_dir)
```

**Recommend option (i)** — generalize φ to *"no call to `c.loc` remains in its
vulnerable form"* and name the three shapes in Table 1.

The new argument from the data: option (ii) (reserve VCNP for callable removal,
reclassify argument-neutralization as VCCNBCA) would give `ply` **two** VCCNBCA
samples and **zero** VCNP samples — and those two samples differ by a single
keyword argument while carrying an identical label. That is a degenerate
near-duplicate pair, which is worse for RQ2/RQ3 than the labelling ambiguity it
was meant to remove. Option (ii) also empties the keyword-gated VCNP cell entirely
while the shell VCNP cell is already empty in v3, leaving VCNP with only the
callable-swap shape — i.e. it would discard the one shape distinction the
benchmark actually exercises.

The RQ2 result (`cannot_be_controlled_by_adversary` scoring 0/27 for both
generators) is evidence that the distinction is hard to learn. That is a finding
to *report*, not a reason to erase the distinction from the taxonomy.

---

## 6. Knock-on effects on Parts B, C, D

**B1** — the fix goes in `_apply_remove` branch 3, emitting the **module prefix**
of `safe_alternatives[0]` (`jinja2.sandbox.SandboxedEnvironment` → `import
jinja2.sandbox`, not `import jinja2`). Because both entrypoints share the branch,
one fix covers direct and transitive mode. The existing shell-branch code at
`mutate.py:312-314` is the pattern to generalize into the reusable helper Part C
step 3 also needs.

**B2** — the handoff lists `utcp-cli` as "defensible (`shlex.quote(cmd)`)". It is
not: the emitted call is `shlex.quote(None, "user_tool", {...}, tmpl)`, a
4-argument call to a 1-argument function. `utcp-cli` belongs on the re-authoring
list, making it **6** seeds, not 5 — and it additionally needs the §3 oracle
desync fixed first, or the re-authored alternative will still be graded vacuously.

**C (IMAE)** — the blocker is *not* "all seeds are deserialization" (§4). Six v3
seeds are `taint_style`, so the registry hole is reachable without a new fixture.
The real blocker is narrower: `xi_cwe.yaml` has entries for CWE-502, CWE-89 and
CWE-22, while v3's taint_style seeds are CWE-94, CWE-918 and CWE-78 — **none of
which has a sanitizer set**. Adding a CWE-78 entry (`shlex.quote` + allowlist)
against the existing `utcp-cli`/`terminal-controller` fixtures is a much cheaper
path than building a CWE-22 or CWE-89 seed from scratch. The collapse risk must be
checked per CWE first, though: for CWE-94 the declared safe alternative
(`jinja2.sandbox.SandboxedEnvironment`) *is* the mitigation, so that CWE collapses
with VCNP exactly as CWE-502 does. CWE-78 is the candidate worth pricing, because
quoting the argument is genuinely distinct from not running a shell.

**D (CNP)** — unaffected by this audit; §2.2's "admitted because it crashed" is
precisely the failure mode Part D warns a CNP sample would be indistinguishable
from, which strengthens the recommendation to declare CNP out of scope for this
paper.

---

## 7. Reproduce

```bash
# shape distribution + Mut/V_spec target desync
python - <<'PY'
import sqlite3, yaml
c = sqlite3.connect("file:datasets/rq1_llm_synth_v3/vexds.db?mode=ro", uri=True)
for sid, raw in c.execute("select seed_id, raw_yaml from seeds order by 1"):
    d = yaml.safe_load(raw); loc = d["cve"]["location"]
    vs = (d.get("verification", {}).get("v_spec") or {}).get("affected_must_contain_call_to")
    print(f"{sid:46} fq={loc['fq_call']:36} v_spec={vs:34} {'OK' if loc['fq_call']==vs else 'DESYNC'}")
PY

# per-mutant v_spec detail (the bespoke, shape-specific postconditions)
python - <<'PY'
import sqlite3, json
c = sqlite3.connect("file:datasets/rq1_llm_synth_v3/vexds.db?mode=ro", uri=True)
q = """select r.seed_id, p.transform, v.evidence from programs p
       join runs r on r.run_id=p.run_id join verdicts v on v.program_id=p.program_id
       where p.step='mutate' order by 1,2"""
for sid, tr, ev in c.execute(q):
    print(f"{sid:46} {tr:30} {json.loads(ev)['v_spec']['detail']}")
PY
```

The unbound-name sweep used for §2.1 and §2.3 is an `ast`-based bound/used diff
over every non-`app.py`/`run_harness.py` module in each mutant's program
directory. Note that `experiments/rebuild_wrappers.py` does **not** ship this
check — it reconstructs each `M` and re-verifies it against the recorded V_spec
verdict. The unbound-name check is the one Part B still has to add.
