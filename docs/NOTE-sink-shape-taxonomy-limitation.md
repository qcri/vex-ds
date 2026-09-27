# NOTE — sink-shape handling is undocumented in the paper; add to Limitations

**Status:** TODO (paper + optional code). Owner: TBD. Opened 2026-07-18.

## Finding

The reference `vulnerable_code_not_present` (VCNP) transformer does **not** treat
`c.loc` uniformly. It dispatches on the *shape* of the sink into three different
neutralizations (`pipeline/vexds/mutate.py:_apply_remove`):

| Sink shape | Registry (hardcoded) | What VCNP does | Call to `c.loc` afterwards |
|---|---|---|---|
| callable-swap (default) | — (needs `safe_alternatives`) | swap `c.loc` → safe alternative (`yaml.load`→`yaml.safe_load`), drop `Loader=` | **removed** |
| shell sink | `_SHELL_SINKS = {"subprocess.run","subprocess.Popen"}` | `shell=True`→`False` + `shlex.split(cmd)` | **kept** (argument neutralized) |
| keyword-gated | `_GATED_SINKS = {"yacc.yacc":"picklefile"}` | drop the `picklefile=` keyword | **kept** (argument neutralized) |

The paper does **not** define these shapes. Table 1 (`tab:taxonomy`,
`formalization.tex`) gives VCNP a single, uniform structural property:

> φ = "P_m contains no call to c.loc."

That postcondition is **literally false for two of the three shapes**: for the
shell and keyword-gated sinks the implementation *keeps* the call to `c.loc`
(`subprocess.run(...)`, `yacc.yacc(...)`) and instead strips the one dangerous
argument. The real postcondition the code checks (`verify.py:_v_spec`, lines
~424-451) is shape-specific:
- callable-swap: `found == 0` (no call to c.loc remains)
- shell: "no c.loc call still carries `shell=True`"
- keyword-gated: "no c.loc call still carries `picklefile=`"

So Table 1's φ describes only the callable-swap shape; the other two are an
undocumented refinement.

## Is it a limitation? Yes — two distinct issues

1. **Spec/implementation mismatch.** Table 1's φ ("no call to c.loc") does not
   hold for shell/keyword-gated sinks. Either the paper should generalize φ to
   "no call to c.loc remains **in its vulnerable form**" (and name the three
   shapes), or it overclaims the postcondition. A careful reviewer reading
   Table 1 against a `ply`/`subprocess` sample will see the call still present
   and flag it.

2. **Ad-hoc, non-general sink taxonomy.** The shape dispatch is hardcoded to
   exactly **three** APIs (`subprocess.run`, `subprocess.Popen`, `yacc.yacc`).
   Any sink whose danger lives in an *argument* rather than the *callable*, and
   that is not one of those three, currently falls to the callable-swap path —
   which requires a `safe_alternatives` entry and otherwise raises
   `inapplicable`. This is the same failure mode that skipped `ply`'s VCNP
   (see `eval.tex` RQ1 caveat and the correction note).

## Other sink shapes NOT covered today

Argument-gated / no-clean-callable-swap sinks that the current 3-entry dispatch
does not handle:

- **Keyword-gated deserialization beyond `picklefile=`:**
  `torch.load(..., weights_only=False)`, `numpy.load(..., allow_pickle=True)`,
  `pandas.read_pickle`, `joblib.load` — the danger is a keyword/flag, not the
  callable. None are in `_GATED_SINKS`.
- **Always-shell command sinks:** `os.system`, `os.popen`, `commands.getoutput`
  have **no** `shell=` keyword, so `_call_has_shell_true` never fires and they
  fall to callable-swap (no safe drop-in) → inapplicable.
- **Bare deserializers with no safe drop-in:** `pickle.load`/`pickle.loads`,
  `marshal.loads` — "the safe alternative" is not another call but *removing
  untrusted input*, which VCNP-as-swap cannot express.
- **String-argument injection (taint in the arg, callable benign):**
  SQL (`cursor.execute(f"...{x}")` → parameterized query), SSTI
  (`Template(user).render()` / `render_template_string`), path traversal
  (`open(path)`), SSRF (`requests.get(url)`). For these the honest VCNP is a
  structural rewrite of the *argument*, closer to VCCA (constant-arg) or the
  deferred `inline_mitigations_already_exist` sanitizer path than to a callable
  swap.

Net: the three built shapes cover the current 10-seed set (deserialization +
taint-style) but are an enumerated special-case list, not a defined, extensible
sink model.

## Why not just make every sink a callable-swap? (proved, not asserted)

Callable-swap encodes one specific fix: "the vulnerable API has a *different*
sibling API that is its safe drop-in." That holds for a subset of sinks and
fails for the rest, because a sink's danger lives in one of two places:

| danger is in… | example | safe form | strategy |
|---|---|---|---|
| the **callable** | `yaml.load` | a *different* callable (`yaml.safe_load`) | callable-swap |
| an **argument** | `subprocess.run(..., shell=True)` | *same* callable, `argv` + `shell=False` | shell branch |
| an **argument** | `yacc.yacc(picklefile=...)` | *same* callable, drop `picklefile=` | keyword-drop |

Verified by running the transformers (`_RemoveLocationCall` etc.) directly:

- **A. pyyaml — swap works.** Seed declares `safe_alternatives: [yaml.safe_load]`
  (a *different* callable). `yaml.load(body, Loader=yaml.Loader)` →
  `yaml.safe_load(body)`. Danger removed. ✅
- **B. ply — swap is a no-op.** The seed can only declare
  `safe_alternatives: [yacc.yacc]` — pointing at *itself*, because ply has no
  `yacc.safe_yacc`. Forced swap: `yacc.yacc(picklefile=dest, ...)` →
  `yacc.yacc(picklefile=dest, ...)` — **byte-identical**, `picklefile=` intact.
  The transformer reports `rewrites=1` but nothing changed, so
  `V_spec` (`ok = (found==0)`) sees `found=1` and **rejects** it → the cell is
  inapplicable/skipped. This is exactly the observed ply VCNP skip.
- **C. subprocess — swap breaks the program.** Seed's `safe_alternatives`
  is `shlex.split`, which is a helper, not a drop-in. Forced swap:
  `subprocess.run(cmd, shell=True)` → `shlex.split(cmd, shell=True)` — doesn't
  execute anything and `shell=` is invalid, so the app crashes and **V_dyn**
  (requires a clean run) rejects it. The shell branch instead yields the correct
  `subprocess.run(shlex.split(cmd), shell=False)`.

Two structural reasons callable-swap can't be universal:
1. **No distinct safe callable exists** for argument-gated sinks (Cases B, C).
2. **You can't just delete the call** — that severs data flow and makes the app
   non-runnable, and admission *requires* the mutated program to run cleanly so
   `V_dyn` can confirm the PoC produces no side-effect.

So the shell/keyword branches are what make argument-gated sinks *buildable* at
all; without them those cells are simply inapplicable (Case B) or broken
(Case C). Note the current backstop: `V_spec`/`V_dyn` *reject* a bad no-op or
broken swap, so this is not a silent-mislabel hole today — it only bounds which
sinks the transformer can express.

## TODO

### Before we dive in — cheap, low-risk fixes (do now)

1. **Paper (do before submission).** Add the Limitations paragraph (draft below)
   and soften Table 1's φ for VCNP from "no call to c.loc" to "no call to c.loc
   **in its vulnerable form** (callable removed, or the danger-carrying argument
   neutralized)"; add one sentence in §impl naming the three shapes. This makes
   the paper honest without touching the pipeline.

2. **Fail-fast guard on a no-op swap (a few lines).** Today `_apply_remove`'s
   default branch only checks that `safe_alternatives` is non-empty; it does not
   catch the Case-B situation where the swap changes nothing (safe alt == the
   sink). It currently "works" only because `V_spec` rejects it downstream — a
   confusing `rewrites=1`-then-rejected path. Make it explicit at mutation time
   (`pipeline/vexds/mutate.py`, end of `_apply_remove`):

   ```python
   t = _RemoveLocationCall(location, alias_map, var_map)
   new_tree = tree.visit(t)
   if t.rewrites and new_tree.code == source:
       raise ValueError(
           f"vcnp callable-swap is a no-op for {location.fq_call}: the declared "
           f"safe alternative resolves to the same call. This sink's danger is an "
           f"argument, not the callable -- register it as a shell/keyword-gated "
           f"shape instead of relying on safe_alternatives."
       )
   return new_tree.code, t.rewrites
   ```

   Turns a silent no-op + downstream reject into a self-documenting error that
   points the seed author at the right shape. No behavior change for real swaps.

3. **(Optional) Document, don't speculatively extend.** Do *not* pre-populate
   `_GATED_SINKS`/`_SHELL_SINKS` with sinks no seed uses — the repo's own rule is
   "no point shipping a transformer we cannot end-to-end test." Just record the
   uncovered list (above) so it's a known gap.

### The dive — the real refactor (later, not blocking submission)

- Replace the two hardcoded sets (`_SHELL_SINKS`, `_GATED_SINKS`) with a per-seed
  declared **sink-shape** field in the seed YAML
  (`shape: callable_swap | keyword_gated | shell | arg_sanitize`, plus the gate
  kwarg / safe alternative). This turns "which shape" from a hardcoded name table
  into seed metadata, makes new sinks additive, and lets both `MUT` and `V_spec`
  pick the matching transform + postcondition from the declared shape rather than
  a name lookup. New shapes (e.g. `arg_sanitize` for SQL/SSTI, dovetailing with
  the deferred `inline_mitigations_already_exist`) then become new enum values,
  each with one transformer and one V_spec postcondition.

## Related open limitation — CodeQL V_stat returned 0 on two samples (NEEDS CONFIRMATION)

**Fact:** in the RQ1 10-seed cohort, 2 of 10 seeds — **monai** and **snorkel** —
are admitted under **V_stat-advisory** (`v_stat.mode: advisory`), i.e. the CodeQL
V_stat produced **no alert** (V_stat = 0) and admission rested on
`V_dyn ∧ V_spec` alone. The other 8 pass the full hard gate.

**Current hypothesis (from `impl.tex` / the results writeup):** both are
*file-mediated deserialization* — the exploit crosses a
`bytes → temp file → open/read → deserialize` boundary. CodeQL's static,
in-process taint tracking does not follow taint through a filesystem write and a
later read, so it cannot connect the attacker-controlled HTTP body to the sink.
The docs frame this as a **sink-class property** ("not a tool defect").

**Why this still needs confirmation (do not state it as settled):** V_stat = 0
has more than one possible cause, and we have not empirically isolated which one
holds for monai/snorkel. It could be:
  1. the `bytes→file→read` boundary the hypothesis names (legitimate, sink-class), OR
  2. CodeQL not recognizing the app's input (e.g. `http.server`
     `BaseHTTPRequestHandler.rfile.read`) as a `RemoteFlowSource` — a *fixable
     modeling gap*, not a fundamental limit (the reviewer's "Not verified" list
     flagged exactly this), OR
  3. the sink `module.member` not being resolved by the query, or a query-scope issue.

Distinguishing (1) from (2)/(3) matters: (1) is a real limitation to state in the
paper; (2)/(3) are bugs that would mean V_stat *should* have fired and the
advisory relaxation is masking a modeling gap.

### TODO — confirm the cause
- Run CodeQL on the monai and snorkel programs with a **partial-path / source-only**
  query: does it recognize the HTTP body as a `RemoteFlowSource` at all? (isolates cause 2)
- Run a **sink-only** query: does it resolve the `module.member` sink node? (isolates cause 3)
- Add a **non-file-mediated control**: a variant that deserializes the body
  directly (no temp-file hop) — if CodeQL alerts on that but not the file-mediated
  one, cause 1 is confirmed as the boundary.
- Record the finding per-sample (which cause, with the query output) so the paper
  can cite evidence rather than assert "static taint can't follow it."

### If confirmed as cause 1 — characterize the CodeQL limitation (for the paper)
State it precisely and generally: *static in-process taint analysis cannot carry
taint across a `bytes → file → read` boundary, because the write and the read are
separate operations linked only by a runtime filename; no purely static engine
(CodeQL here, and equally Pysa/Semgrep) tracks the value through the filesystem.*
For this sink class V_dyn is therefore the necessary exploitability oracle, and
V_stat is correctly advisory. This is orthogonal to the sink-*shape* limitation
above (that one is about the MUT transform; this one is about the V_stat witness).

## Draft limitation paragraph (drop into `limitations.tex`)

```latex
\updated{\paragraph{Sink-shape coverage of the status-changing transforms.}
Table~\ref{tab:taxonomy} states the \textsf{vulnerable\_code\_not\_present}
postcondition uniformly as ``$P_{\mathrm m}$ contains no call to
$c.\mathit{loc}$.'' The reference transformer realizes this for sinks whose
danger is the \emph{callable} (it substitutes a safe API, e.g.
\texttt{yaml.load}$\to$\texttt{yaml.safe\_load}), but for sinks whose danger is a
specific \emph{argument} it instead neutralizes that argument in place and keeps
the callable: it drops \texttt{shell=True} (rewriting to an \texttt{argv} form)
for subprocess sinks, and drops the \texttt{picklefile=} keyword for
\texttt{ply.yacc}. For these the enforced property is ``no call to
$c.\mathit{loc}$ retains its danger-carrying argument,'' a refinement of the
tabulated $\varphi$. The dispatch is a small enumerated set rather than a
general model, so argument-gated sinks outside it (e.g.
\texttt{torch.load(weights\_only=False)}, \texttt{numpy.load(allow\_pickle=True)},
always-shell \texttt{os.system}, or string-injection sinks whose safe form is a
parameterized query or sanitizer) are not yet expressible as
\textsf{vulnerable\_code\_not\_present} and would be added as new declared sink
shapes. This is orthogonal to the CWE class of the seed and does not affect the
verified labels of the shipped set; it bounds which sinks the current transformer
library can mutate.}
```

Bump the limitations count in `limitations.tex` opening line from
"\updated{five}" to "\updated{six}" if this is added as a sixth paragraph.
