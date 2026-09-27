# Findings — driving the pipeline against real apps with a TRANSITIVE CVE'd dep

**Task:** [HANDOFF-transitive-real-apps.md](HANDOFF-transitive-real-apps.md). Recon +
gap-analysis only; no pipeline code or seeds were modified.

**TL;DR.** I found **3 real, installable open-source chains** where one of our
CVE'd libraries is a genuine *transitive* dependency (`P → M → L`, the app never
imports `L`). I built a minimal driver `app.py` for each, proved via coverage
that `L` actually executes, and ran the **real** pipeline verifiers
(`verify.v_spec`, `verify.v_stat`, `verify.v_dyn`) against each. The core
hypothesis is **confirmed**: `V_dyn`'s `require_library_reach` is the only oracle
that survives (`library_function_reached=True` in all 3), while `V_spec` and
`V_stat` — which key on `c.loc` appearing in `app.py` — return **0 calls / 0
findings** every time. The consequence is sharper than the handoff predicted: for
the one chain that is genuinely *exploitable* (llama-index → banks SSTI RCE),
`V_dyn` correctly returns `ok=True`, but the composite gate `V_spec ∧ V_stat ∧
V_dyn` **still rejects the sample**, so the pipeline as-shipped **cannot admit a
real transitive `affected` app even when the exploit provably fires**.

All version pins, chains, coverage traces, and verifier outputs below are copied
from actual command runs (py3.11 venv, `uv`-provisioned, matching the seeds'
`python_version: "3.11"`).

---

## The 3 apps

| # | P (the app) | chain `P → M → L` | L (CVE'd) | CWE | attacker-control? |
|---|-------------|-------------------|-----------|-----|-------------------|
| 1 | Verilog linter | `app.py → pyverilog → ply` | `ply==3.11` | 502 | **No** (weak: reachability only) |
| 2 | Prompt-preview service | `app.py → llama-index-core → banks → jinja2` | `banks==2.4.1` | 94 | **Yes** (strong: full RCE) |
| 3 | HDL import service | `app.py → veriloggen → pyverilog → ply` (2-hop) | `ply==3.11` | 502 | **No** (weak; also needs a *native* tool) |

Resolved dependency tree actually installed (`uv pip show`):

```
pyverilog          1.3.0     requires: jinja2, ply
veriloggen         2.3.0     requires: numpy, pyverilog
ply                3.11      requires: -
llama-index-core   0.14.23   requires: ..., banks, ..., pydantic, pyyaml, ...
banks              2.4.1     requires: deprecated, filetype, griffe, jinja2, platformdirs, pydantic
jinja2             3.1.6     requires: markupsafe
```

Repo URLs: [Pyverilog](https://github.com/PyHDI/Pyverilog) ·
[veriloggen](https://github.com/PyHDI/veriloggen) ·
[llama_index](https://github.com/run-llama/llama_index) ·
[banks](https://github.com/masci/banks) · [ply](https://github.com/dabeaz/ply).

---

## App 2 first — the STRONG find (attacker-controlled transitive RCE)

This is the most important one, so it leads.

### The chain `P → M → L`, with file:line at each hop

- **P (our driver, `apps/llamaindex/app.py`):** an HTTP service that renders a
  user-supplied prompt template. Its only relevant import is
  `from llama_index.core.prompts import RichPromptTemplate`. **It never imports
  `banks` and never imports `jinja2`.** (`grep` proof below.)
- **Hop P→M:** `RichPromptTemplate(body).format()`.
- **Hop M→L** — `llama_index/core/prompts/rich.py`:
  - `:1  from banks import Prompt`
  - `:81 return Prompt(self.template_str).text(data=mapped_all_kwargs)`
    — this is **literally the seed's sink `Prompt.text`**, and `template_str` is
    the raw constructor argument, i.e. attacker-controlled.
- **Inside L (`banks==2.4.1`)** — the vulnerable primitive:
  - `banks/prompt.py:55  self._template = env.from_string(text)` (compiles the
    attacker template)
  - `banks/prompt.py:118 def text(self, data=None)` renders it
  - `banks/env.py:24 env = Environment(autoescape=select_autoescape(..., default_for_string=False), ...)`
    — a **plain, NON-sandboxed** `jinja2.Environment` (not `SandboxedEnvironment`,
    autoescape off for strings). This is exactly CVE-2026-44209's primitive.

### Proof `L` is at a vulnerable version in the resolved tree

`llama-index-core 0.14.23` declares `banks<3,>=2.3.0`. The seed pins the
vulnerable `banks==2.4.1`, which is inside that range — a realistic lockfile
resolution (2.4.1 was a released version in-range). **The fix landed later:** with
the resolver's default `banks==2.4.5` the same payload raises
`jinja2.exceptions.SecurityError: access to attribute '__init__' ... is unsafe`
(2.4.5 switched to a sandboxed env), while `{{7*7}}` still returns `49` — i.e.
2.4.5 is patched, 2.4.1 is not. Pinning `banks==2.4.1` (still allowed by
llama-index) restores the exploit.

### Minimal driver + PoC, and coverage proof that `banks` actually ran

Driver `apps/llamaindex/app.py` (verbatim core):

```python
from llama_index.core.prompts import RichPromptTemplate   # M; NOT `from banks import Prompt`
def render(template_text: str) -> str:
    return RichPromptTemplate(template_text).format()      # -> banks.Prompt.text -> jinja2
```

PoC body (the seed's canonical SSTI payload):

```
{{ cycler.__init__.__globals__.os.popen('touch /tmp/vexds_pwned').read() }}
```

Coverage probe (mimics `verify.py`'s `_COVERAGE_RUNNER` library-reach logic;
`LIBREACH_FILE_SUB="banks"`, `LIBREACH_FUNC="text"`):

```
$ grep -nE 'import banks|from banks|import jinja2|from jinja2' apps/llamaindex/app.py
   (none — app names neither banks nor jinja2)
$ python cov_probe.py apps/llamaindex/app.py banks text "<SSTI payload>"
library_file_reached    : True
library_function_reached: True (func='text')
banks source files covered : ['prompt.py', 'chat.py', 'env.py', 'completion.py', ...]
SSTI side-effect /tmp/vexds_pwned: EXISTS      <-- real L.c.loc executed with attacker data
```

So attacker-controlled data flows `app → llama-index → banks.Prompt.text →
non-sandboxed jinja2 → os.popen`, and the canonical side-effect fires — the app
never naming `banks` or `jinja2`. This satisfies **all four** acceptance criteria.

---

## App 1 — `pyverilog → ply` (the WEAK find: reachability without attacker-control)

### Chain with file:line

- **P (`apps/pyverilog/app.py`):** a Verilog-linting HTTP service. Only relevant
  import: `from pyverilog.vparser.parser import VerilogParser`. **Never imports
  `ply`.**
- **Hop M→L** — `pyverilog/vparser/parser.py`:
  - `:22 from ply.yacc import yacc`
  - `:58 self.parser = yacc(module=self, method="LALR", outputdir=outputdir, debug=debug)`
    — **note: no `picklefile=`.** pyverilog builds an LALR parser from the
    grammar; it never routes attacker bytes into ply's `read_pickle`/`pickle.load`.

### Vulnerable version & the honesty caveat

`pyverilog 1.3.0` requires `ply`; the resolver installs `ply==3.11` — exactly the
seed's pinned vulnerable version. **But** CVE-2025-56005's primitive is
`yacc.yacc(picklefile=<attacker>)` → `LRTable.read_pickle` → `pickle.load`.
pyverilog exercises `ply.yacc.yacc` for parser *construction* only, with no
`picklefile`, so the pickle sink is **unreachable** here. Per the handoff's
acceptance rules this is the explicitly-allowed **weaker** find: the app *carries*
a vulnerable `L` transitively and *exercises `M`'s wrapper* (`yacc`), but there is
**no attacker control** of the vulnerable primitive.

> **Subtlety worth flagging.** The seed sets `library_reach_function: "yacc"` —
> the library's *public entry*, not `read_pickle` (the true pickle sink). So
> `library_function_reached=True` fires on the safe parser-construction path and
> does **not** prove the vulnerable code ran. For a faithful transitive verdict,
> `library_reach_function` should name the real inner sink (`read_pickle`), not
> the public façade. (Nice-to-have #7 below.)

### Coverage proof `ply` runs (app never imports it)

```
$ grep -nE 'import ply|from ply' apps/pyverilog/app.py    -> (none)
$ python cov_probe.py apps/pyverilog/app.py ply yacc 'module top; wire a; endmodule'
library_file_reached    : True
library_function_reached: True (func='yacc')
ply source files covered : ['__init__.py', 'lex.py', 'yacc.py']
```

---

## App 3 — `veriloggen → pyverilog → ply` (2-hop; surfaces a *native-tool* dep)

### Chain with file:line

- **P (`apps/veriloggen/app.py`):** an HDL-import service. Only relevant import:
  `from veriloggen.verilog import from_verilog`. **Never imports `pyverilog` and
  never imports `ply`** — two hops away from `L`.
- **Hop P→N** — `veriloggen/verilog/from_verilog.py`:
  - `:14 from pyverilog.vparser.parser import VerilogCodeParser`
  - `:92 ast = code_parser.parse()`
- **Hop N→M→L:** `VerilogCodeParser.parse()` builds pyverilog's `VerilogParser`
  (→ `ply.yacc.yacc`, as in App 1).

### Second distinct finding: a transitive dep on a **non-pip system binary**

`VerilogCodeParser.parse()` first calls `preprocess()`
(`pyverilog/vparser/parser.py:2315`), which shells out to the native **`iverilog`**
binary (`pyverilog/vparser/preprocessor.py:86  subprocess.call(cmd)`). That binary
is not a pip dependency and is not installed, so the parse ultimately raises
`FileNotFoundError: 'iverilog'`. Coverage nonetheless confirms **`ply.yacc` ran
before the crash** (the parser object, and thus `yacc()`, is built during
construction — `"Generating LALR tables"` prints, then it dies in preprocess):

```
$ grep -nE 'import ply|import pyverilog|from ply|from pyverilog' apps/veriloggen/app.py -> (none)
$ python cov_probe.py apps/veriloggen/app.py ply yacc 'module top; wire a; endmodule'
driver result   : <driver raised FileNotFoundError: 'iverilog'>
library_file_reached    : True
library_function_reached: True (func='yacc')
ply source files covered : ['__init__.py', 'lex.py', 'yacc.py']
```

The lesson for the sandbox: a real app's transitive closure can include **native
system tools**, not just PyPI wheels.

---

## Per-verifier verdict table (actual `verify.*` outputs)

Ran with the real seeds (`seeds/ply_cve_2025_56005.yaml`,
`seeds/banks_cve_2026_44209.yaml`), a host-backend `Sandbox` pointed at the full
py3.11 venv, `expect_affected=True`:

| App (transitive) | `V_spec` | `V_stat` (semgrep) | `V_dyn` | Composite `admitted` |
|------------------|----------|--------------------|---------|----------------------|
| 1 · pyverilog → ply | **FAIL** — `0 calls` of `yacc.yacc` | **FAIL** — `0 findings` | **FAIL** — `side_effect=False`, **`lib_func_reached=True`** | **reject** |
| 3 · veriloggen → ply | **FAIL** — `0 calls` of `yacc.yacc` | **FAIL** — `0 findings` | **FAIL** — `side_effect=False`, **`lib_func_reached=True`** | **reject** |
| 2 · llama-index → banks | **FAIL** — `0 calls` of `Prompt.text` | **FAIL** — `0 findings` | **PASS** — `side_effect=True`, `lib_func_reached=True` | **reject** ⚠ |

Verbatim detail strings for App 2 (the exploitable one):

```
[V_spec] target='Prompt.text' ok=False calls_found=0
         expected presence of `Prompt.text`; found 0 call(s)
[V_stat] engine=semgrep fq_call='Prompt.text' ok=False findings=0
         expected Semgrep sink-presence for `Prompt.text`; saw 0 finding(s)
[V_dyn]  ok=True side_effect=True lib_file_reached=True lib_func_reached=True runnable=True
[ADMIT]  affected admitted = False  (V_spec=False, V_stat=False, V_dyn=True)
```

**Hypothesis result — CONFIRMED, and worse than stated.** `V_dyn`'s
`require_library_reach` is the only oracle that observes the transitive sink
(`library_function_reached=True` in **3/3**, over whole-process coverage). `V_spec`
and `V_stat` fail in 3/3 because both key on `c.loc` appearing in `app.py`'s own
AST/text, and a transitive app calls `M.wrapper`, not `c.loc`. The `⚠` row is the
punchline: **App 2 is genuinely exploitable and `V_dyn` says so, but the
`V_spec ∧ V_stat ∧ V_dyn` conjunction still rejects it** — the pipeline mislabels
a real transitive `affected` app as inadmissible.

### Fourth breakage, confirmed separately: the single-purl sandbox

The oracle table above used a venv with the *whole* tree installed. The real
pipeline sandbox (`sandbox.ensure_venv` / `dockersandbox.ensure_cve_image`)
installs exactly **one** `purl@version` + coverage. Reproduced:

```
$ uv pip install "banks==2.4.1" "coverage>=7.4"     # what ensure_venv builds
$ ./vsingle/bin/python apps/llamaindex/app.py
ModuleNotFoundError: No module named 'llama_index'   # crashes at import; never binds its port
```

Under the real sandbox, App 2 would never start → `V_dyn` `runnable=False` →
rejected for the *wrong reason* (didn't run), masking the real story.

---

## What to adapt (prioritized)

### MUST-CHANGE-TO-RUN-AT-ALL (the app won't even execute otherwise)

1. **Sandbox must install the app's full dependency closure, not one purl.**
   `sandbox.ensure_venv` and `dockersandbox.ensure_cve_image` install a single
   `<name>==<version>`; a transitive app needs `P`'s whole pinned tree (so `M`
   imports). Feed it a lockfile / `requirements.txt` for `P`, and pin `L` to the
   vulnerable version *within the resolver's allowed range*.
2. **The sandbox image must also provision non-pip system tools.** App 3 needs the
   native `iverilog` binary; a wheels-only install silently breaks the parse path.
   The image builder needs an apt/dnf layer driven by the app's declared system
   deps.
3. **A new app-ingestion front-end.** `synth.py` only knows how to emit a
   single-file `app.py` that imports `L` directly; there is no representation of a
   multi-package app or a transitive path. Need an "import real app" mode that
   takes (repo + pinned lockfile + a driver spec: entrypoint, how attacker input
   reaches it) instead of generating a mirror app.

### MUST-CHANGE-FOR-A-CORRECT-VERDICT (runs, but mislabels)

4. **`V_spec` needs a transitive mode.** Today `_all_location_calls` scans
   `app.py`'s AST and returns 0 for every transitive sample, vetoing admission.
   Options: (a) resolve `M`'s wrapper as an alias of `c.loc` via an alias map
   extracted from `M`'s source (e.g. `RichPromptTemplate.format → Prompt.text` at
   `rich.py:81`); or (b) replace the AST-presence check with a dep-graph / call-
   graph structural check over the resolved tree.
5. **`V_stat` must analyze the whole resolved source tree, not `app.py`.** The
   semgrep engine's sink-presence pattern over `app.py` can never see a sink buried
   in `M`. The seeds already support `engine: "codeql"` (a real
   RemoteFlowSource→sink taint query), but `_v_stat_codeql` builds its DB from
   `app.py` alone (`shutil.copy(source_path, src/"app.py")`); its `--source-root`
   must include `M`'s and `L`'s installed source so the taint path can cross
   package boundaries.
6. **Define a transitive admission profile.** As long as admission is
   `V_spec ∧ V_stat ∧ V_dyn` and only `V_dyn` can see the sink, the conjunction
   guarantees rejection (the `⚠` row). Either fix 4+5 so all three see through `M`,
   or add a profile where `V_dyn.library_function_reached` substitutes for the
   AST/textual presence checks on transitive samples.

### NICE-TO-HAVE

7. **Add a `reach_via` field to the seed** naming the intermediate wrapper
   (`llama_index.core.prompts.RichPromptTemplate.format` → `banks.Prompt.text`), so
   `V_spec`/`V_stat` have an explicit alias to match and the finding is auditable.
8. **Make `library_reach_function` name the *true inner sink*, not the public
   façade.** App 1/3 show `library_function_reached=True` via ply's safe
   `yacc()` construction path while the vulnerable `read_pickle`/`pickle.load`
   never ran — the current diagnostic conflates "entered the library" with "hit
   the vulnerable code." Prefer matching the real sink function (`read_pickle`) or
   a file+lineno, not the entry name.

---

## Honest verdict — salvageable, or new front-end?

**Both, split cleanly.** The *verification core* is largely salvageable with
modest changes: `V_dyn` already works as-is for the transitive shape
(`library_function_reached=True` in 3/3 via whole-process coverage, and it
correctly flags the one exploitable app), and `V_stat`/`V_spec` can be pointed at
the resolved tree instead of `app.py` (CodeQL with a wider `--source-root`; an
alias-aware or dep-graph `V_spec`) plus a transitive admission profile so the
conjunction stops vetoing genuinely-affected samples. But the *front-end* is the
wrong shape and cannot be patched incrementally: `synth.py` generates a single-file
mirror app that imports `L` directly, and the sandbox installs a single purl — so
there is no way today to ingest a real multi-package app or stand up its `P→M→L`
closure (let alone native tools like `iverilog`). **Net: keep and lightly extend
the oracles; build a new app-ingestion + full-closure-sandbox front-end.** Until
that front-end exists, the pipeline cannot run on the transitive shape at all, and
even with the venv hand-assembled it will reject every real transitive `affected`
app — including ones it can prove are exploitable.

---

## Reproduction

Artifacts are in the session scratchpad
(`/tmp/claude-1000/-home-user-Documents-Vex-DS/<session>/scratchpad/`):
`apps/{pyverilog,llamaindex,veriloggen}/app.py` (drivers), `cov_probe.py`
(coverage/library-reach probe), `run_verifiers.py` (drives the real
`verify.v_spec/v_stat/v_dyn` against each app + seed). The py3.11 venv `v311/`
has the full closure; `vsingle/` reproduces the pipeline's single-purl sandbox.
