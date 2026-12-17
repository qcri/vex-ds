# Reachability and call-graph tools for Python, other than CodeQL

Date: 2026-12-16. Question from the project lead: "Which reachability / call-graph tools exist for Python, other than CodeQL?"

The three jobs, all inside one PyPI library at a pinned version (wheel or sdist, sandbox, no network):

- **JOB UP**: given the root-cause function (e.g. `termux_sync._check_member_root`), list the library's public functions that can reach it, with hop count. This is a callers (backward) query.
- **JOB DOWN**: given that function, list the dangerous calls it reaches (open, subprocess, eval, urlopen, pickle.load, ...).
- **JOB APP**: check that a small generated app reaches a given library function. Today this is done with CodeQL and Pysa.

How the facts were checked. Each claim links to its source. "Docs" means the tool's own README or documentation. Release dates come from the PyPI JSON API and the GitHub API, queried 2026-12-16. **Nothing was run.** I wanted to run PyCG 2.0 and pyan3 on a small toy library, but the sandbox's permission check refused to run the downloaded binary. So every invocation below is checked against the docs only, and none was executed. Paper numbers are the authors' own unless a row says otherwise.

---

## 1. Tool table

Column key: **UP** = callers of X; **DOWN** = dangerous calls reached from X; **APP** = an app reaches the library function. Y = yes, P = partly or with extra work, N = no.

**"Runs offline on a wheel":** a pure-Python wheel is a zip of `.py` files. "Y" means the tool reads the unzipped `.py` files with no network access. Compiled extensions (`.so`) are opaque to every source-based tool.

### 1a. Academic and open-source static call-graph builders

| Tool | Static / dynamic | UP | DOWN | APP | Python dynamics | Maintained (last release / push) | Licence | Offline on wheel | Reported accuracy (source) | Cost / speed |
|---|---|---|---|---|---|---|---|---|---|---|
| **PyCG 2.0** (Rust rewrite) | Static, flow-insensitive points-to | **Y**: the JSON lists every caller's call sites; reverse BFS gives callers and hop count. The `exports` table maps re-exported public names to definitions ([format.md](https://github.com/vitsalis/PyCG/blob/main/docs/format.md)) | **Y**: callees outside the package (`os.path.join`, `subprocess.run`, ...) appear as `outside` names, resolved through typeshed stubs ([format.md](https://github.com/vitsalis/PyCG/blob/main/docs/format.md)) | P: analyse app and library together | Resolves decorators, properties, descriptors, `super()`, class hierarchies, containers, higher-order calls. Does **not** follow `eval`/`exec`, or attribute names built from more than 4 strings. Gives no edge from outside code that calls back. No flow-sensitive heap, no calling context ([README "Limits"](https://github.com/vitsalis/PyCG#limits)) | Yes. v2.0.0 released 2026-12-01 ([releases](https://github.com/vitsalis/PyCG/releases)). The repo was archived Nov 2023 and restarted in 2026 ([README](https://github.com/vitsalis/PyCG#history-and-citation)) | Apache-2.0 | Y: a single static binary that never imports or runs the code ([README](https://github.com/vitsalis/PyCG#readme)) | Self-reported by the project's CI, not peer-reviewed. Micro-benchmark P 0.953 / R 0.951. 60 real packages, edges inside the package: P 0.936 / R 0.884. DyPyBench dynamic traces: recall 0.890 (inside) ([README "Results"](https://github.com/vitsalis/PyCG#results), [comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) | Median 0.17 s and 29 MiB per package. All 20 large packages finish, each under 2 min and 6 GiB ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) |
| **PyCG 2021** (Python engine; PyPI `pycg` 1.0.0) | Static | Y, through its JSON adjacency list | P: external callees appear as nodes without bodies ([paper](https://arxiv.org/pdf/2103.00587)) | P | Ignores `eval`, `getattr`/`setattr` effects, built-in types, and conditionals ([paper](https://ar5iv.labs.arxiv.org/html/2103.00587)) | Final Python release 1.0.0, 2026-11-29 (PyPI) | Apache-2.0 | Y | ICSE'21 macro-benchmark: P 99.2% / R 69.9% ([arXiv 2103.00587](https://arxiv.org/abs/2103.00587)). Independent DyPyBench test: covers only 49% of dynamic edges ([DyPyBench](https://arxiv.org/html/2403.00539v1)). Re-scored by the PyCG project: P 0.922 / R 0.503 inside the package ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) | 0.77 s / 61 MB on average in the paper. Fails to finish on large code: 3 of 20 large packages finished ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)); 11 of 50 DyPyBench projects failed (timeout, out of memory, crash) ([DyPyBench](https://arxiv.org/html/2403.00539v1)) |
| **Jarvis / JARVIS** | Static, flow-sensitive, demand-driven | P: works forward from a given entry function. For UP, run it from each public function and check whether X is reached | P: as for UP | **Y**: designed for "application-centered" graphs | Keeps a per-function type graph and does strong updates. **Misses functions stored in lists, tuples or dicts, and calls from native `.so` libraries.** Decorators scored 7/7 ([arXiv 2305.05949v5](https://arxiv.org/html/2305.05949v5)) | Research artifact. Repo pushed 2026-03; no PyPI release ([site](https://pythonjarvis.github.io/)). Uses `ast.Num`, so it cannot run on Python ≥3.14 ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#the-tools)) | No licence file. Apache headers in 23 of 27 files ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#the-tools)) | Y | Paper, 6 applications, app-centered: P 1.00 / R 0.66 (PyCG 1.00 / 0.61). Whole-program: P 0.35 / R 0.60 (PyCG 0.19 / 0.48–0.52) ([v5 Table V](https://arxiv.org/html/2305.05949v5)). Independent re-score in default mode: P 0.947 / R 0.416 ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) | App-centered: 0.33 s / 31 MB. Whole-program: 301 s / 1.2 GB ([v5](https://arxiv.org/html/2305.05949v5)) |
| **Scalpel** (`python-scalpel`) | Static framework; its call-graph module wraps PyCG 2021 | Y (via PyCG) | P: has CFG and fully-qualified-name modules | P | Same as PyCG 2021 ([docs](https://python-scalpel.readthedocs.io/en/latest/api/scalpel.call_graph.html)) | Stale: 1.0b0 (Dec 2022); last push 2024-03 | Apache-2.0 (GitHub) | Y | No separate call-graph numbers ([arXiv 2202.11840](https://arxiv.org/abs/2202.11840)) | As PyCG 2021 |
| **HeaderGen** | Static; extends PyCG with flow-sensitivity and return types of external calls | P: built for Jupyter notebooks, not libraries | N | N | Flow-sensitive; resolves external return types ([README](https://github.com/secure-software-engineering/HeaderGen)) | 2.0.2, Jan 2025 | Not declared on GitHub (unverified) | Y | Call graph P 95.6% / R 95.3% on 15 Kaggle notebooks ([arXiv 2301.04419v4](https://arxiv.org/abs/2301.04419v4)) | Not reported |
| **pyan3** | Static, name and scope based ("rather superficial", per its README) | **Y**: `--function X --direction up` lists callers; `--paths-from A --paths-to X` lists call paths, shortest first ([README](https://github.com/Technologicat/pyan#filtering)) | P: `--direction down` only reaches callees defined in the analysed files. The re-score found **no** edges to outside callees ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) | P | Uses the most recent binding in scope; ignores execution order. Looks up attributes in base classes. Has an option for namespace-style objects ([README](https://github.com/Technologicat/pyan#readme)) | Yes. 2.10.0, 2026-12-14 (PyPI). "Revived" Feb 2026 | GPL-2.0-or-later | Y | ICSE'21 paper: P 74.4% / R 20.6% ([PyCG paper](https://ar5iv.labs.arxiv.org/html/2103.00587)). PyCG project re-score of 2.9.0: P 0.675 / R 0.436 inside the package ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) | Median 0.23 s / 37 MiB. 17 of 20 large packages finished ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)) |
| **code2flow** | Static, AST name matching | Y: `--target-function X --upstream-depth N` ([README](https://github.com/scottrogowski/code2flow)) | P: `--downstream-depth`; skips functions with no definition, including the stdlib | P | **Skips, with a warning, methods whose name exists in more than one class.** Can mislink imported names to local ones ([README "Known limitations"](https://github.com/scottrogowski/code2flow#known-limitations)) | Release 2.5.1 (Jan 2023); last push 2025-07 | MIT | Y | None published ("a pretty good estimate", README) | Fast (no numbers) |
| **CPyGraph** | Static, on CPython **bytecode** (Andersen points-to) | Y (paper) | Y (paper) | ? | Reports unresolved dynamic behaviour ([arXiv 2609.25083](https://arxiv.org/abs/2609.25083)) | Paper Sept 2026; **no public code found** | Unknown | Would work on `.pyc` files (unverified) | Matches PyCG on PyCG's 112 micro-tests. PYGBench: P 91.4% / R 100% (authors' own) | Not reported |
| **Joern** (`pysrc2cpg`) | Static code property graph; type recovery | Y via CPGQL (caller step; exact syntax unverified) | Y via CPGQL call queries | P | Calls left unresolved are linked by method **name only** ([javadoc](https://javadoc.io/static/io.joern/pysrc2cpg_3/1.1.1734/io/joern/pysrc2cpg.html)) | Yes (push 2026-12-16) | Apache-2.0 | Y | An independent check found that **113 of 123 functions Joern called unreachable did run** (asciinema); 19 of 24 for Sublist3r ([arXiv 2610.39504](https://arxiv.org/abs/2610.39504)) | JVM; heavy (no numbers) |

### 1b. Type checkers and code-intelligence tools (single-hop callers)

| Tool | Static / dynamic | UP | DOWN | APP | Python dynamics | Maintained | Licence | Offline on wheel | Reported accuracy | Cost / speed |
|---|---|---|---|---|---|---|---|---|---|---|
| **Pyright** call hierarchy (LSP) | Static, type inference | P: `callHierarchy/incomingCalls`, one hop per request; iterate for more hops ([callHierarchyProvider.ts](https://github.com/microsoft/pyright/blob/main/packages/pyright-internal/src/languageService/callHierarchyProvider.ts), [README](https://github.com/microsoft/pyright#readme)) | P: `outgoingCalls` | P | Type-based. Unannotated duck-typed calls are often missed (unverified) | Yes (1.1.414, Sept 2026) | MIT | Y; needs an LSP client script | None published | Seconds per query |
| **Pyrefly** call hierarchy (LSP) | Static, types | P: incoming calls ([IDE features](https://pyrefly.org/en/docs/IDE-features/)) | P: outgoing calls | P | Type-based | Yes (1.5.3, 2026-12-08) | MIT | Y | None | Fast (Rust) |
| **Jedi** | Static name resolution | P: `Script.get_references()` finds references, not calls; no call-hierarchy API ([API docs](https://jedi.readthedocs.io/en/latest/docs/api.html)) | N | N | Inference by name | Yes (0.20.2, 2026-12-08) | MIT | Y | None | Slow on large code bases (unverified) |
| **scip-python** (Sourcegraph) | Static, a Pyright fork that writes a SCIP index | P: callers can be rebuilt from reference occurrences inside enclosing definitions (my own construction; unverified) | P | P | As Pyright | Yes (push 2026-12-16) | Not declared on GitHub (unverified) | Y, but it calls `pip` unless `--environment` is given ([README](https://github.com/sourcegraph/scip-python)) | None | Node.js; may need an 8 GB heap |

### 1c. Taint engines and sink finders

| Tool | Static / dynamic | UP | DOWN | APP | Python dynamics | Maintained | Licence | Offline on wheel | Reported accuracy | Cost / speed |
|---|---|---|---|---|---|---|---|---|---|---|
| **Pysa** (Meta) | Static taint analysis on its own call graph (including higher-order) | P: `pyre analyze --dump-call-graph FILE` dumps the call graph; flag confirmed in source ([client/pyre.py](https://github.com/facebook/Pysa/blob/main/client/pyre.py)), output schema unverified. Reverse BFS on that dump. `pyre query callees(...)` gives callees only and is "legacy" ([querying](https://pyre-check.org/docs/querying-pyre/)) | **Y**: taint models with sinks for `open`, `subprocess`, `eval`, ... | **Y** (used today) | Type-driven. Framework routing needs **model generators that import the routing file** (Django, GraphQL) ([model generators](https://pyre-check.org/docs/pysa-model-generators/)) | Yes, **but it moved**: `pyre-check` was archived 2026-06; Pysa now lives at [facebook/Pysa](https://github.com/facebook/Pysa) and relies on **Pyrefly** for types. Still shipped in the `pyre-check` package ([Pysa README](https://github.com/facebook/Pysa#readme)) | MIT | Y | No call-graph precision/recall published (none found) | Minutes; needs a configured project |
| **Semgrep CE / Pro** | Static pattern and taint matching | N: no call graph exposed. Pro adds cross-function and cross-file taint ([Pro vs CE](https://semgrep.dev/docs/semgrep-pro-vs-oss)) | **Y for direct calls**: `pattern-inside: def $F(...): ...` plus sink patterns. Intra-function only in CE | P: Pro taint | Pattern-based | Yes (1.189.0, 2026-12-09) | CE LGPL-2.1; Pro is proprietary | Y (CE) | Vendor study: CE found 48% of true positives, Pro 72% ([Semgrep blog](https://semgrep.dev/blog/2025/security-research-comparing-semgrep-community-edition-and-semgrep-code-for-static-analysis)) | Fast |
| **Bandit** | Static AST, single file | N | **Y for direct calls**: blacklist B301 pickle, B307 eval, B310 urlopen, ... ([blacklist](https://bandit.readthedocs.io/en/latest/blacklists/blacklist_calls.html)) | N | None | Yes (1.9.4, Feb 2026) | Apache-2.0 | Y | n/a | Very fast |

### 1d. Commercial and platform SCA reachability

All of these answer JOB APP-like questions about first-party code and dependencies. None exposes a "callers of X inside one library" query.

| Tool | Static / dynamic | UP | DOWN | APP | Python dynamics | Maintained | Licence | Offline on wheel | Reported accuracy | Cost / speed |
|---|---|---|---|---|---|---|---|---|---|---|
| **Semgrep Supply Chain** | Static; one rule per advisory, matched against **first-party code only** | N | N | P: is the vulnerable API used in *your* code? **No reachability for transitive dependencies** ([overview](https://semgrep.dev/docs/semgrep-supply-chain/overview)) | Pattern-based | Yes | Proprietary | N (SaaS rules) | Vendor: of 1,614 Dependabot alerts, 31 were reachable ([blog](https://semgrep.dev/blog/2024/overrated-and-underperforming-transitive-reachability-analysis)) | Fast |
| **Snyk reachability** | Static; app call graph combined with dependency call graph | N (not exposed) | N | P | "Not always possible to give a precise answer when reflection programming is used"; **"NO PATH FOUND" does not mean unreachable** ([docs](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis)) | Python is GA | Proprietary | **N: source is uploaded** | None published | SaaS |
| **Endor Labs** | Static program analysis over direct and transitive dependencies; call graphs computed per package version | N (not exposed) | N | P | Not documented ([docs](https://docs.endorlabs.com/scan/sca/reachability-analysis)) | Yes | Proprietary | N | "Most accurate" (marketing; no numbers) | Needs a successful build |
| **Socket (Coana engine)** | Static, one analysis per language; prefers false positives over false negatives | N | N | P | "Marks the vulnerability as reachable even if it may not be" ([Coana post](https://socket.dev/blog/the-coana-approach-to-reachability-analysis)) | Yes; called through the `--reach` CLI ([socket-python-cli PR #125](https://github.com/SocketDev/socket-python-cli/pull/125)) | Proprietary engine (`@coana-tech/cli`) | Runs locally (third-party claim; unverified) | Coana claims ">80% alert reduction" | Unknown |
| **OSV-Scanner** call analysis | Static | N | N | **N for Python**: call analysis exists only for Go (default) and Rust (experimental) ([docs](https://google.github.io/osv-scanner/usage/scan-source)) | n/a | Yes | Apache-2.0 | n/a | n/a | n/a |
| **GitHub Dependabot** reachability | Static (CodeQL plus curated vulnerable-function data) | N | N | **N for Python today**: the current preview is JavaScript/TypeScript only ([docs](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-reachability-analysis-for-dependabot-alerts)). An older Python beta (2022) flagged **direct** calls only ([changelog](https://github.blog/changelog/2022-04-14-dependabot-alerts-show-vulnerable-function-calls-python-beta)) | Direct calls only | Preview | Proprietary | N | n/a | n/a |
| **GitLab static reachability** | Static, **import-level** (is the package imported?) | N | N | P: package granularity only ([docs](https://docs.gitlab.com/user/application_security/dependency_scanning/static_reachability/)) | n/a | GA for Python | Proprietary (Ultimate) | Offline with mirrored image | n/a | Fast |
| **Eclipse Steady** | Static plus dynamic (Java first) | P (Java) | P | P | Python support is "Java-first" ([newsletter 2019](https://www.eclipse.org/community/eclipse_newsletter/2019/december/6.php)) | Stale (push 2023-12) | Apache-2.0 | Needs a backend | n/a | Heavy |
| **ReachGuard** | Static (PyCG 2021) plus OSV lookup | N (app → dependency only) | N | P | As PyCG 2021 | 0.1.x, young | See [PyPI](https://pypi.org/project/reachguard/) | P: uses the OSV API | Self-claimed ">80% unreachable" | Fast |

### 1e. Dynamic options

| Tool | Static / dynamic | UP | DOWN | APP | Python dynamics | Maintained | Licence | Offline on wheel | Reported accuracy | Cost / speed |
|---|---|---|---|---|---|---|---|---|---|---|
| **`sys.setprofile` / `threading.setprofile`** (VEX-DS V_dyn: `origin/main:src/vexds/verify/dyn.py:1108`; `origin/main:src/vexds/harvest/recipe.py:554`) | Dynamic | **Y for the run's driver**: on a `call` event for X, walk `frame.f_back` to the first public frame. Gives exact callers and hop count for what ran | Y: `c_call` events for C functions | **Y** (used today) | Sees everything that runs (getattr, registries, callbacks, framework routes). Sees nothing that did not run | stdlib | PSF | Y (sandbox) | Under-approximation by construction | High overhead per call |
| **`sys.monitoring`** (PEP 669, Python ≥3.12) | Dynamic | Y: same as setprofile, using `PY_START` / `CALL` events | Y | Y | Same | stdlib | PSF | Y | — | Lower overhead: an event can be `DISABLE`d per code location ([PEP 669](https://peps.python.org/pep-0669/)) |
| **`sys.addaudithook`** (VEX-DS already uses it: `origin/main:src/vexds/harvest/recipe.py:548`) | Dynamic | N | **Y**: the events `open`, `subprocess.Popen`, `os.system`, `exec` (raised by eval/exec), `urllib.Request`, `socket.connect`, `pickle.find_class`, `marshal.loads`, `ctypes.dlopen` ([audit events](https://docs.python.org/3/library/audit_events.html)) | N | Catches the sink however it was reached; misses native code that raises no event | stdlib | PSF | Y | — | Low |
| **coverage.py** | Dynamic (lines and arcs) | P: proves X's body ran. Arcs are line-to-line *within* code, not call edges. Dynamic contexts (per test) show *which test* ran X | N | P | — | Yes (7.18.0, 2026-11-29) | Apache-2.0 | Y | — | The `sysmon` core (default on 3.14+) does not support dynamic contexts yet ([config docs](https://coverage.readthedocs.io/en/latest/config.html#config-run-core)) |
| **DynaPyt** | Dynamic, source instrumentation via libcst; has a dynamic call-graph analysis | Y (from executed runs) | Y (hooks on calls) | Y | Sees runtime behaviour | Yes (4.1.0, May 2026) | MIT | Y; **instruments files in place** ([README](https://github.com/sola-st/DynaPyt)) | Used as the dynamic ground truth in DyPyBench | High overhead ([PyMOP comparison](https://arxiv.org/pdf/2509.06324)) |
| **pycallgraph2** | Dynamic (settrace) | Y | P | Y | — | Dead (2019) | GPL-2.0 | Y | — | — |

---

## 2. The three best candidates for JOB UP inside one library

The question is: "which public functions of library L can reach X, and in how many hops?" What matters most is **recall** (do not miss the real entry point), **resolution of re-exports** (public name vs defining module), and **machine-readable output**.

### 2.1 PyCG 2.0 (Rust): first choice

Why:
- It has the best reported recall inside a package: 0.884, against 0.503 for PyCG 2021, 0.436 for pyan3 and 0.416 for JARVIS, measured on the same 60 hand-labelled packages ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)). Its recall against real execution traces is also the best: 0.890 on DyPyBench.
- One run serves both JOB UP and JOB DOWN. Callees outside the package are named through typeshed stubs (`subprocess.run`, `builtins.open`), and the `exports` table resolves `pkg.sync` → `pkg._impl.sync`. That covers the "public API" side of JOB UP ([format.md](https://github.com/vitsalis/PyCG/blob/main/docs/format.md)).
- Each unresolved call site carries a **cause** (`"unresolved": "no value"`, `saturated`, ...). We can therefore tell "no path" apart from "a path might be hidden behind an unknown call".
- It is a single binary that never imports the code. Deterministic JSON, fast (a median of 0.17 s per package).

Caveats:
- **The v2 numbers come from its own CI and were published 2026-12-01.** They are not peer-reviewed and nobody else has reproduced them yet.
- It gives no edges from outside code back into the package (callbacks, thread targets).
- It does not follow `eval` or `exec`.
- It does not finish when the stdlib itself is analysed code. Analyse only the library.

Invocation sketch (**docs-checked against [README](https://github.com/vitsalis/PyCG#usage) and [format.md](https://github.com/vitsalis/PyCG/blob/main/docs/format.md); not run**):

```bash
unzip -q termux_sync-1.2.3-py3-none-any.whl -d src/
cd src
pycg --package . --package-name termux_sync --package-version 1.2.3 \
     $(find termux_sync -name '*.py' | sort) -o cg.json
```

```python
# reverse BFS over cg.json  (sketch, unverified)
import json, collections
d = json.load(open("cg.json"))
rev = collections.defaultdict(set)
for caller, sites in d["calls"].items():
    for s in sites:
        for c in s["callees"]:
            rev[c].add(caller)
target = "termux_sync.sync._check_member_root"
dist, q = {target: 0}, collections.deque([target])
while q:
    n = q.popleft()
    for c in rev[n]:
        if c not in dist:
            dist[c] = dist[n] + 1
            q.append(c)
public_alias = {defn: alias for alias, defs in d["exports"].items() for defn in defs}
def is_public(q):
    return not any(p.startswith("_") and not p.startswith("__") for p in q.split("."))
up = sorted((h, f, public_alias.get(f)) for f, h in dist.items()
            if h > 0 and (is_public(f) or f in public_alias))
```

### 2.2 Pysa call-graph dump: second choice, already in the pipeline

Why:
- VEX-DS already runs Pysa for V_stat and JOB APP, so the configuration and Docker work exist.
- Its call graph is type-driven. It includes **higher-order calls**: there are dedicated `--higher-order-call-graph-*` limits ([client/pyre.py](https://github.com/facebook/Pysa/blob/main/client/pyre.py)). This is a different failure mode from PyCG's points-to analysis, so a **union** of the two raises recall.
- The same run gives JOB DOWN through taint sinks.

Caveats:
- No precision/recall figures for the call graph were found.
- The output schema of `--dump-call-graph` is not documented on the docs site (unverified).
- **Pysa moved to [facebook/Pysa](https://github.com/facebook/Pysa) and now relies on Pyrefly for types.** The old `pyre-check` repo was archived in June 2026 ([pyre-check README](https://github.com/facebook/pyre-check#readme)). The VEX-DS Pysa image should be checked against this change.
- Framework dispatch still needs model generators ([docs](https://pyre-check.org/docs/pysa-model-generators/)).

Invocation sketch (**the flag is confirmed in the source, `client/pyre.py` around line 496 at HEAD: `"--dump-call-graph" ... help="Dump the call graph in the given file."`; running it is unverified**):

```bash
# in src/, with .pyre_configuration {"source_directories": ["."], "taint_models_path": [...]}
pyre analyze --dump-call-graph cg-pysa.json --save-results-to out/
# then reverse BFS as above (key names of the dump: unverified)
```

### 2.3 pyan3: third choice, a cheap second opinion and readable call paths

Why:
- It has a built-in callers query and a path listing, so no extra code is needed:
  - `--function X --direction up`
  - `--paths-from A --paths-to X`, shortest first, capped by `--max-paths` ([README](https://github.com/Technologicat/pyan#filtering))
- It is pure Python, actively maintained (2.10.0, released 2 days ago), and has a Python API with `direction="up"`.
- Its name-based approach fails differently from PyCG, which is useful as a recall check. It is also good for showing a reviewer the path.

Caveats:
- Low precision and recall in the only independent re-score: P 0.675 / R 0.436 inside the package. It names no callees outside the package ([comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results)), so it is useless for JOB DOWN to the stdlib.
- The licence is GPL-2.0-or-later. Fine as a separate tool run in a container. Do not vendor it.

Invocation sketch (**docs-checked; `--root` is taken from the comparison's "`pyan3 FILES --root ROOT`"; the combination of `--text` with `--function` is unverified**):

```bash
pyan3 'src/termux_sync/**/*.py' --root src --uses --no-defines --text \
      --function termux_sync.sync._check_member_root --direction up
pyan3 'src/termux_sync/**/*.py' --root src \
      --paths-from termux_sync.api.sync_dir --paths-to termux_sync.sync._check_member_root
```

### Considered, not in the top 3

- **JARVIS.** Most precise, but it works forward from an entry and needs one run per public function. It has no licence file, does not run on Python 3.14, and its independent recall is 0.416.
- **CodeQL.** Excluded by the question.
- **Pyright / Pyrefly call hierarchy.** One hop per request through an LSP. Workable, but it needs an LSP client loop.
- **Joern.** Heavy, and a 2026 paper found its "unreachable" verdicts wrong most of the time on two programs.
- **Commercial SCA tools.** None exposes "callers of X inside a library", and most upload code.

---

## 3. What the papers say about soundness limits of Python call graphs

| Finding | Number | Source |
|---|---|---|
| PyCG 2021 misses about 30% of real edges, even on its own benchmark | P 99.2%, R 69.9%. Micro-benchmark: sound in 103 of 112 cases | [Salis et al., ICSE'21](https://arxiv.org/abs/2103.00587) |
| Against **executed** edges, static recall is much lower | PyCG has 49% of DynaPyt's dynamic edges and 48.5% of its callees, but **95% of its callers**. 59% of the missed callees are methods of built-in types; about 12% are name-resolution mismatches | [DyPyBench, FSE'24, §4.1](https://arxiv.org/html/2403.00539v1) |
| Recall drops further when dependencies are in scope (whole-program) | Recall 0.48–0.52 (PyCG) and 0.60 (Jarvis); **precision 0.19 and 0.35** | [Jarvis v5, Table V](https://arxiv.org/html/2305.05949v5) |
| Static "unreachable" verdicts are often wrong | Joern-based: **113 of 123** "unreachable" functions ran (asciinema); 19 of 24 (Sublist3r). Four missing edges accounted for 50 functions. Turning "no" into "unknown" recovered 62 of 113 and 15 of 19, but **0 of 5** executed security findings | [arXiv 2610.39504](https://arxiv.org/abs/2610.39504) |
| Even the newest tool leaves gaps | PyCG 2.0 (self-reported): R 0.884 inside the package, 0.818 outside, 0.890 on executed traces | [PyCG comparison](https://github.com/vitsalis/PyCG/blob/main/evaluation/comparison/README.md#results) |
| Dynamic features that break static analysis are **rare**, while decorators and context managers are common | Qualitative; no per-feature numbers retrieved | [Yang, Milanova, Hirzel, MSR'22](https://conf.researchr.org/details/msr-2022/msr-2022-technical-papers/45/Complex-Python-Features-in-the-Wild) |
| Vendors concede the same point | Snyk: "NO PATH FOUND … does not mean that the vulnerability is completely unreachable". Coana marks uncertain cases reachable | [Snyk docs](https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis), [Coana](https://socket.dev/blog/the-coana-approach-to-reachability-analysis) |
| For comparison, Android/JVM | 13 static tools missed 61% of executed methods on average; more precise tools were less sound | [Samhi et al., ISSTA'24](https://arxiv.org/pdf/2407.07804) (not Python) |
| LLMs as call-graph builders | Static PyCG "consistently outperforms" LLMs on Python call graphs | [arXiv 2410.00603 (EMSE)](https://arxiv.org/abs/2410.00603) |

Patterns that break them, with the source for each:

- **Framework callbacks and outside code calling back**: thread targets, `atexit`, event handlers. PyCG 2.0 gives no edge from outside code ([README "Limits"](https://github.com/vitsalis/PyCG#limits)). This matters for JOB APP and for libraries whose public surface is a handler class.
- **REST, gRPC and GraphQL routes**: the route table is built at import time. Pysa needs model generators that **import the routing file** to know views are entry points ([Pysa docs](https://pyre-check.org/docs/pysa-model-generators/)). I found no Python call-graph paper that resolves gRPC servicer dispatch (not found; unverified).
- **Plugin registries and dispatch dicts**: `REGISTRY[name](...)`, `entry_points()`. Jarvis misses functions stored in lists, tuples or dicts ([v5](https://arxiv.org/html/2305.05949v5)). PyCG 2.0 tracks containers, but flow-insensitively, so it over-approximates ([README](https://github.com/vitsalis/PyCG#limits)). `importlib.metadata.entry_points` is not modelled by any tool I found (unverified).
- **`getattr` with computed names, `eval`/`exec`**: PyCG 2021 ignores `getattr` and `eval` ([paper](https://ar5iv.labs.arxiv.org/html/2103.00587)). PyCG 2.0 follows attribute names built from at most 4 strings ([README](https://github.com/vitsalis/PyCG#limits)).
- **Calls through values**, and constructs with no call expression (`with`, property reads, operators): these were the misses in the Joern study ([arXiv 2610.39504](https://arxiv.org/abs/2610.39504)). PyCG 2.0 models them as `implicit` call sites ([format.md](https://github.com/vitsalis/PyCG/blob/main/docs/format.md)).
- **Built-in type methods and native extensions**: these cause 59% of the callees PyCG 2021 missed ([DyPyBench](https://arxiv.org/html/2403.00539v1)). Calls from `.so` files are missed by Jarvis.
- **Code with the same name in several places**: code2flow skips methods whose name exists in more than one class ([README](https://github.com/scottrogowski/code2flow#known-limitations)). Joern links leftover calls by name only.

What this means for JOB UP (my reading; unverified):
- Inside one library, the path from a public function to a private helper is mostly ordinary direct calls and method calls. That is the setting where static recall is best: DyPyBench found 95% of dynamic callers present.
- The risky library shapes are:
  - public surfaces reached through registries or `getattr` dispatch (CLI subcommand tables, codec and format registries, serializer plugins);
  - class-based handlers invoked by a framework;
  - roots reached only through a `__call__` or dunder method.

---

## 4. Recommendation for VEX-DS

1. **JOB UP: use PyCG 2.0 as the primary engine, take the union with the Pysa call-graph dump (already in the stack), and use pyan3 to show paths and as a recall cross-check.**
   - From the union, emit a *candidate list*: public function or method, hop count, the path, and a flag when any call site on the way is `unresolved`.
   - This replaces the advisory-text heuristic (+6 for names found in the advisory text; `harvest/capi.py`, per the brief) with a structural signal: "is a public caller of the root cause, k hops away".
   - Validate on the 16 ground-truth seeds (`D/seed-sink-investigation-2026-12-16/out/gA.md`, `gB.md`) **before** adopting. The v2 numbers are new and self-reported, and nothing here was run.
2. **Never let static "no path" reject a candidate.** Treat it as "unknown", for the reasons in §3 (49% edge recall against execution; 113 of 123 false "unreachable" in the Joern study; Snyk's own disclaimer). When the static set is empty, fall back to today's ranker and the LLM judge.
3. **Yes, combine static candidates with the dynamic check, and make the dynamic check the gate.**
   - Static analysis proposes (high recall, cheap, offline).
   - The sandbox run must **enter the root-cause function**, observed by the existing `sys.setprofile` hook (`origin/main:src/vexds/verify/dyn.py:1108`).
   - The hook can also log the dynamic hop count: walk `f_back` to the first public frame. Static and dynamic hop counts then cross-check each other.
   - On Python ≥3.12, `sys.monitoring` `PY_START` for the one target code object is a cheaper hook ([PEP 669](https://peps.python.org/pep-0669/)) (suggestion; not measured).
4. **A cheap dynamic JOB UP before SYNTH (proposal; unverified)**:
   - If the sdist ships tests, run the library's own test suite in the sandbox with a profile hook on X.
   - Record the public frames on the stack each time X is entered. This gives callers that really executed, at zero LLM cost, and the "dispatch" shapes static analysis misses.
   - Wheels usually do not include tests (unverified per package).
5. **JOB DOWN**:
   - Static: take PyCG 2.0's callees outside the package reachable from X, keep those in a sink list (the Bandit blacklist plus the audit-event list), and propose them as `harmful_calls`.
   - Dynamic: the PoC run's `sys.addaudithook` already records `open`, and should record `subprocess.Popen`, `exec`, `urllib.Request`, `socket.connect` and `pickle.find_class` too ([audit events](https://docs.python.org/3/library/audit_events.html)). VEX-DS already installs such a hook (`origin/main:src/vexds/harvest/recipe.py:548`).
   - An audit event observed while X is on the stack is the strongest evidence for `harmful_calls`.
6. **JOB APP**: keep CodeQL and Pysa as today. PyCG 2.0 can cross-check if app and library are analysed together. Callbacks from outside code are its blind spot (§3).
7. **Do not adopt** for this purpose:
   - OSV-Scanner: no Python call analysis.
   - GitHub reachability: no Python in the current preview.
   - GitLab: import-level only.
   - Semgrep Supply Chain: first-party code only.
   - Snyk, Endor Labs, Socket: proprietary, code upload or network required, and no "callers inside a library" query.
   - code2flow and Scalpel: skip same-name methods, and stale.
   - JARVIS: research artifact, no licence file, does not run on Python 3.14.

### Not verified / open

- None of the invocations above was run: the sandbox refused to run the downloaded PyCG binary, and I did not try pyan3 after that.
- The output schema of Pysa's `--dump-call-graph`.
- Whether the current VEX-DS Pysa image is affected by the Pysa→Pyrefly move.
- The licences of HeaderGen and scip-python (GitHub declares none).
- The Joern CPGQL caller-step syntax.
- Whether the Coana engine runs fully offline.
- The per-feature frequency numbers of Yang et al. (MSR'22): only the abstract was read.
