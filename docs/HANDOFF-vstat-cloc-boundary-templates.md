# Handoff — c.loc-boundary sink templates for CodeQL V_stat

## Why (grounded in the MaD experiment)
The MaD repair loop proved 0/5 and is structurally unsound: a Models-as-Data summary
black-boxes a library function, which is incompatible with proving the raw sink fires
*inside* L (see [../datasets/transitive_synth_mad/FINDINGS-mad-loop.md](../datasets/transitive_synth_mad/FINDINGS-mad-loop.md)).
The boundary test showed the viable lever: **redefine the CodeQL sink as the library's
known vulnerable entry API (`c.loc`) instead of the raw primitive buried in L.** We
already know `c.loc` from the seed. This is the hand-written query-template idea:
per-category query skeletons, with the sink slot filled from the seed's `c.loc`.

Boundary evidence: pyjwt (SSRF) 1 path, terminal-controller (cmd-inj) 2 — provable this
way, un-provable as app→raw-sink and un-repairable by MaD.

## The reframing in one line
```
OLD (app→L):  attacker input ──?──► raw primitive INSIDE L   (pickle.load / urlopen)
              needs library internals CodeQL can't trace → false negatives, MaD can't fix

NEW (app→c.loc):  attacker input ──►  L's vulnerable ENTRY API   (PyJWKClient(uri), execute_command(cmd))
                  we KNOW this API from the seed; taint only has to reach the boundary
```
"Attacker input reaches the library's known-vulnerable API with a tainted argument"
IS the reachability claim a transitive benchmark needs. We do NOT need to prove L's
internals — V_dyn already proved the exploit fires; V_stat is the static *witness* that
the app drives the vulnerable API.

## Pipeline flow (V_stat step only; the rest is unchanged)
```
  seed(c.loc: {module, symbol, arg})  +  Synth-declared sink
        │
        ▼
  ┌────────────────────────────────────────────────────────────┐
  │ 1. VALIDATE  declared sink  ==  seed.c.loc  ?               │
  │    mismatch → REJECT (don't let a wrong sink fake a path)   │
  └───────────────┬────────────────────────────────────────────┘
                  │ ok
                  ▼
  ┌────────────────────────────────────────────────────────────┐
  │ 2. PICK TEMPLATE by vulnerability category (CWE)            │
  │    SSRF-918 | cmd-inj-78 | SSTI-94 | deser-502 | sqli-89 …  │
  │    (hand-written query skeleton: source + legit steps)      │
  └───────────────┬────────────────────────────────────────────┘
                  │
                  ▼
  ┌────────────────────────────────────────────────────────────┐
  │ 3. FILL SINK SLOT  from neutral schema (deterministic)     │
  │    {module,symbol,arg} → CodeQL predicate                  │
  │      call:   moduleImport(m).getMember(s).getACall().getArg(a)
  │      method: MethodCallNode name=s, getArg(a)              │
  └───────────────┬────────────────────────────────────────────┘
                  │
                  ▼
  ┌────────────────────────────────────────────────────────────┐
  │ 4. RUN over closure DB → count app→c.loc paths             │
  │    source in app/wrapper, sink = the c.loc call            │
  └───────────────┬────────────────────────────────────────────┘
                  │
                  ▼
  ┌────────────────────────────────────────────────────────────┐
  │ 5. RECORD to VEX DB (shadow_verdicts) — ADVISORY witness    │
  │    v_stat_boundary_ok = paths>0 ; still never the gate      │
  └────────────────────────────────────────────────────────────┘
```

## The vulnerability taxonomy — what a template IS
A template = one **taint-style vulnerability category**. Every template is the same
shape (remote source → tainted value → the library's `c.loc` argument); they differ
only in which CWE/category they label and any category-specific flow steps.

| category | CWE | the tainted value | c.loc sink shape (example) | in our seeds |
|----------|-----|-------------------|----------------------------|--------------|
| SSRF | 918 | a URL / host | `PyJWKClient(uri)`, `httpx.AsyncClient(base_url)` | pyjwt, fastmcp |
| OS command injection | 78 | a command string | `execute_command(cmd)` | terminal-controller |
| Code injection / SSTI | 94 | a template string | `Prompt(t).text()`, `Prompter.render()`, `ChatWorkflow.chat()` | banks, ai-prompter, giskard |
| Deserialization (in-memory) | 502 | serialized **bytes** | `algo_from_pickle(bytes)`, `LabelModel.load(bytes)` | monai/ply/snorkel* |
| SQL injection | 89 | a query fragment | `cursor.execute(q)`, ORM raw query | (future) |
| Path traversal | 22 | a filesystem path | `open(path)`, `send_file(path)` | (future) |

## What the template COVERS vs does NOT
**COVERS** — taint-style vulns where the dangerous value reaches the `c.loc` argument
**in-process** (source → … → c.loc(arg), same address space):
- SSRF, command-injection, code-injection/SSTI, SQLi, path-traversal, and
  **in-memory** deserialization (bytes handed straight to the `c.loc`).

**DOES NOT COVER** — flows where the value crosses a **side channel** between the app
and `c.loc` (CodeQL taint can't follow it):
- **deserialization via file upload** (our monai/ply/snorkel: HTTP body → temp file →
  library re-opens the path → load). The payload leaves the dataflow graph at the file
  write. *`*` these seeds are faithful (V_dyn) but out of CodeQL's reach — a KNOWN,
  documented blind spot, not a template bug.*
- anything mediated by a database, env var, or separate process.

## Neutral sink schema (Synth emits; we validate, never trust)
```json
{ "category": "ssrf|cmd-inj|ssti|deser|sqli|path-traversal",
  "module": "jwt", "symbol": "PyJWKClient", "arg": 0,
  "call_form": "call|method" }
```
`call_form=call` for module-level constructors/functions; `method` for instance
methods (`.load`, `.text`, `.render`). `arg` = which argument carries the tainted
value (int index, or a name). Validated against `seed.location` before use.

## TODO (build order)
1. **Category → template registry** (`experiments/vstat_templates.py`): one query
   skeleton per category; source = `RemoteFlowSource` + framework request fields;
   `isAdditionalFlowStep` = base64/hex + bytes decode/encode only (the precision rules).
2. **Neutral schema + deterministic translator**: `{module,symbol,arg,call_form}` →
   CodeQL sink predicate. No LLM in the translation.
3. **c.loc validator**: declared sink vs `seed.location` (module+symbol). Mismatch = reject.
4. **Runner**: reuse the closure DBs; fill template; run; classify app→c.loc; write
   `codeql_summary.json` (boundary schema) to a new dataset dir.
5. **Shadow harness**: add the boundary column (`v_stat_boundary_ok`) alongside the
   old app→L, so both are visible; go/no-go reads the boundary metric.

## Risks / guardrails
- **Wrong sink manufactures a path.** Mitigated by step 3 (validate vs seed c.loc).
- **Over-broad source.** Keep source app-scoped; keep additional steps to legit
  encodings only (learned precision rules from the original probe).
- **Independence.** No LLM authors the query; the template is hand-written and the
  sink is filled from a validated, declarative schema → V_stat is tool-disjoint from
  Synth (better than both the MaD loop and LLM-authored queries).
- **Still advisory.** The boundary sink lifts SSRF/cmd-inj, but deser-via-file stays a
  blind spot; V_dyn `require_library_reach` remains the admission gate.
```
