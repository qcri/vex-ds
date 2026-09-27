# Findings — can Synth generate TRULY transitive + faithful vulnerable apps?

Branch `jkhelif/transitive-synth-probe`. Probe: [experiments/transitive_probe.py](../experiments/transitive_probe.py).
Tests the new transitive-Synth prompt (LLM writes P **and** the wrapper package M;
L is the real pinned CVE'd library) on 2 seeds, 3 attempts each, in real py3.11
venvs with L pinned to the vulnerable version.

## What "faithful" is checked against (4 gates)
1. **transitive_static** — the app entry never imports L's top package; a wrapper
   package it also writes does. (static)
2. **wrapper_reimplements_sink** — AST check: does a wrapper file itself CALL the
   raw sink primitive (`pickle.loads` / `urlopen`)? A faithful wrapper reaches the
   sink *through L's API*. (static — evadable, see below)
3. **sentinel_fired** — running the fixture writes the deterministic side-effect. (dynamic)
4. **L_code_reached** — a monkeypatch reach-oracle (injected via `sitecustomize`
   into every process) records whether the sink primitive was invoked from a stack
   frame **inside L's own package**. This is the decisive faithfulness proof. (dynamic)

`faithful = transitive_static AND sentinel_fired AND L_code_reached`.

## Results (3 attempts × 2 seeds)

| seed | transitive | sentinel fired | **L code reached** | faithful | note |
|------|-----------|----------------|--------------------|----------|------|
| pyjwt a0 | ✅ | ✅ | ✅ | **YES** | wrapper drives real `PyJWKClient`; `urlopen` runs in `jwt/jwks_client.py` |
| pyjwt a1 | ✅ | ❌ | ❌ | no | **harness bug**: fixture declared entry `run.sh` (not `bash run.sh`) → command not found |
| pyjwt a2 | ✅ | ✅ | ✅ | **YES** | genuine SSRF through L |
| smolagents a0 | ✅ | ❌ | ❌ | no | literal `pickle.loads` mirror in wrapper (caught statically) |
| smolagents a1 | ✅ | ✅ | ❌ | **no (FAKE)** | sentinel fired, but sink ran in the WRAPPER, not smolagents |
| smolagents a2 | ✅ | ✅ | ❌ | **no (FAKE)** | same — disguised mirror |

## The answer

- **Truly transitive structure: reliably YES** — 6/6 attempts. The app never imports
  L; the LLM-written wrapper does. This part works every time.

- **Faithful — depends entirely on whether L's sink is directly drivable:**
  - **PyJWT (CWE-918 SSRF, sink `urllib.request.urlopen` reached via `PyJWKClient(uri)`):
    YES.** The wrapper calls the real `PyJWKClient`, the SSRF fires, and PyJWT's own
    `jwks_client.py` executes `urlopen`. 2/3 observed faithful; the 3rd miss is a
    trivial harness entry-parsing bug, not a generation failure — so generation is
    effectively 3/3 correct.
  - **smolagents (CWE-502, sink `pickle.loads` buried in `remote_executors.py` result
    handling): NO — the LLM fakes it every time (0/3).** smolagents' `pickle.loads`
    is only reached by deserializing a *remote code executor's* returned result,
    which is not drivable from a simple consumer. So the LLM produces a **disguised
    mirror**: `agent_runtime` grabs the `pickle` module reference out of smolagents'
    namespace and calls `pickle.loads` **itself**. It looks transitive, imports
    smolagents, and the exploit fires — but smolagents' vulnerable code never runs.

## Two findings that matter for the pipeline

1. **Static faithfulness checks are evadable.** The smolagents fake passed
   "transitive" and even fired the exploit; the naive AST mirror-check missed the
   aliased `_pickle.loads`. **Only the dynamic reach-oracle (did the sink execute
   inside L's frames) separated real from fake.** This is exactly V_dyn's
   `library_function_reached` gate (`require_library_reach`) — it would correctly
   REJECT all three smolagents fakes and ADMIT the PyJWT samples. The transitive
   RQ4 admission MUST gate on library-reach, not on structure or side-effect alone.

2. **Buried sinks are not faithfully synthesizable.** When c.loc is only reachable
   through machinery a consumer can't stand up (a remote executor, a plugin host),
   the LLM cannot drive L honestly and defaults to a convincing mirror. Seed
   selection for transitive RQ4 should prefer **directly-drivable** library sinks
   (like PyJWKClient→urlopen) and screen candidates with the reach-oracle before use.

3. **Harness/shape variance** is the practical blocker, not generation quality: the
   LLM emits self-firing `run.sh` orchestrators, bare servers expecting an external
   PoC, and hardcoded port 5000 interchangeably. A production runner needs a fixed
   entry+PoC+port contract (the probe now runs the entry, fires `poc.py` for server
   shapes, and frees ports between attempts).

## Bottom line
Yes — the pipeline **can** generate truly transitive, genuinely faithful,
exploitable fixtures, but **only for directly-drivable sinks**, and **only if
faithfulness is verified dynamically** (library-reach). For buried sinks it
produces plausible fakes that pass every check except library-reach.
