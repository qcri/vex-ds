---
title: IMAE mutation (inline_mitigations_already_exist): a CWE-patterned check with an allowlist from the seed
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../src/vexds/resources/xi_cwe.yaml, ../../handoff/2026-10-12-mutation-transforms.md]
updated: 2026-10-12
updated_by: claude
---

**Question:** is attacker data neutralised before it reaches the vulnerable code? The IMAE mutant keeps
the call and lets request data flow to it, but a sound check sits on every path before it and cannot
be turned off. The **pattern** comes from the CWE (a profile, not per seed); the **values** come from a
new seed field written by the harvester's LLM, `imae_allowlist` (decided 2026-10-12, Jawed). Part of
[[mutations]].

## The pattern per CWE
| CWE | Pattern | Placed | Sound when |
|---|---|---|---|
| 78/77, attacker gives a fragment | quote it as one word (`shlex.quote`, outside any quotes) or pass it as argv | wraps the value | the fragment is one argument of a fixed command |
| 78/77, attacker gives the whole command | allowlist of commands | check before the call | always (quoting is not sound: the attacker still picks the program) |
| 918 | allowlist of URLs | check before the call | the legitimate targets are a fixed set |
| 22 | `realpath` + must stay under the base directory | check before the call | always |
| 89 | parameterised query | rewrites the call | always |
| 79 | `html.escape` | wraps the value | output into HTML text |
| 502, 1336 | **none** | | no sound input filter (tag and template filters are bypassable) |
For CWE-78 the transformer reads the code to pick the row: is the tainted value the whole command
argument, or part of a string?

## The seed field and SYNTH
- `imae_allowlist` (harvester, Cathrine): the allowed values for the seed's check (commands, URLs),
  with provenance per P11 / P12.
- **The mutator** inserts the check before the call with those values.
- **SYNTH is told the allowlist** so the parent's benign request uses an allowed value: then the IMAE
  mutant must give exactly the parent's answer on the benign request, and reject the PoC.

```python
# terminal-controller (CWE-78, whole command)
ALLOWED = {"pwd", "date", "uptime"}                 # imae_allowlist
if body.strip() not in ALLOWED:
    self.send_response(403); self.end_headers(); return
result = asyncio.run(execute_command(body.strip()))

# pyjwt (CWE-918)
ALLOWED = frozenset({"http://127.0.0.1:9400/jwks.json"})   # imae_allowlist
if jwks_uri not in ALLOWED:
    raise ValueError("url not allowed")
client = PyJWKClient(jwks_uri)

# utcp-cli (CWE-78, fragment inside a string): quoted OUTSIDE the double quotes
script = 'echo "Running tool with argument:" ' + shlex.quote(tool_argument)
```
`shlex.quote` inside the existing double quotes is unsound (`$()` still expands); on terminal-controller
`shlex.quote(body)` breaks every benign command and still lets the attacker run a program such as
`reboot`.

## Evidence the verifier checks
- every taint path to the sink crosses the check (V_spec, using the CWE's pattern from `xi_cwe.yaml`);
- nothing in configuration or input can switch the check off;
- the benign request (an allowed value) gets the parent's answer; the PoC is refused.

## Paper seeds
3 of 10: terminal-controller (command allowlist), pyjwt (URL allowlist), utcp-cli (quoting outside the
string, once its parent calls the library). The 7 CWE-502 and CWE-1336 seeds: none, reason recorded.
Open (Mohannad on #16): for YAML, "check the input with `SafeLoader` first, then call `load` as before"
might count as IMAE; to test against the tag bypasses (`!<tag:yaml.org,2002:python/...>`, `%TAG`)
before relying on it.

## Why not today's sanitizer
`_apply_sanitize` (`build/mutate.py:656-760`) can only wrap an argument in a function named in
`xi_cwe.yaml` (CWE-78: `shlex.quote`). It cannot place a check before the call, so it cannot build the
two allowlists, and it refuses when the taint is inside an f-string (utcp-cli).

## To do
- [ ] `xi_cwe.yaml`: a `pattern` per CWE (`wrap` / `check_before` / `parameterize` / `none`), plus
      entries for 918 and the whole-command 78 row.
- [ ] Transformer mode "check before the call", with the allowlist from the seed.
- [ ] Seed field `imae_allowlist` (Cathrine, harvester); SYNTH's app prompt gets the allowlist for the
      benign request (a prompt change: golden prompts move, P15 guard).
- [ ] Benign check: the mutant's answer equals the parent's.
- [ ] Test the YAML `SafeLoader` pre-check.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcca]] - when attacker data does not reach the call at all
