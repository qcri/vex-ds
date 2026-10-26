---
title: IMAE mutation (inline_mitigations_already_exist): a CWE-patterned check with an allowlist from the parent's benign request
type: concept
status: draft
sources: [../../src/vexds/build/mutate.py, ../../src/vexds/resources/xi_cwe.yaml, ../../handoff/2026-10-12-mutation-transforms.md]
updated: 2026-10-26
updated_by: claude
---

**Question:** is attacker data neutralised before it reaches the vulnerable code? The IMAE mutant keeps
the call and lets request data flow to it, but a sound check sits on every path before it and cannot
be turned off. The **pattern** comes from the CWE (a profile, not per seed); the **values** come from
the parent's **benign request**, taken at build time (decided 2026-10-13, Jawed and Cathrine on #16;
it replaces the 2026-10-12 choice of an LLM seed field `imae_allowlist`, which the harvester could not
fill: which commands are normal for terminal-controller, which JWKS URL for pyjwt, depends on the app
SYNTH writes). Part of [[mutations]].

**Status (2026-10-26): open, not built for any paper seed.** A one-value allowlist gives VCCA's mutant
(below), so there is no IMAE for now (Jawed, 2026-10-26). Whether a sound check exists for each profile
is the question of #68, and it stays open until that issue answers it. The working hypothesis:
a sanitizer exists for `sanitizable_input` when the attacker's text is one part of another language;
**no sound check can be made for `unsafe_parser`**, unless one of the rejecting checks below holds
against the known bypasses. The next section is the reasoning; the checks in it are candidates to
test, not decisions.

## Sanitize or validate: why the profiles differ (2026-10-26)
The question for IMAE (CISA 3.7: built-in protections that "cannot be subverted by the attacker") is
whether a protection exists that lets every normal input through and stops every attack.

- **`sanitizable_input`** (CWE-78 fragment, 22, 79, 89): the attacker's text is placed into *another*
  language (a shell command, a path, a SQL query, HTML), and the bug is that it escapes its slot.
  A **sanitizer** transforms the text so it stays data, and a normal input keeps its meaning:
  ```
  utcp-cli: echo UTCP_ARG_message_UTCP_END
  normal  "hello"             -> echo hello                -> prints hello
  attack  "hi; touch /tmp/x"  -> echo hi; touch /tmp/x     -> runs touch
  quoted  shlex.quote(attack) -> echo 'hi; touch /tmp/x'   -> prints the text
  ```
- **`unsafe_parser`** (CWE-502, 1336, 94 templates): the attacker's text *is* a document in the
  parser's own language, and the danger is a legal feature of it (`!!python/object/new:os.system`
  is valid YAML; a pickle's `REDUCE` is a valid opcode). There is no slot to escape, so no
  transform works: escaping the feature breaks legal documents (`!!binary`), and the same tag has
  other spellings (`!<tag:yaml.org,2002:python/...>`, `%TAG`). The textbook fix is a safer parser,
  which replaces the vulnerable call: VCNIEP or `fixed`, not IMAE.
- What a parser still allows is a **check that rejects**: parse with a restricted grammar first, refuse
  the input if that fails, then call the vulnerable function as before. The attacker still influences
  the call, and the check blocks the malicious part, which is CISA's IMAE (3.7.3), if the check
  cannot be subverted.

| | `sanitizable_input` | `unsafe_parser` |
|---|---|---|
| Where the danger is | text escaping its slot into another language | a legal feature of the input's own language |
| Sanitizer (transform, keep the input) | yes | no |
| Rejecting check (validate, refuse bad input) | possible, rarely needed | the only option |
| Textbook fix | sanitize | change the parser (VCNIEP or `fixed`) |
| IMAE form | `insert_sanitizer` (built) | `check_before_call` (planned) |

Candidate checks for #68, each to test against a bypass corpus (every attack refused) and a
harmless corpus (every normal input passes, so the check is not VCCA in disguise):
- pyyaml: `yaml.safe_load(body)` must succeed, else reject; then `yaml.full_load(body)` as before
  (SafeLoader resolves tags with the same parser, so it should refuse every `python/*` tag however
  spelled; Mohannad's idea on #16).
- pickle (monai, snorkel): `pickletools.genops` over the bytes; reject any opcode that imports or
  calls (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `INST`, `OBJ`, `NEWOBJ`, `NEWOBJ_EX`, `BUILD`).
- jinja2 (banks, ai-prompter): parse the template; allow only plain text and plain variable names
  (no `Getattr`, `Getitem`, `Call` or `Filter` node), which rules out the sandbox escapes.
- CWE-78 whole command (terminal-controller): only an allowlist, which is VCCA with one value; no
  sound IMAE yet.

**Status (2026-10-14 evening): open, nothing built.** With one allowed value, only the benign value
ever reaches the sink, which is what VCCA's constant gives, so the two labels would overlap (Jawed).
Options on #16, for Mohannad: (a) keep the one-value allowlist as IMAE; (b) IMAE = a sanitizer that
lets arbitrary input through but neutralises it (quoting a command fragment, `realpath` + base dir,
HTML escaping), no allowlist, so terminal-controller and pyjwt get no IMAE; (c) an allowlist of several
benign values. The rest of this page is the allowlist plan (option a).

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

## Where the allowlist comes from
- **The parent's benign request** (`poc.py --benign`): the value it delivers to the sink (a command,
  a URL) is the allowlist. SYNTH is told nothing new; the allowlist is taken from what it wrote.
- **The mutator** inserts the check before the call with that value, and records it and its source in
  the sample.
- Then, by construction, the IMAE mutant gives exactly the parent's answer on the benign request, and
  refuses the PoC.

```python
# terminal-controller (CWE-78, whole command)
ALLOWED = {"pwd"}                                   # the parent's benign request
if body.strip() not in ALLOWED:
    self.send_response(403); self.end_headers(); return
result = asyncio.run(execute_command(body.strip()))

# pyjwt (CWE-918)
ALLOWED = frozenset({"http://127.0.0.1:9400/jwks.json"})   # the parent's benign request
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

## How the check is placed (explained 2026-10-14)
IMAE has one form, a check placed before the call; its shape comes from the CWE (table above).
**What is checked:** the sink call's attacker-controlled argument, as written in the call (the
mutator's taint set, `tainted_names`, already used by the VCCA constant). **Against what:** the value
the D5 probe recorded for that same argument in the parent's benign run (D7: one value), so the benign
request passes and the answer is the parent's. **On refusal:** `raise ValueError("... not allowed")`,
an ordinary validation error that the app's own error handling turns into an error answer.

| Sink call in the parent | Checked | IMAE mutant |
|---|---|---|
| `execute_command(body)` | `body` | `if body not in {"pwd"}: raise ValueError("command not allowed")` |
| `PyJWKClient(jwks_uri)` | `jwks_uri` | `if jwks_uri not in {"http://.../jwks.json"}: raise ValueError("url not allowed")` |
| `execute_command(body.strip())` | the expression | `_cmd = body.strip()`, the check on `_cmd`, then `execute_command(_cmd)` (evaluated once) |
| utcp-cli: input inside an f-string | a fragment | quoting (`shlex.quote`, outside the quotes), the other CWE-78 shape |

pyjwt: the benign URL must be served inside the sandbox (`--network none`), or even the parent's
benign request fails; to check when it is built.

## To do
- [ ] `xi_cwe.yaml`: a `pattern` per CWE (`wrap` / `check_before` / `parameterize` / `none`), plus
      entries for 918 and the whole-command 78 row.
- [ ] Transformer mode "check before the call" on the tainted argument, with the allowlist from the
      D5 probe (see [[mutation-vcca]]); an expression argument is bound to a temporary first.
- [x] One value is enough for now (D7, Jawed 2026-10-14): the value the parent's benign request
      delivered to the sink, recorded by the same probe as VCCA's (D5).
- [ ] Benign check: the mutant's answer equals the parent's (decisive for IMAE).
- [ ] Later, if one value proves weak: the PoC sends 2-3 benign requests (D7 alternative).
- [ ] Test the YAML `SafeLoader` pre-check.

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-vcca]] - when attacker data does not reach the call at all
