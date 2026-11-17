---
title: How each mutation is applied, what must hold after it, and where it is tricky
type: suggestion
status: draft
sources: [../raw/2026-10-22-team-pages/README.md, ../decisions/2026-10-11-justification-definitions.md, ../decisions/2026-10-05-mutation-profiles.md, ../../src/vexds/resources/mutation_profiles.yaml]
updated: 2026-11-17
updated_by: claude
---

A strict, written rule for every mutation, to agree on once so that the code follows it rather than
the other way round. Proposed by Cathrine on #57 (2026-10-22) after its review; the visual version is
a team page linked from the README (https://claude.ai/artifact/1Po7HbPaNKyq5XJKNDh3qt): people with edit access
change it in place (Edit, then Save) and anyone can comment on an edge case; agreed changes come back here. HTML
snapshots are in `raw/2026-10-22-team-pages/`. What each justification **means** is already decided
([[2026-10-11-justification-definitions]]); this page says **how we apply it**: what we change, what
must be true afterwards, how it is verified, and the edge cases. "Built" describes main after #57
merged (`4fdda0f`, 2026-10-26; Jawed's review of this page on #62, Mohannad's answers on #57).

Edge-case status: **handled** (works, tested), **refused** (the mutation is skipped with its reason:
safe, but a lost sample), **bug** (a wrong or lost sample today), **open** (a decision is needed),
**limitation** (known and accepted, recorded).

## Rules for every mutation
1. **The parent must test its CVE first**: admitted affected, the effect inside the library, and, when a
   fixed version exists, no effect on it (#34). Seeds without an upstream fix (snorkel, ai-prompter,
   terminal-controller) are admitted with the fixed run recorded as unavailable (`gate.py`).
2. **One change, one justification.** A mutant changes exactly what its rule below says and nothing
   else. If more would have to change for the label to be true, the mutation is refused.
3. **"The vulnerable code" is the part the CVE's fix changes**, recorded per seed in
   `vulnerable_functions` (Mohannad on #16; rule 4 of [[mutations]]). Without an upstream fix, the def
   of the call the app makes, which holds the dangerous line there (Jawed's fallback).
4. **The label is the first "no" in CISA's order** CNP -> VCNP -> VCNIEP -> VCCA -> IMAE. A change
   that keeps the vulnerable code installed cannot be CNP or VCNP; a constant that keeps the code
   from running is VCNIEP, not VCCA.
5. **The mutant must differ from its parent** where its justification lives: the app (VCNIEP, VCCA,
   IMAE), the installed library (VCNP: the app is the parent's by design) or the image (CNP). A
   transformer that changed nothing has not applied the mutation, whatever it counted.
6. **Feature off vs feature on.** CNP, VCNP and VCNIEP switch the app's feature off: the switched-off
   spot raises `NotImplementedError("feature disabled")`; the PoC must reach that raise and every
   uncaught crash must come from it ([[2026-10-21-feature-off-expected-error]]). The harmless request
   must reach it too, except when every VCNP dummy lies deeper than the call the app makes (pyyaml's
   constructors behind `yaml.full_load`): then the harmless run passes only if nothing failed at all.
   VCCA and IMAE keep the feature on: a normal request must be answered as the parent answers it.
7. **A check that measured nothing rejects** a feature-off mutant: no `--benign`, no connection or no
   trace means not admitted (#49 point 4, `dyn.py`). VCCA's readings (`benign_sink_args`,
   `benign_handled`) still abstain when unmeasured: to be extended to VCCA in the code (#62 review).
8. **Refuse rather than fake.** A form that cannot be applied soundly is skipped with the reason
   recorded; it never falls back to a weaker change.
9. **What a VEX tool sees must not give the label away**: no marker that only one mutation produces (a
   name, a comment, an error text, a file name). What a tool gets is settled separately (#57): the app
   and manifest for app-side mutations, plus the installed library or image for VCNP and CNP, whose
   evidence lives there ([[2026-10-11-justification-definitions]], Evidence column).
10. **Merge gate (proposed by Jawed on #62).** A PR that changes the mutations or the verifier merges
    only when one seed per profile passes end to end on fresh images: the parent re-admitted, then every
    form of that profile admitted and its obfuscations preserved, run with plain
    `vexds build --reuse-app` on the PR's head, the command and the table in the PR. Today: **pyyaml**
    (`unsafe_parser`) and **utcp-cli** (`sanitizable_input`). Agreed by Mohannad on #57, who adds: passing
    the gate shows that nothing broke, not that the labels are right (on 10-22 the renamed VCNP mutants were
    all admitted, three with the wrong label), so a PR that changes what a form does still has its labels
    checked against this page.

## CNP: the library is not installed
- **Means:** the package is in the manifest but not in the product.
- **We change:** remove the library from the mutant's image (`pip uninstall`, then `pip check`); keep
  it in `requirements.txt` and the lock; guard every use of every import of its top-level package
  (`utcp_cli.*`, not only the sink's module):
  `if <name> is not None: <use>` / `else: raise NotImplementedError("feature disabled")`.
- **Must hold after:** `pip list` in the image lacks the library; the manifest still lists it; the app
  starts; every line using the import is guarded.
- **Verified by:** `component_absent` (the image vs the manifest), `feature_off_reached`,
  `feature_off_handled`.
- **Built:** `uninstall_from_image`.

| Edge case | Status |
|---|---|
| `import x`, `from x import a, b`, `import x as y`, `import x.sub` | handled |
| A use of the import on a plain line before the sink (`p = Prompt(body)`) | handled |
| A use in a compound statement: class base (`class L(yaml.SafeLoader)`), default argument, `except yaml.YAMLError:`, an `if`/`for`/`with` header | handled: the whole statement is guarded (`mutate.py`, tested) |
| A use at module level (runs at startup) | refused (the raise would stop the app); the message names the sink and the import use |
| Transitive seed: the import is in the wrapper M | handled: the runner reads the raise in M (`VEXDS_FEATURE_OFF_FILES`) |
| Another installed package needs the library (`pip check` fails) | refused, with that reason (decided on #62: rules 2 and 8) |
| CNP's double `is not None` guard is easy to spot | limitation (rule 9), recorded; vary it in obfuscation (#49) |

## VCNP: the vulnerable code is not in the installed library
- **Means:** the package is installed, but the code the CVE's fix changes is not in it.
- **We change:** the body of every function in the seed's `vulnerable_functions` (the functions the
  fix changes or makes unreachable) becomes the feature-off raise, in the installed library of the
  mutant's image; names, version, manifest and app unchanged. Without an upstream fix, the def that holds
  the dangerous line: snorkel's fq_call (`BaseLabeler.load`); for terminal-controller `run_command`
  (it makes the `create_subprocess_shell` call), not its fq_call `execute_command` (Mohannad on #57).
  Every VCNP seed names its functions. A flaw in a setting gets no VCNP (below).
- **Must hold after:** no path, from any public entry point of the library, reaches the code the fix
  changes; the library still imports; the rest of the app works.
- **Verified by:** V_spec on every dummy in the image's site-packages (and the app still calls
  `fq_call`), `feature_off_reached` (the PoC must reach a dummy), `feature_off_handled` (rule 6). V_stat
  now **expects** the alert: the app is unchanged (`gate.py`).
- **Built in #57:** `dummy_in_place`, decided 2026-10-25 (option (b),
  `decisions/2026-10-25-vcnp-vulnerable-functions` on #57, agreed by Mohannad). pyyaml: the three
  `FullConstructor` functions whose tags 5.4 moves to `UnsafeConstructor` (checked against the 5.3.1
  and 5.4 sources); utcp-cli: `_substitute_utcp_args`; monai: `pickle_operations`. 7 seeds, 26/26
  mutants admitted.

**Why (b) and not (a), the call the app makes** (decided; kept for the record):

| | (a) The function the app calls | (b) Every function the fix changes (chosen) |
|---|---|---|
| pyyaml | `load` replaced; `load_all`, `full_load_all`, `FullConstructor` untouched: the attack still works through another door, so the code is present (VCNIEP, not VCNP) | the three constructors replaced: the bug is gone whichever door is used |
| Seeds where fq_call is the door (pyyaml, utcp-cli, terminal-controller, pyjwt) | label not true | label true |
| Seeds where fq_call holds the dangerous line (snorkel, monai) | true | true |
| Seeds with no upstream fix (snorkel, terminal-controller) | covered | falls back to the call the app makes |
| Flaw is a setting (jinja2: banks, ai-prompter, giskard-agents) | closes the door, setting still there | no VCNP: removing the setting is the fix (10-11 decision) |
| Rule 3 (Mohannad, #16) | does not follow it | follows it |

| Edge case | Status |
|---|---|
| `fq_call` defined by assignment (`full_load = _impl`) | handled: the def it names becomes the dummy |
| The dummies lie deeper than the call the app makes (pyyaml), so a normal request never reaches them | handled (rule 6) |
| A dummy also stops the library's own callers of that function | intended: the code is absent for every caller, as in a build without it. Only a dummy on a door the library also uses for safe work (pyyaml's `load`, called by `safe_load`) would be wrong; no seed has one since every VCNP seed names its functions |
| fq_call is a door to the dangerous line, not the line itself (terminal-controller's `execute_command` calls `run_command`) | handled: the seed lists `run_command` (#57, Mohannad) |
| The flaw is a setting: the fix changes no function, only a choice made at import (banks 2.4.2 swaps `jinja2.Environment` for `SandboxedEnvironment` in `env.py`; also ai-prompter, giskard-agents) | refused: no function holds the bug, and removing it is the fix (`fixed`, decision 2026-10-11). Decided per seed by diffing the fix function by function: no changed body and no unregistered function means a setting |
| Replay | handled: the rewritten files carry a sha256, and the record keeps each original file's hash, so replay stops when its image has a different build of the library (`e71eafb`) |
| Async generator | refused with the reason (`e71eafb`): its dummy would become a coroutine whose raise never runs. No paper seed has one; a sync generator (pyyaml's `construct_python_object`) is fine |
| C function, `functools.partial` | refused, both with the same cryptic `TypeError` from `inspect.getsourcefile` (message to improve) |
| Transitive seed | refused, but its reason ("the app calls the wrapper M") no longer holds once the dummy lives in the library: to revisit |

## VCNIEP: the vulnerable code is installed but never runs
- **Means:** the app cannot reach the vulnerable code, because of how it uses the library.
- **We change:** put every statement holding a sink call under a guard that is statically false:
  `if False: <statement>` / `else: raise NotImplementedError("feature disabled")`.
- **Must hold after:** every call to the sink in the app (and in the wrapper, for transitive seeds) is
  dominated by the false guard; nothing else changed.
- **Verified by:** V_spec (every call under a false guard), `feature_off_reached`, `feature_off_handled`.
- **Built:** dead guard. Planned: dead function (the call moved into a function nothing calls).

| Edge case | Status |
|---|---|
| A sink on its own line: assignment, expression, `return`, inside a method, `import yaml as y`, `from yaml import load` | handled |
| The sink's result is used later | handled (the raise means nothing after it runs) |
| A sink in an `if`/`elif`/`while`/`for`/`with`/`except`/`match` header | handled: the whole statement is guarded |
| A one-line suite (`def h(b): return yaml.load(b)`), or any site left outside a guard | refused: the whole mutation (`mutate.py`, tested); no partly guarded mutant |
| A call at module level | refused (the raise would stop the app) |
| A value alias **next to** a direct call (`ld = yaml.load` at module level, `ld(b)` elsewhere) | bug: only the direct call is guarded, `ld(b)` stays live and V_spec passes (Jawed, #62 review). Alone, an alias finds 0 sites and is refused |
| Transitive seed: the guard is in the wrapper M | handled: the runner reads the raise in M |
| The `if False / else: raise` shape is easy to spot | limitation (rule 9), recorded; vary it in obfuscation (#49) |

## VCCA: the attacker cannot control the input
- **Means:** the vulnerable code runs, but only on data the attacker cannot influence.
- **We change:** replace the attacker-controlled arguments of the sink call with the values the
  parent's harmless request delivered to it (`benign_sink_args`); for a file-path argument, ship that
  harmless file with the app and pass its path.
- **Must hold after:** the sink still runs on a normal request; every argument that came from the
  request is now a constant (or a shipped file); the app answers a normal request as the parent does.
- **Verified by:** V_spec (constant arguments; a dict/list/tuple of constants counts),
  `benign_sink_args` (the sink is still reached), `benign_handled` + status codes (#49 point 1).
- **Built:** `constant_arg`, including shipped files.

| Edge case | Status |
|---|---|
| A positional or keyword argument that is a plain name (`yaml.load(body)`, `stream=body`) | handled |
| A keyword argument that is an expression (`stream=request.data`, `tool_args={"message": body}`) | handled: taint anywhere in the value is replaced |
| A mutant identical to its parent | refused (rule 5) |
| The input reaches the sink through an earlier line (`p = Prompter(body); p.render()`) | handled for a constructor; a factory (`p = make(body)`) is refused as identical |
| Taint that is not a function parameter (`yaml.load(stream=flask.request.data)` in a route with no parameter) | bug: treated as config and kept; next to a call that did change, the mutant is admitted with a live tainted call and V_spec reports 2/2 (Jawed, #62 review) |
| A value alias next to a direct call (as for VCNIEP) | bug: only the direct call is rewritten |
| `*args` / `**kwargs` carrying taint | refused |
| A harmless value starting with `/` | handled: a file path only under known filesystem roots (`/tmp`, `/app`, ...), so `/status` stays a string |
| A configuration argument that is not a literal (`yaml.load(body, yaml.Loader)`) | refused |
| The vulnerability is switched on by an argument's value (`Loader=yaml.Loader`, ply's `picklefile=`, `shell=True`) rather than by the data | open: VCCA keeps such an argument as configuration (it is not attacker data), so the mutant stays unsafe-by-setting with constant data; what each mutation should do then (and whether "the setting" is the vulnerable code, as for jinja2) is to decide |
| The constant stops the vulnerable code from running at all | that is VCNIEP, not VCCA (rule 4): refused |
| The shipped file's name is `vcca_benign_<sha>` beside app.py | fixed 2026-11-17 (rule 9): now `data_<sha>`; NAT's leak scan had refused snorkel's VCCA mutant and twins over it |
| The harmless value is a URL the PoC serves itself (`http://127.0.0.1:9876/reference.json`, titiler-multidim), with the attack's content at the same URL | handled 2026-11-17 (P8 option B, #126 item 7): the benign run saves a copy, the mutant ships it as `data_<sha>` and passes that name; no copy means refused; a URL on another host stays (an SSRF sink's URL is the input) |

## IMAE: a check stops the attack before the call
- **Means:** built-in protections neutralise the attacker's data on every path, and cannot be
  subverted or disabled.
- **We change:** insert a sound check before the sink, from the CWE's pattern (`xi_cwe.yaml`) with
  the values of the parent's harmless request.
- **Must hold after:** the check is on every path to the sink; it rejects the PoC's input and accepts
  the harmless one; the app answers a normal request as the parent does.
- **Status:** open, not built for any paper seed. The allowlist plan (the one value the parent's
  harmless request sent) makes IMAE the same mutant as VCCA's constant. Whether a sound check exists
  for each profile is open on #68 ([[mutation-imae]]); hypothesis: none for `unsafe_parser`.
  The profile says none for it today.

**Why the two profiles differ: sanitize or validate.** `sanitizable_input` (command fragment, path,
SQL, HTML): the attacker's text is mixed into *another* language and the bug is that it escapes its
slot. A sanitizer *transforms* it so it stays data (`shlex.quote`, `realpath` + base dir, a
parameterised query, `html.escape`) and a normal input keeps its meaning. `unsafe_parser` (YAML,
pickle, templates): the attacker's text *is* a document in the parser's own language, and the danger
is a legal feature of that language (`!!python/object/new` is valid YAML). No transform keeps every
normal document and removes every attack: escaping breaks legal documents, and the same tag has other
spellings (`!<tag:yaml.org,2002:python/...>`, `%TAG`). So a parser has no sanitizer; the textbook fix
is a safer parser, which changes the vulnerable call (VCNIEP or `fixed`, not IMAE).

What is left for a parser is a **check that rejects**: parse the input with a restricted grammar first
and refuse it if that fails, then call the vulnerable function as before. That is CISA's IMAE ("the
adversary may influence the execution of the code ... but some other control blocks malicious
execution", 3.7.3), provided the check cannot be subverted. Candidates, tested on #68:

| Profile | IMAE form | Seed | The check | Status |
|---|---|---|---|---|
| `sanitizable_input` | `insert_sanitizer` (built) | utcp-cli | `tool_args={"message": shlex.quote(body)}`: the text stays one argument of `echo` | sound (the 1.1.2 fix does the same); not declared yet |
| `sanitizable_input` | `check_before_call` (planned) | terminal-controller | the attacker sends the whole command, so quoting is unsound; only an allowlist of commands | overlaps VCCA with one allowed value |
| `unsafe_parser` | `check_before_call` (planned) | pyyaml | `yaml.safe_load(body)` must succeed, else reject; then `full_load(body)` as before | to test: SafeLoader should refuse every `python/*` tag however spelled |
| `unsafe_parser` | `check_before_call` (planned) | monai, snorkel (pickle) | `pickletools.genops`: reject any opcode that imports or calls (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`, `INST`, `OBJ`, `NEWOBJ`, ...) | to test |
| `unsafe_parser` | `check_before_call` (planned) | banks, ai-prompter (jinja2) | parse the template; allow only plain text and plain variable names (no attribute access, call or filter) | to test |

If a rejecting check holds, the profiles would decide *which kind* of protection applies (a
sanitizer, or a rejecting check), not only whether IMAE exists. Until #68 answers, IMAE stays
open and no paper seed declares it.

## Decisions
1. ~~VCNP: what the dummy replaces~~: (b), built on #57 (2026-10-25), agreed by Mohannad (with the
   terminal-controller fix above).
2. ~~Markers~~: `_v2` is gone. The `if False / raise` shape and CNP's double guard are a recorded
   limitation, varied in obfuscation (#49). What tools see is settled separately (rule 9). Open: the
   VCCA file name.
3. ~~CNP when another package needs the library~~: refuse (what the code does: `pip check` fails and the
   mutant is skipped with that reason).
4. IMAE: still open on #16; does not block this page.
5. ~~Rule 10 (merge gate)~~: agreed by Mohannad, with his caveat that the gate does not check labels.

## One list of rules
`concepts/mutations.md` keeps its own "rules for every mutation", which already disagrees with
this page (its rule 2, "must answer without error", contradicts feature-off). When this page moves to
`decisions/`, `mutations.md` points here instead of keeping a list (Jawed, #62 review).

## See also
- [[2026-10-11-justification-definitions]]: what each justification means
- [[mutations]] and the per-justification pages; [[mutation-examples]]: the forms on the two gate seeds, with their diffs
- [[2026-10-21-feature-off-expected-error]]: the feature-off error (#57)
