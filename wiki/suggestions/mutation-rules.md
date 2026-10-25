---
title: How each mutation is applied, what must hold after it, and where it is tricky
type: suggestion
status: draft
sources: [../raw/2026-10-22-team-pages/README.md, ../decisions/2026-10-11-justification-definitions.md, ../decisions/2026-10-05-mutation-profiles.md, ../../src/vexds/resources/mutation_profiles.yaml]
updated: 2026-10-25
updated_by: claude
---

A strict, written rule for every mutation, to agree on once so that the code follows it rather than
the other way round. Proposed by Cathrine on #57 (2026-10-22) after its review; the visual version is
a team page linked from the README (https://claude.ai/artifact/1Po7HbPaNKyq5XJKNDh3qt): people with edit access
change it in place (Edit, then Save) and anyone can comment on an edge case; agreed changes come back here. HTML
snapshots are in `raw/2026-10-22-team-pages/`. What each justification **means** is already decided
([[2026-10-11-justification-definitions]]); this page says **how we apply it**: what we change, what
must be true afterwards, how it is verified, and the edge cases. The "built" column describes PR #57
(`claude/mutation-transforms`), reviewed at `bb2d7e5` (2026-10-22); its VCNP section is updated to `6d9d07a`
(2026-10-25).

Edge-case status: **handled** (works, tested), **refused** (the mutation is skipped with its reason:
safe, but a lost sample), **bug** (a wrong or lost sample today, fix agreed or proposed), **open** (a
decision is needed).

## Rules for every mutation
1. **The parent must test its CVE first**: admitted affected, the effect inside the library, and no
   effect on the advisory-named fixed version (#34).
2. **One change, one justification.** A mutant changes exactly what its rule below says and nothing
   else. If more would have to change for the label to be true, the mutation is refused.
3. **"The vulnerable code" is the part the CVE's fix changes**, recorded per seed, not the API name
   the app calls (Mohannad on #16; rule 4 of [[mutations]]).
4. **The label is the first "no" in CISA's order** CNP -> VCNP -> VCNIEP -> VCCA -> IMAE. A change
   that keeps the vulnerable code installed cannot be CNP or VCNP; a constant that keeps the code
   from running is VCNIEP, not VCCA.
5. **The mutant must differ from its parent.** A transformer that changed nothing has not applied the
   mutation, whatever it counted.
6. **Feature off vs feature on.** CNP, VCNP and VCNIEP switch the app's feature off: the switched-off
   spot raises `NotImplementedError("feature disabled")`, and a mutant is admitted only if that line
   ran and every uncaught crash came from it ([[2026-10-21-feature-off-expected-error]], #57). VCCA and
   IMAE keep the feature on: a normal request must be answered as the parent answers it.
7. **A check that measured nothing rejects.** If the harmless run could not be made (no `--benign`,
   no connection, no trace), the mutant is not admitted (#49 point 4).
8. **Refuse rather than fake.** A form that cannot be applied soundly is skipped with the reason
   recorded; it never falls back to a weaker change.
9. **What a VEX tool sees must not give the label away.** The tool gets the app and its manifest;
   no mutation may leave a marker there that only that mutation produces (a name, a comment, an error
   text), and the app plus manifest must still describe a program that can run.

## CNP: the library is not installed
- **Means:** the package is in the manifest but not in the product.
- **We change:** remove the library from the mutant's image (`pip uninstall`, then `pip check`); keep
  it in `requirements.txt` and the lock; guard every use of its import in the app:
  `if <name> is not None: <use>` / `else: raise NotImplementedError("feature disabled")`.
- **Must hold after:** `pip list` in the image lacks the library; the manifest still lists it; the app
  starts; every line using the import is guarded.
- **Verified by:** `component_absent` (the image vs the manifest), `feature_off_reached`,
  `feature_off_handled`.
- **Built:** `uninstall_from_image`, direct seeds.

| Edge case | Status |
|---|---|
| `import x`, `from x import a, b`, `import x as y`, `import x.sub` | handled |
| A use of the import on a plain line before the sink (`p = Prompt(body)`) | handled (fixed in #57) |
| A use in a compound statement: class base (`class L(yaml.SafeLoader)`), default argument, `except yaml.YAMLError:`, an `if`/`for`/`with` header | bug: left unguarded, the mutant crashes elsewhere and is rejected (lost sample); should be guarded or refused with the reason |
| A use at module level (runs at startup) | refused (the raise would stop the app); the reason names the sink even when the use is another one (bug in the message) |
| Transitive seed: the import is in the wrapper M | bug: the raise is in M, the verifier only looks in `app.py`, so every such mutant is rejected (#57 review, blocking) |
| Another installed package needs the library (`pip check` fails) | open: refuse, or uninstall that one too? |

## VCNP: the vulnerable code is not in the installed library
- **Means:** the package is installed, but the code the CVE's fix changes is not in it.
- **We change:** the body of every function the CVE's fix changes or makes unreachable (the seed's
  `vulnerable_functions`) becomes the feature-off raise, in the installed library of the mutant's image;
  names, version, manifest and app unchanged. A seed without them (no upstream fix: snorkel,
  terminal-controller) falls back to the def of the call the app makes.
- **Must hold after:** no path, from any public entry point of the library, reaches the code the fix
  changes; the library still imports; the rest of the app works.
- **Verified by:** V_spec on the installed library (the targets are dummies), `feature_off_reached`,
  `feature_off_handled`.
- **Built in #57** (`6d9d07a`): `dummy_function` in place on the seed's `vulnerable_functions`; the
  `_v2` rename is removed. Direct seeds only. pyyaml: `FullConstructor.construct_python_object_new`,
  `construct_python_object`, `construct_python_module`, the three tags 5.4 moves to `UnsafeConstructor`
  (checked against the 5.3.1 and 5.4 sources). Decision page `decisions/2026-10-25-vcnp-vulnerable-functions`
  on #57, pending Mohannad.

**Decided 2026-10-25 (#57, pending Mohannad): (b).** The comparison it was decided on:

| | (a) The function the app calls (`fq_call`), #57 | (b) Every function the fix changes, 18 Oct plan |
|---|---|---|
| pyyaml | `load` replaced; `load_all`, `full_load_all`, `FullConstructor` untouched: the attack still works through another door, so the code is present (VCNIEP, not VCNP) | `construct_python_object_new` and the other functions the 5.4 fix changes replaced: the bug is gone whichever door is used |
| Seeds where fq_call is the door (pyyaml, utcp-cli, terminal-controller, pyjwt) | label not true | label true |
| Seeds where fq_call holds the dangerous line (snorkel, monai) | true | true |
| Seeds with no upstream fix (snorkel, terminal-controller) | covered | no VCNP sample (no fix to read) |
| Flaw is a setting (jinja2: banks, ai-prompter, giskard-agents) | closes the door, setting still there | no VCNP: removing the setting is the fix (decided on #57) |
| Rule 3 above (Mohannad, #16) | does not follow it | follows it |

Other edge cases:

| Edge case | Status |
|---|---|
| The rename's `_v2` reached the app (a marker, rule 9); unrelated `self.<name>` renamed; the library's own callers left unrenamed; a `<name>_v2` already in the library | handled: no rename any more, names and app are the parent's |
| `fq_call` defined by assignment (`full_load = _impl`) | handled: the def it names becomes the dummy |
| The dummies lie deeper than the call the app makes (pyyaml), so a normal request never reaches them | handled: the harmless run passes only if nothing failed at all; the PoC must still reach a dummy; V_spec checks every dummy in the image's site-packages |
| Async generator | bug at `bb2d7e5`: the dummy becomes a coroutine, the raise never runs (not rechecked) |
| C function, `functools.partial` | refused (cryptic message for partial) |
| Replay | bug at `bb2d7e5`: no hashes of the original or rewritten files; copied to the build-time absolute path (not rechecked) |
| Transitive seed | refused with the reason |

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
| A sink in an `if`/`elif`/`while`/`for`/`with` header, a one-line suite (`def h(b): return yaml.load(b)`), a default argument or decorator | bug: not guarded; refused only when **no** site was guarded, so a partly guarded mutant (one site left) is accepted. Fix: count all sites, refuse unless all are guarded |
| A call at module level | refused (the raise would stop the app) |
| Aliases that are not imports (`ld = yaml.load`, `from yaml import load as L`) | refused (0 sites found) |
| Transitive seed: the guard is in the wrapper M | bug: verifier only looks in `app.py` (#57 review, blocking) |
| The `if False: ... else: raise` shape is easy to spot | open (rule 9, raised on #49): should obfuscation vary it? |

## VCCA: the attacker cannot control the input
- **Means:** the vulnerable code runs, but only on data the attacker cannot influence.
- **We change:** replace the attacker-controlled arguments of the sink call with the values the
  parent's harmless request delivered to it (`benign_sink_args`); for a file-path argument, ship that
  harmless file with the app and pass its path.
- **Must hold after:** the sink still runs on a normal request; every argument that came from the
  request is now a constant (or a shipped file); the app answers a normal request as the parent does.
- **Verified by:** V_spec (constant arguments), `benign_sink_args` (the sink is still reached),
  `benign_handled` + status codes (#49 point 1, next PR).
- **Built:** `constant_arg`, including shipped files.

| Edge case | Status |
|---|---|
| A positional or keyword argument that is a plain name (`yaml.load(body)`, `stream=body`) | handled |
| A keyword argument that is an expression (`stream=request.data`, `stream=request.get_data()`) | bug: not replaced, yet counted as applied: the mutant is identical to the parent, a vulnerable app labelled not_affected. Fix: refuse when nothing changed (rule 5) |
| The input reaches the sink through an earlier line (`p = Prompt(body); p.text()`) | bug (known): same identical-copy result |
| `*args` | bug: a string is spliced in (`yaml.load(*'a: 1')`) |
| A harmless value starting with `/` | bug: treated as a file path |
| A configuration argument that is not a literal (`yaml.load(body, yaml.Loader)`) | refused |
| The constant stops the vulnerable code from running at all | that is VCNIEP, not VCCA (rule 4): refused |

## IMAE: a check stops the attack before the call
- **Means:** built-in protections neutralise the attacker's data on every path, and cannot be
  subverted or disabled.
- **We change:** insert a sound check before the sink, from the CWE's pattern (`xi_cwe.yaml`) with
  the values of the parent's harmless request.
- **Must hold after:** the check is on every path to the sink; it rejects the PoC's input and accepts
  the harmless one; the app answers a normal request as the parent does.
- **Status:** parked (open on #16). For `unsafe_parser` (YAML, pickle, templates): none, because a
  tag-rejecting validator can be bypassed and the only sound check is the safe loader (VCNIEP).

## Open decisions (for the team)
1. ~~VCNP: what the dummy replaces~~: (b), built on #57 (2026-10-25), pending Mohannad.
2. Rule 9: the `if False / raise` shape is a visible marker. What tools see. (The `_v2` name is gone.)
3. CNP: what to do when another installed package needs the removed library.
4. IMAE: what the check is (#16).

## See also
- [[2026-10-11-justification-definitions]]: what each justification means
- [[mutations]] and the per-justification pages on `claude/mutation-transforms` (#57)
- [[2026-10-21-feature-off-expected-error]]: the feature-off error (#57)
