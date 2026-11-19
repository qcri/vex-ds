---
title: VCNP replaces the functions the fix changes (the seed's vulnerable_functions); without them, no VCNP (amended 2026-11-18)
type: decision
status: stable
sources: [../../src/vexds/build/vcnp_dummy.py, ../../src/vexds/verify/vcnp.py, ../../src/vexds/build/mutate.py, ../../datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343/seed.yaml]
updated: 2026-11-19
updated_by: claude (vex-ds-v4-53)
---

**Decision (Jawed, 2026-10-25; option (b) of the mutation rules, PR #62; Cathrine's schema proposal
on #46).** VCNP's dummies replace the functions the CVE's fix changes or makes unreachable, so the
vulnerable code is gone through every public entry point, not only through the call the app makes.
Agreed by Mohannad on #57 (2026-10-25). Replaces the target of [[mutation-vcnp]]'s 2026-10-22 design (fq_call's own def);
the in-place dummy (no rename) and the feature-off raise stay.

**Amended 2026-11-18 (Mohannad's #138 review; Jawed's decision): no fallback.** An empty
`vulnerable_functions` no longer puts the dummy on fq_call's own def: the build refuses VCNP with the
reason. fq_call's def need not be what the fix changes (owlmixin, copier, templated_dictionary stubbed
the wrong function on it, P7 / #133), and no seed that builds VCNP relied on it. Details:
[[mutation-vcnp]], "No fallback to fq_call's def".

## What the seed says
`cve.location.vulnerable_functions` (schema v2: `sink.vulnerable_functions`), written by hand from
the fix, each as the file inside site-packages and the qualname there:

```yaml
vulnerable_functions:
  - yaml/constructor.py: FullConstructor.construct_python_object_new
  - yaml/constructor.py: FullConstructor.construct_python_object
  - yaml/constructor.py: FullConstructor.construct_python_module
```

`{file: ..., function: ...}` is read too. Empty (the default): the dummy went on fq_call's own def,
as before (until 2026-11-18; now VCNP is refused, above). Without an upstream fix, the seed names the def that holds the dangerous line, which
need not be fq_call's (terminal-controller; Mohannad, #57, 2026-10-25); every VCNP seed names it.

**Its source: `library.upstream_fix` (#138 review, 2026-11-18).** [human] The release (`"9.9.1"`) or
commit (`"commit bcd90f0daf"`) that fixes the CVE, whose diff the list was read from; or `none` when
there is no upstream fix (the list then names the def holding the dangerous line, from the advisory
and the code). A non-empty list without it fails to load, and so does an empty string or `None`
(`spec.models.upstream_fix_problem`, run by the v2 `SeedFile` and by the legacy `Seed`, which has the
field too and gets it through the adapter; a stored `seed.json` is read as written). It is not
`fixed_version`, a release the fixed image builds from: templated_dictionary (the fix is upstream
commit `bcd90f0daf`, never on PyPI) and linuxfabrik-lib (5.0.0 changes the API) have a known fix and
no `fixed_version`, and pyyaml's fix is 5.4 while its fixed run uses 6.0.1.

| Seed | The fix | `vulnerable_functions` |
|---|---|---|
| pyyaml (CVE-2020-14343) | 5.4 changes no function body: it moves the `python/module`, `python/object`, `python/object/new` tags from `FullConstructor` to `UnsafeConstructor` | the three constructors above (what the fix makes unreachable from `load`, `load_all`, `full_load`, `full_load_all`, `FullLoader`) |
| utcp-cli (CVE-2026-45369) | 1.1.2 quotes each placeholder in `_substitute_utcp_args` (it also changes `_prepare_environment`, for another advisory) | `CliCommunicationProtocol._substitute_utcp_args` |
| monai (CVE-2025-58757) | 1.5.1 deletes `pickle_operations` | `pickle_operations` (fq_call's own def) |
| banks, ai-prompter, giskard-agents | the fix swaps jinja2's `Environment` for `SandboxedEnvironment` at import: a setting, no function | **no VCNP sample** (below) |
| snorkel | no upstream fix | `BaseLabeler.load` (`pickle.load`; fq_call's own def, `door`) |
| terminal-controller | no upstream fix | `run_command`, which makes the `create_subprocess_shell` calls (fq_call `execute_command` only awaits it; Mohannad, #57) |
| pyjwt | 2.13.0 adds the http(s) scheme check to `PyJWKClient.__init__` (its `fetch_data` change is the cache) | `PyJWKClient.__init__` (Cathrine, #57 review). **2026-11-17: `PyJWKClient.fetch_data`** (Jawed, P10, #136): the fix only adds a check; the harmful `urlopen` runs in `fetch_data`, the function the check protects ([[2026-11-17-vcnp-check-only-fix]]) |

## What changes in the build
- `vcnp_dummy.dummy_targets` resolves the targets in the installed library (a missing one refuses
  the mutation); `dummy_in_place` replaces every body, file by file. A class's `__init__` becomes the
  dummy when a target is a class. An fq_call bound by assignment (`full_load = _impl`) is no longer
  refused: the in-place dummy goes on the def it names.
- The record is `{fq_call, dummies: [{file, function, door}]}` (`verify.vcnp.VCNP_KEYS`); `door`
  marks fq_call's own def. V_spec (`check_installed`) checks every dummy, and that the app (the
  parent's) still calls fq_call.
- **The harmless run.** A dummy deeper than the call the app makes is not reached by a normal
  request (normal YAML never meets `!!python/object/new`). When no dummy is a door (the runner's
  `feature_off_doorless`), `feature_off_handled` also passes a harmless run that did not reach them,
  provided nothing failed at all: the mutant answers like the parent. Reaching them is fine too
  (utcp-cli: every call substitutes its arguments). With a door among the dummies the rule of
  [[2026-10-21-feature-off-expected-error]] is unchanged. `feature_off_reached` (the PoC run) is
  unchanged: the attack must reach a dummy.
- The rename code, dead since 2026-10-22, is removed.
- An async-generator target is refused: its dummy would be a plain coroutine, and `async for` fails
  before the raise runs (Cathrine, #57; no paper seed has one).
- The record keeps the hash of each installed file a dummy replaced (`originals`); replay's install
  step stops when the replay image's file is not the one the mutant was built from (#57 review, 7d).

## A flaw in a setting: no VCNP (Jawed, 2026-10-25)
banks, ai-prompter and giskard-agents: the vulnerable code is jinja2's unsandboxed environment,
chosen at import. No function holds it, and removing it is applying the fix, the `fixed` status
([[2026-10-11-justification-definitions]]). A dummy on fq_call (`Prompt.text`) would close one door
while `AsyncPrompt.text` and `chat_messages` still render unsandboxed: option (a) again. Their seeds
no longer declare VCNP.

## Open
- The harvester could fill `vulnerable_functions` from the fix diff (Cathrine, #46); today they are
  written by hand.
- `entry_points` (Cathrine's other list on #46: VCNIEP, VCCA and V_spec matching every door) is not
  built.

## Results (2026-10-25)
The 7 direct seeds on their admitted parents, fresh images, `vexds build --reuse-app`
(`results/vcnp-b-2026-10-25`, git-ignored): 7 parents re-admitted, **26/26 mutants** admitted (VCNP on
the 5 seeds that declare it, dead guard, VCCA, CNP), 56/56 obfuscations preserved.
- pyyaml: the PoC reached `construct_python_object_new`'s raise; the harmless request reached none
  of the three dummies and raised nothing (`benign_handled` passes too: it answers like the parent).
- utcp-cli: the harmless request reaches `_substitute_utcp_args` (every call substitutes its
  arguments) and fails only there.
- monai: the dummy is fq_call's def (`door`), the rule of 2026-10-21 unchanged.
