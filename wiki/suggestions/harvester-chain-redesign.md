---
title: Harvester redesign around the chain entry point, root cause, sink, effect
type: suggestion
status: draft
sources: [../sources/2026-12-13-harvest-scale-run.md, ../raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/vulnfuncs.md, ../raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/harvester.md, ../raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/root-cause-techniques.md, ../raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/reachability-tools.md, ../raw/2026-12-13-harvest-scale/harvester-rethink-2026-12-16/out/vdyn-witnesses-probes.md, ../raw/2026-12-13-harvest-scale/seed-sink-investigation-2026-12-16/out/gA.md, ../raw/2026-12-13-harvest-scale/seed-sink-investigation-2026-12-16/out/gB.md]
updated: 2026-12-17
updated_by: claude (session 9522fd35) with Jawed
---

**This is a proposal by Jawed and Claude, written 2026-12-17 after the harvest scale test. It is one take, not
a decision.** Others (Catherine first) should challenge it and may propose a different design: add a
"Disputed" or "Another take" section below, or a separate page. Only the points under "Decided by Jawed" are
settled.

The harvest scale test built 103 harvested seeds unreviewed and admitted 4 CVEs. In 27 of the 32 checkable
failures the seed named a wrong sink or a wrong witness ([[2026-12-13-harvest-scale-run]]). The harvester picks
one name (`sink.fq_call`) by ranking public symbols found in the advisory text, and never fills the root cause
(`sink.vulnerable_functions`) or the sink (`sink.harmful_calls`); those are [human] fields, empty in every
harvested seed. The proposal: build the seed around the **chain** a CVE follows in the library, and find each
link from the one before it, starting at the fix.

## The chain

| Role | Meaning | Seed field today | termux-sync CVE-2026-141553 | wsgidav CVE-2026-48099 |
|---|---|---|---|---|
| **Entry point** | Public API an app calls with attacker input | `sink.fq_call` [llm] | `extract_archive` / `cmd_restore` (unverified which is public) | the DAV request handler (a framework callback, not a Python call) |
| **Root cause** | The function whose logic is the flaw; what the fix changed | `sink.vulnerable_functions` [human] | `_check_member_root` (member path check) | `FilesystemProvider._loc_to_file_path` (prefix check that also accepts `/share_x` for `/share`) |
| **Sink** | The call that does the harm | `sink.harmful_calls` [human] | `tf.extract` inside `extract_archive` | `open` in a caller (e.g. `FileResource.begin_write`), not inside the root cause |
| **Effect** | What can be observed | `v_dyn.witness` [code, from the CWE number] | file written outside the destination | file written in a sibling folder outside the share root |

In 7 of 16 audited seeds the root-cause function does not contain the harmful call; a caller or a later stage
does (`vulnfuncs.md` §3). Today `harmful_calls` must sit inside `vulnerable_functions`, so those 7 cannot be
expressed, and the VCCA reach check cannot run for them.

## Proposed pipeline

| Step | What | Exists? |
|---|---|---|
| 1. Fix | First fixed release + fix commit(s) from OSV/GHSA; affected version = newest release that still has the bug | exists (`harvest/sources.py`) |
| 2. Root cause | Functions the fix changed, narrowed to the flaw | exists as `vexds seed vulnerable-functions`, not called by `seed harvest` |
| 3. Down: sink | From the root cause to the call that does the harm | to build |
| 4. Up: entry point | From the root cause up to a public caller, plus the entry kind | to build (call graph) |
| 5. Effect / witness | Chosen from the sink's effect, not from the CWE number | to build |
| 6. Review gate | A person confirms the chain before SYNTH | exists, skipped in the scale test (option A) |

Each check runs at the step that produces its data, instead of all checks at the end ("eligibility").

### Step 2: root cause

The existing tool (`harvest/vulnfuncs.py`) diffs the affected and fixed wheels function by function (AST,
docstrings and formatting ignored), keeps changed, removed and referenced functions, and narrows by the first
signal that hits: changed by a linked fix commit, then named in the advisory, then all. On the 16 audited seeds
it gave the exact root cause for 11; today's `fq_call` matched it for 3 (`vulnfuncs.md` §2). It fails without a
linked fix commit (python-liquid: 4 picks; airflow-providers-google: 15 unrelated) and on meta wheels
(apache-airflow). It crashes as shipped: `packaging` is not in `pyproject.toml`.

What others do (`root-cause-techniques.md`, `paper-2612.00291.md`): Go's vulndb also takes every function the fix
commit changed and has a person review it, and stores root cause (`symbols`) apart from public callers
(`derived_symbols`). Raw "changed by the fix" labels are often wrong (Python about 40% right in PyVul's
secondary review); an LLM pass that labels each changed function **root cause / supporting fix / incidental**
(PrismVul, arXiv 2612.00291) reaches about 92% against humans. About a quarter of root causes sit outside the
patched functions (VFArchē, Java). No advisory source gives Python root-cause functions (6 of 27,295 OSV PyPI
records list any, and those name public APIs).

Proposal for step 2, in order: the diff we have; a cheap rule (only one function changed, or the advisory names
it); an LLM labeller for the rest; when no fix commit is linked, search for it among the commits between the last
affected and first fixed release before falling back to the release diff; then confirm by running the PoC on both
wheels and keeping the changed functions it executes. Names in the advisory only break ties.

### Step 3: down to the sink

Static: callees of the root cause with a dangerous primitive (`open`, `subprocess.*`, `urlopen`, `pickle.load`...),
preferring calls on lines the fix changed or guarded (`vulnfuncs.md` §3: about 9 of 16 found inside the root
cause). Dynamic (idea, not tried): call the root cause, or its nearest caller, with an input aimed at the flaw
(an LLM writes it), run it on the affected and the fixed wheel with an audit hook (`sys.addaudithook`, PEP 578:
`open`, `os.system`, `subprocess.Popen`, `socket.connect`, `exec`, `pickle.find_class`...) and `sys.monitoring`
(PEP 669, Python 3.12+; `sys.settrace` before), and keep the event that fires on the affected wheel, carries a
marker string from the input, and disappears on the fixed wheel. The library frame above that event is the sink;
its kind gives the witness. Sinks in C extensions need syscall tracing. Not "all sinks": only the ones the CVE uses.

### Step 4: up to the entry point

Reverse call graph from the root cause until a public symbol. Tools (`reachability-tools.md`, nothing run):
PyCG 2.0 (Rust, released 2026-12-01, self-reported recall 0.884 inside a package), Pysa's call-graph dump (already
in the pipeline), pyan3 as a second opinion. `build/context.py` already walks callers by name two levels but skips
the library itself. Entry kinds beyond a Python call: HTTP route, gRPC, CLI, framework callback (mlflow, dagster,
gradio, octoprint, airflow). Never reject a seed only because a static tool finds no path.

### Step 5: effect and witness

Choose the witness from the sink (a read sink gets `file_read`, which exists but nothing selects; `Popen` gets an
exec witness; `socket.connect` the SSRF canary), not from the CWE number (`harvest/facts.py:125`). New witnesses
(SQLi first): `handoff/2026-12-14-vdyn-new-witnesses.md`. Some probes are "recorded only" with no current reason
(`vdyn-witnesses-probes.md` §B, strongest: `benign_no_effect`).

## Effect on the mutations

VCNP stubs `vulnerable_functions`; VCCA needs `harmful_calls` inside them. With root cause and sink filled, both
can run on harvested seeds. When the sink is in a caller, the schema must let the sink name its own function
(see open questions), and VCNP on a root cause that only builds a path was not tested.

## Decided by Jawed (2026-12-16/17)

- A new `chain` block in the seed: `chain.entry_point`, `chain.root_cause`, `chain.sink` (rename of `sink.fq_call`,
  `sink.vulnerable_functions`, `sink.harmful_calls`). This needs an amendment of
  `decisions/2026-11-24-paper-terminology.md` item 7, which reserves "entry point" for the program's entry.
  The rename and the clean-up of unused seed fields are in `handoff/2026-12-14-seed-format-cleanup-185.md`.
- Affected version = the newest release that still has the bug.
- Add an entry kind (call, HTTP route, gRPC, CLI, callback).

## Open questions

- How to record a sink that sits in a caller. Recommended so far: each sink names its function,
  `sink: [{call: open, in: FileResource.begin_write}]`. Not decided.
- When the advisory links a PR or a compare instead of a commit, read the PR's commits? (Only commit links today.)
- No fix commit found: stop and send to review, or fall back to advisory names?
- Many changed functions (fpdf2: 28 in one commit): LLM picks, or the person at the review gate?
- Code in another wheel (apache-airflow → apache-airflow-core): follow it?

## Disputed / another take

**Cathrine, 2026-12-20.** Keep the chain and steps 1, 2 and 4. Change step 3 and the order:

- **Root cause first, with an LLM as judge** (step 2 as proposed): the fix diff from `vulnfuncs`, then an LLM labels
  each changed function root cause / supporting fix / incidental (PrismVul-style). Built first and scored on its own
  against the gA/gB audit before anything is built on it.
- **Then up to the entry point**: a reverse call graph from the root cause, and fuzzing where the static graph has no
  path (framework callbacks, dynamic dispatch). Not only static.
- **Then the sink from side effects, dynamically, not static first.** Run the entry point with an input (written by an
  LLM or found by fuzzing) on the affected and the fixed release with the audit hook, and keep the effect that fires
  on the affected release only. That effect is the sink, and its kind is the witness. This needs an input that
  reaches the root cause, so the entry point comes before the sink, not after it. A run that shows the effect is also
  a first PoC for SYNTH.
- It catches what the 12-20 #187 rebuild showed: feast's `Aggregation.from_proto` fired on the fixed 0.67.0 too, so it
  was not the CVE's sink; a fixed-release side-effect run would have said so at harvest time.
- Each stage is scored on its own (the 36 cases in `tests/fixtures/harvest-audit/cases.yaml`, 16 with an audited root
  cause) before the next is built.

## See also
- [[2026-12-13-harvest-scale-run]]
- [[vulnerable-functions-from-fix]]
- [[2026-11-24-paper-terminology]]
