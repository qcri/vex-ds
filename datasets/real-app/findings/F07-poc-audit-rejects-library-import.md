# Finding F07 — the PoC audit rejects a builder that imports the library-under-test

**Candidate:** 07 MegaTTS3 · **Stage:** V_dyn `poc_client` probe (run3) · **Severity:** fixable in the PoC

## What
run3 reached verify and the exploit FIRED (fs_region=True, library_reach=True, app_audit saw
`pickle.find_class -> posix.system` then `os.system('touch ...')`). But the sample was NOT
admitted: `v_dyn_ok=false` because the `poc_client` attribution probe did not trigger. Its
evidence: 2 violations, both `ctypes.dlopen` (`.../torch/lib/libtorch_global_deps.so`).

Cause: the first poc.py built the malicious checkpoint with `torch.save`, so it `import torch`,
and importing torch dlopen's native libs. The PoC audit
([verify/probes/generic.py](../../../src/vexds/verify/probes/generic.py), `poc_client`) flags a
native load as a "the PoC is doing suspicious work itself" violation — a guard meant to catch a
PoC that fakes the effect or drives the app out-of-band.

## Why it matters
For a deserialization CVE the PoC naturally wants the library (torch) to mint a faithful
artifact, but that trips the audit. The honest resolution is to build the payload with **stdlib
`pickle` only**: torch.load's non-zip path (`_legacy_load`) calls `pickle.load` as its first
operation, which runs the object's `__reduce__` BEFORE any magic-number check, so a raw
`pickle.dumps(Evil())` fires `os.system` inside torch.load just the same — with no torch import
in the PoC and therefore no `dlopen`. This also satisfies the existing "stdlib only (plus the
pinned library)" PoC rule more strictly.

## Fix (taken, no src change)
Rewrote `apps/megatts3/poc.py` to emit `pickle.dumps(Evil())` (stdlib only). `--benign` emits
`pickle.dumps({})`. Re-run as run4.

## Note for the framework (not acted on)
If a future deserialization seed genuinely needs the library to build its payload, the
`poc_client` native-load rule would need an allow-list for the library-under-test. Out of scope
here because the stdlib pickle path works; flagged for the probe owners.
