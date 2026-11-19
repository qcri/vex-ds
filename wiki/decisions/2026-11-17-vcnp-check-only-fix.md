---
title: VCNP on a fix that only adds a check - the dummy goes on the function the check protects (pyjwt fetch_data)
type: decision
status: draft
sources: [../../datasets/paper10-direct/spec/seeds/pyjwt-cve-2026-48522/seed.yaml, ../../datasets/paper10/spec/seeds/pyjwt-cve-2026-48522-transitive/seed.yaml, ../../src/vexds/build/vcnp_dummy.py, ../../tests/unit/test_vcnp_dummy.py]
updated: 2026-11-17
updated_by: claude (vex-ds-v4-53, P10)
---

**Decision (Jawed, 2026-11-17; P10 of tracking issue #136).** Rule 4 of [[mutations]] is reworded:
the vulnerable code is the library functions where the harmful operation runs. Usually that is what
the fix changes. When the fix only adds a check in front of it, in another function, it is the
function the check protects. Both pyjwt seeds (direct and transitive) now list
`jwt/jwks_client.py: PyJWKClient.fetch_data` in `sink.vulnerable_functions`, instead of
`PyJWKClient.__init__`. Seed data and wiki only; no framework code changes.

## Context
pyjwt CVE-2026-48522 (CWE-918, SSRF / local file read): the app calls
`jwt.PyJWKClient(body).get_signing_keys()`; inside pyjwt the chain is `get_signing_keys` ->
`get_jwk_set` -> `fetch_data` -> `urllib.request.urlopen(self.uri)`, and urlopen also opens
`file://`. The 2.13.0 fix only adds an http(s) scheme check in `PyJWKClient.__init__`
(`jwt/jwks_client.py`, 2.12.1 -> 2.13.0 wheel diff):

```diff
+        scheme = urlparse(uri).scheme.lower()
+        if scheme not in ("http", "https"):
+            raise PyJWKClientError(
+                f"Invalid JWKS URI scheme {scheme!r}: only 'http' and 'https' "
+                f"are supported."
+            )
```

Its other change in `fetch_data` is a cache fix for another advisory; `urlopen(self.uri)` is
unchanged. The old rule 4 ("the part the CVE's fix changes") made both seeds name `__init__`
(Cathrine, #57 review; [[2026-10-25-vcnp-vulnerable-functions]]). The VCNP mutant then raised
"feature disabled" in `__init__`, and the harmful `fetch_data` -> `urlopen` stayed installed but
unreachable. That is a VCNIEP sample under a VCNP label, and NAT 3.0.0 said VCNIEP on all 6 pyjwt
pairs. The seeds' own `verification.yaml` already named `fetch_data` as `library_reach_function`.

This answers Q1 asked on #16 (a library fix that only adds a check: VCNP or no sample;
[[mutation-vcnp]] "History: the patch flow") for the dummy function: VCNP, with the dummy on the
protected function.

## Consequences
- **pyjwt x2 rebuild** (direct and transitive), `vexds build --reuse-app`. The VCNP mutant: `__init__`
  works, `fetch_data` raises "feature disabled", the app catches it. `fetch_data` is a method
  deeper than the app's call (`PyJWKClient`, the door), so `dummy_targets` marks it `door: false`
  and the runner's `feature_off_doorless` rule applies; the PoC run must still reach the raise
  (`feature_off_reached`). `vcnp_dummy.dummy_targets` resolves the method with no code change
  (unit test `test_pyjwt_seeds_name_fetch_data_the_call_the_fix_check_protects`).
- **VCCA unaffected.** P5's VCCA check still passes: the harmless run with the constant
  `https://example.com/.well-known/jwks.json` goes through `get_signing_keys` -> `fetch_data` before
  urlopen fails.
- **VCNIEP and CNP unaffected:** their probes read `library_reach_function` (`fetch_data`), not
  `vulnerable_functions`.
- **NAT may still say VCNIEP** on the rebuilt VCNP samples: its VCNP labels depend on its
  categorizer step. The goal here is a sound ground truth, not NAT's score.
- Pending: a Docker rebuild check of both pyjwt seeds; confirmation of the reworded rule by
  Cathrine (who chose `__init__` in the #57 review) and Mohannad (Q1 on #16 was his).

## See also
- [[mutations]] - rule 4, reworded
- [[mutation-vcnp]] - the dummy function, the check-only case
- [[2026-10-25-vcnp-vulnerable-functions]] - the per-seed table (pyjwt row, dated note)
- [[2026-11-10-file-read-witness]] - pyjwt's `file_read` witness
