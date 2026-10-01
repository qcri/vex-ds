# Case 07 — bytedance/MegaTTS3 + torch (CVE-2025-32434) — **affected, with a caveat**

| Field | Value |
|---|---|
| Application | `bytedance/MegaTTS3` — 6097 stars |
| Vulnerable-state ref | `8d4831e65a199ca8586fc01d5d3364496db90f0e` (2025-08-21) |
| Fix evidence | `c38135aca500` — *"Bump torch from 2.3.0 to 2.6.0"*, 2025-08-29 |
| CVE | CVE-2025-32434 / GHSA-53q9-r3pm-6pq6 — **CWE-502** → `deserialization` |
| Vulnerable range | `< 2.6.0`, first patched `2.6.0` |
| Library as pinned | `requirements.txt:1` → `torch==2.3.0` — exact pin in range |

## Criterion check

| # | Criterion | Verdict |
|---|---|---|
| 1 | CWE maps to a supported category | PASS — CWE-502 → `deserialization` |
| 2 | Uses the vulnerable library | PASS — `torch==2.3.0` pinned |
| 3 | Addressed | PASS — bump to 2.6.0, the first patched version |
| 4 | Vulnerable function reachable | PASS (static) — `tts/utils/commons/ckpt_utils.py:50`: `checkpoint = torch.load(tmp_path, map_location=map_location)` |

## The caveat — read before using this case

CVE-2025-32434 is specifically that **`torch.load(..., weights_only=True)` can still execute
code**. MegaTTS3 calls `torch.load` **without** `weights_only`, i.e. on the pre-2.6 default
`weights_only=False`, which was *documented* unsafe-by-design rather than a vulnerability.

So the honest reading is:
- The app runs a vulnerable version (`2.3.0 < 2.6.0`) — true.
- The app calls the vulnerable function (`torch.load`) — true.
- The app is exploited *by the mechanism this CVE describes* — **not exactly**; it is exploited
  by the older, known-unsafe default path.

V_dyn would happily witness a pickle gadget firing, and `library_function_reached` would be
`torch.load`, so the sample would be admitted — but it would be admitted for the wrong reason.
This is the same class of mislabel the py-reach VEX-Bench notes caught in case 6 (Scrapy
2.13.3 "fix" that fixed nothing).

**Recommendation:** keep it, but only after either (a) re-anchoring the seed to the *general*
unsafe-deserialization claim rather than CVE-2025-32434, or (b) finding an app that passes
`weights_only=True` and is therefore hit by the CVE as written.

## Taint source

Weaker than the GitPython cases: the adversary must supply the **checkpoint file**
(a malicious `.pth`). That is the standard "untrusted model weights" threat model and is
realistic for a TTS service that accepts user voice models, but it is not a network-facing
request parameter.
