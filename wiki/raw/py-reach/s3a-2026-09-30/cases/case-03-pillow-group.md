# Case 03 — Pillow CVE-2023-50447 across four apps — **all not_affected**

| Field | Value |
|---|---|
| CVE | CVE-2023-50447 / GHSA-3f63-hfp8-52jq, **CWE-94, CWE-95** → `taint_style` |
| Vulnerable range | `< 10.2.0`, first patched `10.2.0` |
| Sink | `PIL.ImageMath.eval` — arbitrary code execution through the `expression` argument |

## Apps found (criteria 1-3 all PASS)

| Stars | App | Bump commit | Pre-bump ref | Bump |
|---:|---|---|---|---|
| 40022 | `PostHog/posthog` | `0de378dfa787` | `224b6213e5ae` | 9.2.0 → 10.2.0 |
| 1720 | `GeoNode/geonode` | `bd0b94b6a8d5` | `306f69fc1e12` | 10.0.1 → 10.2.0 |
| 1616 | `nautobot/nautobot` | `93623b70a3c0` | `ad9b6d9902c8` | 10.0.1 → 10.2.0 |
| 869 | `yanglbme/geetest-crack` | `2bd50c30519e` | `10f2aef3369d` | 10.0.1 → 10.2.0 |

All four bumps land exactly on the first patched version — the Dependabot security-update
signature. As fix evidence these are ideal.

## Criterion 4 fails for every one of them

GitHub code search for `ImageMath` returns **0 hits in all four repositories**. Pillow is
present for image *decoding* (thumbnails, uploads, avatars); `ImageMath.eval` is a niche
API these apps never touch.

    PostHog/posthog          ImageMath  0 hit(s)
    GeoNode/geonode          ImageMath  0 hit(s)
    nautobot/nautobot        ImageMath  0 hit(s)
    yanglbme/geetest-crack   ImageMath  0 hit(s)

## Why this case matters to the method

This is the clearest illustration of the finding in `SUMMARY.md`: **a dependency bump is
evidence that a version was vulnerable, not that the app was exploitable.** Criterion 3 is
cheap and abundant; criterion 4 is what actually selects. Selecting apps on bump evidence
alone would have produced four "real-world applications" for the paper, none of which can
carry an `affected` label.
