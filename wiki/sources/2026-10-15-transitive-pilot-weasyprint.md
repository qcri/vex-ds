---
title: Transitive pilot on fontTools (CVE-2023-45139) through WeasyPrint - no affected case, three not_affected shapes
type: source
status: draft
sources: [../raw/2026-10-15-transitive-torch-weasyprint/README.md, ../raw/2026-10-18-transitive-runtime-checks/README.md, ../raw/2026-10-15-transitive-torch-weasyprint/weasyprint/screen_wp54_pins.json, ../raw/2026-10-15-transitive-torch-weasyprint/weasyprint/usage_wp54_lxml.json, ../raw/2026-10-15-transitive-torch-weasyprint/weasyprint/screen_request_fed.json]
updated: 2026-10-18
updated_by: claude
---

Fourth library of the #23 pilot ([[transitive-discovery]]), an XXE/SSRF family instead of
deserialization. No `affected` case: the vulnerable WeasyPrint window (54.x, early 2022) did not meet any
app that hands user HTML to WeasyPrint. It gives three different real `not_affected` shapes. Found from
code and pins; WeasyPrint's SVG drop was then checked at runtime with a benign font (below).

## L
GHSA-6673-4983-2vx5 (reviewed, high, CWE-611): fontTools >= 4.28.2, < 4.43.0. Subsetting a font with an
SVG table parses it with lxml and resolves external entities (local file read, outbound request).
4.43.0 sets `resolve_entities=False`. `fontTools/subset/svg.py` imports lxml optionally: **without lxml
installed the SVG table is not parsed**.

## M: WeasyPrint
| WeasyPrint | Subsetting |
|---|---|
| 53.x | no fontTools subsetting found |
| 54.0 - 54.3 (2022-01 to 2022-04) | `subset.Options(retain_gids, passthrough_tables, ...)`: SVG table kept, the path is reachable |
| 55+ | `options.drop_tables += ['GSUB', 'GPOS', 'SVG']`; fontTools matches on `tag.strip()`, so the SVG is never parsed |

An attacker needs control of the HTML or CSS (an `@font-face` URL to their font).

## P
- 117 apps pin `weasyprint==54.x`; 59 also pin fontTools in range; 21 of those have lxml. Most of the
  files are `pip freeze` output that never calls WeasyPrint.
- 262 apps feed request data to WeasyPrint (`HTML(string=request…)`, `HTML(url=…)`, FastAPI PDF routes):
  none pins 54.x (most are on 61-69).

| App | Pins | Label |
|---|---|---|
| SAP-samples/btp-cap-dox-invoice-validation `snapshot-service` | WeasyPrint 60.2, fontTools 4.40.0, no lxml | not_affected: vulnerable_code_not_in_execute_path (SVG dropped); also a fixed, autoescaped template |
| Foodstah/foodstah | WeasyPrint 54.1, fontTools 4.32.0, lxml 4.8.0 | not_affected: vulnerable_code_cannot_be_controlled_by_adversary (Django autoescaping, fixed Google Fonts URL) |
| 38 apps on 54.x with fontTools in range | no lxml in their freeze | not_affected: L's vulnerable code needs an optional dependency P lacks (closest justification: vulnerable_code_not_in_execute_path) |

## Runtime check (2026-10-18, benign)
`raw/2026-10-18-transitive-runtime-checks/`: a font whose SVG table holds plain rectangles, rendered
through `HTML(...).write_pdf()` with fontTools 4.40.0 and lxml installed. WeasyPrint 54.3 runs
fontTools' SVG subsetting (`subset_glyphs`, `xpath`, `subset_elements`, ...: the table is parsed with
lxml); WeasyPrint 60.2 (SAP's version) never calls into `fontTools/subset/svg.py`. That backs the SAP
sample's VCNIEP label and 54.x as the reachable window.

## Findings for the method
- **One M gives both sides by version**: 54.x reachable, 55+ not (as transformers in
  [[2026-10-15-transitive-pilot-torch]]).
- **L's optional dependencies matter**: whether the vulnerable code can run depends on what else P
  installs (lxml), which neither M's nor L's metadata says.
- **A scanner flags SAP's sample** (`fonttools==4.40.0`) though it cannot be reached: a clean real
  `not_affected` sample.

## Open
- Whether real `not_affected` cases count without a firing PoC (Mohannad's rule, 2026-10-18).

## See also
- [[transitive-discovery]] - the method
- [[2026-10-15-transitive-pilot-torch]] - the torch family
