# Benign runtime checks of two not_affected transitive cases, 2026-10-18

No payload anywhere: an ordinary model file and a font whose SVG table holds plain rectangles.
Containers ran with `--network none`, non-root, packages installed into target folders beforehand.

## transformers' torch.load guard (LocalAI's IMAE label)
`drv_guard.py`: a tiny random BERT saved as `pytorch_model.bin` (sha256 in `model.sha256`, saved with
4.51.3 because 4.52.1's `save_pretrained` fails on torch 2.4.1: `DTensor` is not imported), loaded with
`from_pretrained(use_safetensors=False)`; `torch.load` and `check_torch_load_is_safe` are traced.
| torch 2.4.1+cpu with | result |
|---|---|
| transformers 4.51.3 (`guard_tf451.json`) | loads; `torch.load(..., weights_only=True)` at `modeling_utils.py:4399` (twice) |
| transformers 4.52.1 (`guard_tf452.json`) | `check_torch_load_is_safe` raises ValueError ("upgrade torch to at least v2.6"); `torch.load` never called |

## WeasyPrint's SVG table (SAP's VCNIEP label)
`drv_weasy.py`: a font with glyphs A, B and an SVG table (plain rectangles), rendered as "AB" through
`HTML(string=...).write_pdf()`; every call into `fontTools/subset/svg.py` is counted. Image: `Dockerfile`
(python:3.11-slim + Pango). fontTools 4.40.0 and lxml 4.9.3 in both; pydyf pinned to its era (0.1.2 for
54.3, 0.8.0 for 60.2; today's 0.13 breaks both).
| WeasyPrint | result |
|---|---|
| 54.3 (`weasy_wp543.json`) | `subset_glyphs`, `group_elements_by_id`, `xpath`, `subset_elements`, ... run: the SVG table is parsed with lxml |
| 60.2 (`weasy_wp602.json`) | no call into `svg.py`; the PDF renders (1743 bytes) |
