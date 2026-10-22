# Transitive pilots on torch (CVE-2025-32434) and fontTools (CVE-2023-45139), 2026-10-15

Screens behind the cases in `handoff/2026-10-12-transitive-discovery.md` (torch pilot and "More cases").
Code was read through the GitHub API; nothing was installed or run. **Two `affected` cases here are live
and undisclosed: do not publish or use them until Mohannad decides (#23).**

| File | What |
|---|---|
| `torch/screen_request_attr.json` | 89 repos with `from_pretrained(request.…/body.…/payload.…/item.…)`: torch / transformers / peft pins, the call line |
| `torch/screen_routes_ui.json` | 688 repos with `from_pretrained(model_name|model_id)` beside a FastAPI/Flask route or Gradio textbox, PEFT adapters: same fields |
| `weasyprint/screen_wp54_pins.json` | 117 repos pinning weasyprint==54.x: fonttools and lxml pins |
| `weasyprint/usage_wp54_lxml.json` | the 21 with fonttools 4.28.2-4.42.x and lxml: where they call WeasyPrint |
| `weasyprint/screen_request_fed.json` | 262 repos feeding request HTML/URL to WeasyPrint: weasyprint / fonttools / lxml versions |
| `*/scripts/` | the screens (GitHub API through `gh`) |
