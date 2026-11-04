---
title: Transitive pilot on torch (CVE-2025-32434) through transformers - two affected candidates (no PoC), one IMAE
type: source
status: draft
sources: [../raw/2026-10-15-transitive-torch-weasyprint/README.md, ../raw/2026-10-18-transitive-runtime-checks/README.md, ../raw/2026-10-15-transitive-torch-weasyprint/torch/screen_request_attr.json, ../raw/2026-10-15-transitive-torch-weasyprint/torch/screen_routes_ui.json, ../../handoff/2026-10-12-transitive-discovery.md]
updated: 2026-10-21
updated_by: claude
---

**Disclosure, decided 2026-10-21 (Mohannad, #23): discard anything that is not maintained, judged by stars.** RWS/Hugging-Face-Transformers-Service and alexphuyal/resume-analysis have 0 stars, so both `affected` cases are discarded: not reported, not in the paper or dataset. LocalAI (49,825 stars) stays, as a not_affected case.
The cases are from reading code and dependency pins: nothing was run against the live apps, and
there is no PoC. Only transformers' guard was checked at runtime, with a benign model (below). Mohannad's rule (2026-10-18): a case that cannot go through vex-ds with a working PoC is dropped.

Third library of the #23 pilot ([[transitive-discovery]]). Unlike ply and PyYAML, here the library M
loads data the app's user chooses (a model checkpoint), so the request controls L's input.

## L
GHSA-53q9-r3pm-6pq6 (reviewed, critical, CWE-502): `torch.load(..., weights_only=True)` is not safe
before torch 2.6.0. The fix (`8d4b8a92`) refuses the legacy `.tar` checkpoint format under
`weights_only=True`.

## M: transformers
| transformers | `load_state_dict` on a `.bin` checkpoint |
|---|---|
| <= 4.36 | `torch.load` without `weights_only`: unsafe by torch's old default, not this CVE's mechanism |
| 4.37/4.38 - 4.51 | `torch.load(..., weights_only=True)`, no guard: the CVE's path on torch < 2.6 |
| >= 4.52 | `check_torch_load_is_safe()` first: raises on torch < 2.6 (`inline_mitigations_already_exist`) |

`from_pretrained` prefers safetensors but falls back to `pytorch_model.bin` when a repo has none.

## P: apps where the request picks the model
Screens: 89 repos with `from_pretrained(request.…)` and similar, 688 with `from_pretrained(model_name)`
beside a route or a Gradio textbox. 126 pin torch < 2.6; 59 also pin transformers 4.37-4.51, most with a
hard-coded model name.

| App | Pins | Route | Label |
|---|---|---|---|
| RWS/Hugging-Face-Transformers-Service (HEAD) | torch 2.4.1, transformers 4.48.0 | `0.0.0.0:8001`, no auth: download any HF repo (`src/api.py:315/342`), then mount -> `from_pretrained(model_path)` (`:772/816`) | affected (code reading) |
| alexphuyal/resume-analysis `apps/ai-service` | torch 2.2.1, transformers 4.38.2 | `0.0.0.0`, no auth: `POST /start` -> `from_pretrained(req.base_model)` (`routers/finetune.py:120`) | affected (code reading) |
| mudler/LocalAI transformers backend, 2025-05-20 to 2026-02 | torch 2.4.1, transformers unpinned / 4.52.1 | `from_pretrained(request.Model)` from the model config | not_affected: inline_mitigations_already_exist (the 4.52 guard) |
| willhatfield/truth-lens `ml/modal_app.py:654` | torch 2.5.1, transformers 4.47.1 | `from_pretrained(req.nli_model)` behind bearer-token auth | weaker; not pursued |

- RWS: Dependabot opened the torch and transformers security PRs in 2025 (#5 and #9 there are still
  open), never merged. The repo has GitHub private vulnerability reporting enabled. The draft report is
  in the pilot handoff.
- LocalAI: the model name and `trust_remote_code` come from the same config, so whoever controls the
  config already has code execution by design; that is why it is not a clean CVE case even in 2024,
  when its chain was open.

## Runtime check of the guard (2026-10-18, benign)
`raw/2026-10-18-transitive-runtime-checks/`: an ordinary tiny `pytorch_model.bin` loaded with
`from_pretrained` on torch 2.4.1. transformers 4.51.3 calls `torch.load(..., weights_only=True)`
(`modeling_utils.py:4399`); 4.52.1 runs `check_torch_load_is_safe()`, which raises before any
`torch.load`. That backs LocalAI's IMAE label for builds that got transformers >= 4.52 (it was
unpinned; 4.52 came out about when LocalAI pinned torch 2.4.1, so the first builds may have had 4.51).

## Findings for the method
- **`affected` needs an app that lets its user choose M's input.** Here that is the model to load.
  The ply and PyYAML libraries only loaded their own cache or configuration.
- **"P never imports L" is too strict for torch.** Nearly every ML app imports torch; the rule becomes
  "P never calls the sink itself; it is reached only through M".
- **One M, two labels by version**: transformers 4.38-4.51 is the path, 4.52+ the inline mitigation.
- **Dependabot alerts were right and ignored**: VEX reachability would have told RWS which one mattered.
- **A live finding is a disclosure question first** (#23).

## Open
- Mohannad's decision on disclosure; then whether the cases go through vex-ds (the PoC needs the
  legacy-tar bypass).
- Whether real `not_affected` cases (LocalAI) count without a firing PoC.

## See also
- [[transitive-discovery]] - the method
- [[2026-10-15-transitive-pilot-weasyprint]] - the fontTools family the same day
- [[real-app-method]] - MegaTTS3, torch's old unsafe default (not this CVE's bypass)
