---
title: Real-world app triage for a no-synthesis vexds build (issue 12)
type: source
status: draft
sources: [../raw/py-reach/2026-09-27-vex-bench-NOTES.md, ../../src/vexds/spec/models.py, ../../src/vexds/resources/cwe_categories.yaml]
updated: 2026-10-01
updated_by: claude
---

Which of the real-world apps already analysed with py-reach can go through `vexds build`
as a real app, without LLM synthesis? **None of the 6 VEX-Bench Python cases fit the
current verifier, so they are set aside.** kubectl-mcp-server (CVE-2025-65719) fits, and
reading its source shows that its two entry points give **different labels**: one is
affected, the other is probably not_affected. Context: qcri/vex-ds issue 12.

## What the verifier can witness today

- Categories: `taint_style` and `deserialization` only (`src/vexds/spec/models.py`
  `VulnCategory`; CWE map in `src/vexds/resources/cwe_categories.yaml`).
- V_dyn witnesses: `filesystem` (the PoC creates a file) and `ssrf_canary`
  (`VDynSpec.witness`). There is no witness for resource exhaustion, a memory-safety bug
  or request smuggling.
- The mutation registry (`src/vexds/build/mutate.py` `_REGISTRY`) has cells only for the
  two categories above.

## VEX-Bench cases: set aside

From the py-reach run of 2026-09-27 (`raw/py-reach/2026-09-27-vex-bench-NOTES.md`):

| # | Case | CVE / CWE | py-reach (after manual queue) | Why set aside |
|---|---|---|---|---|
| 1 | fastapi + starlette 0.39.2 | CVE-2024-47874 / CWE-770 | reachable | resource exhaustion: no category, no witness |
| 2 | flask + Werkzeug 3.0.0 | CVE-2023-46136 / CWE-400, 407 | reachable | resource exhaustion (same) |
| 3 | mitmproxy + Brotli 1.0.7 | CVE-2020-8927 / CWE-120, 130 | library used, vulnerable C API not used | C memory-safety bug: no witness |
| 4 | mitmproxy + h11 0.14.0 | CVE-2025-43859 / CWE-444 | not runnable | request smuggling: no witness; not runnable either |
| 5 | llama_index + idna 3.6 | CVE-2024-3651 / CWE-1333 | reachable | ReDoS: no category, no witness |
| 6 | llama_index + Scrapy 2.13.2 | CVE-2025-6176 / CWE-400 | reachable | decompression bomb: no category, no witness |

Cases 2 and 3 were the ones that needed no hand-written driver. They are still set aside,
because the blocker is the CWE, not the fixture. Taking these cases on needs a new category
plus a resource or reach witness in V_dyn, which is the job of the V_dyn rework handoff.

Also set aside, from issue 12's first comment: banks CVE-2026-44209 and fastmcp CVE-2026-32871.
No real deployment runs the vulnerable version (dependency resolution picks the patched one),
so only synthetic pairs exist for them.

## kubectl-mcp-server CVE-2025-65719: two entry points, two labels

The repo is `rohitg00/kubectl-mcp-server` at v1.1.1 (`0c7fb95d`), the ref py-reach used (ref as stated in issue 12; the dumped sources at `manual_sbom_mem/sources/home/lab/src/kubectl-mcp-server` carry no `.git`).
The vulnerable code is first-party: the app is the package. CWE-78 (NVD says CWE-94; the
mechanism is `subprocess.run(..., shell=True)`) maps to `taint_style`, and the effect is a
file (`...; touch /tmp/vexds_pwned`), so the current verifier and the shell-aware mutators
apply. Line numbers below are in that checkout:

| Entry | Route to `shell=True` | Attacker-controlled command? | Label (expected) |
|---|---|---|---|
| `kubectl_mcp_tool.mcp_server` (the route py-reach reported REACHABLE in issue 12) | tool `process_natural_language` (`mcp_server.py:51`) → `natural_language.process_query` → `parse_query` → `execute_command` (`natural_language.py:37`, `:181`) | **No.** `parse_query` returns only fixed templates; the only interpolated values are the namespace and pod name, captured by `(\w+)` and `(\w+[\w\-]*)` (`natural_language.py:143`, `:158`), which cannot hold shell metacharacters. The default is `kubectl get all`. | not_affected, `vulnerable_code_cannot_be_controlled_by_adversary` |
| `kubectl_mcp_tool.minimal_wrapper` | tool `process_natural_language` (`minimal_wrapper.py:566`): a query starting with `kubectl ` goes raw to `run_kubectl_command` (`:594-596`), then `subprocess.run(command, shell=True)` (`:138`) | **Yes** | affected |

So "reachable" (py-reach) and "exploitable" differ on the route issue 12 reported. This
comes from reading the code. The two dry-run seeds (see the handoff) are how we test it.

Two things to watch when running it:
- `execute_command` returns early when the kubeconfig file does not exist
  (`natural_language.py:175-178`). A not_affected run without a dummy kubeconfig would
  pass for the wrong reason: the command never reaches the shell.
- Both servers speak MCP over stdio, and a stdio server exits on stdin EOF (py-reach
  handoff trap 5). The PoC needs `initialize`, `notifications/initialized`, then
  `tools/call` (see `py-reach/results/handoff/minimal_wrapper/drive_mw.sh`).

> **Update 2026-10-01.** A live-process py-reach run on the affected `minimal_wrapper` route
> (judged with `--app __main__`) reports REACHABLE; the only earlier run on that route said
> NOT REACHED because of a wrong `--app`. The REACHABLE cited above was for `mcp_server`. See
> [[2026-10-01-s3a-reachability-real-apps]].

## docling-serve CVE-2026-24009: later candidate

Unsafe YAML loading (`deserialization`). py-reach found it NOT REACHED (issue 12): the app
accepts no YAML input format. It is a candidate for a real not_affected sample, but with no
route to send a PoC down, its V_dyn evidence would be weak.

## See also
- [[2026-09-28-paper10-direct-rerun]] - the direct-import build this would sit next to
- [[verifier-gate]] - what V_dyn / V_stat / V_spec must agree on
