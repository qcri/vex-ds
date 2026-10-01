# Case 01 — kubectl-mcp-server @ v1.1.1 (CVE-2025-65719)

| Field | Value |
|---|---|
| Application | `rohitg00/kubectl-mcp-server` (961 stars, not archived, not a fork) |
| Clone ref | `0c7fb95d0e5670cd5a2fa8499639503c6bfaa4ef` (v1.1.1, 2025-05-06) |
| Tree sha | `eefc9a8843289949e30e59936a0c842a8bc016c2` |
| CVE | CVE-2025-65719 / GHSA-94gr-w3q5-rfqr |
| CWE (GHSA) | **CWE-94** → `taint_style` |
| Vulnerable range | `< 1.2.0`, first patched `1.2.0` |
| Shape | **first-party** — the app *is* the vulnerable package (no `P → M → L` hop) |

## Criterion check (issue #5, step 1)

| # | Criterion | Verdict |
|---|---|---|
| 1 | CWE maps to a supported category | **PASS** — CWE-94 is in `cwe_categories.yaml: taint_style` |
| 2 | A GitHub project uses the vulnerable library | **PASS (degenerate)** — first-party; the app carries the sink itself |
| 3 | Evidence the vulnerability was addressed | **PASS** — GHSA first-patched `1.2.0`; upstream release |
| 4 | py-reach finds the vulnerable function | **PASS (prior run)** — issue #5 / `wiki/sources/2026-09-28-real-app-triage.md` report REACHABLE for `mcp_server`; not re-run here |

## Sink evidence (re-confirmed on this clone)

    kubectl_mcp_tool/minimal_wrapper.py:594   result = run_kubectl_command(query)   # query starts with "kubectl "
    kubectl_mcp_tool/minimal_wrapper.py:131       if not command.strip().startswith("kubectl "): command = f"kubectl {command}"
    kubectl_mcp_tool/minimal_wrapper.py:138-140   subprocess.run(command, shell=True, ...)

    kubectl_mcp_tool/natural_language.py:183      subprocess.run(..., shell=True)    # template-built command

Seven further `shell=True` sites live under `compatible_servers/` (cursor, windsurf,
generic, minimal) — additional entry points not covered by the triage page.

## Two entry points, two labels

Matches the existing triage exactly:

- `kubectl_mcp_tool.minimal_wrapper` → **affected**. A `tools/call` query beginning
  `kubectl ` is passed raw into `subprocess.run(..., shell=True)`.
- `kubectl_mcp_tool.mcp_server` → **not_affected**,
  `vulnerable_code_cannot_be_controlled_by_adversary`. `parse_query` emits fixed
  templates; the only interpolated values are captured by `(\w+)` / `(\w+[\w\-]*)`
  and cannot carry shell metacharacters.

## Witness feasibility (step 3, not executed)

`filesystem` witness works directly: `...; touch /tmp/vexds_pwned`.

## Known blockers (carried from `handoff/2026-09-28-kubectl-real-app.md`)

- Both servers speak **MCP over stdio**, which no `PocSpec.transport` value covers
  (`http|stdin|argv|file|env`). A PoC needs `initialize` → `notifications/initialized`
  → `tools/call`, i.e. a stateful multi-message exchange.
- `natural_language.execute_command` returns early when no kubeconfig exists — a
  not_affected run without a dummy kubeconfig passes for the wrong reason.
