# Case 01 — rohitg00/kubectl-mcp-server @ v1.1.1 (CVE-2025-65719) — S3a result

**py-reach verdict: REACHABLE** (entry point `minimal_wrapper`, the affected route).
**Status: S3a DONE** — by re-judging and auditing an existing dump; no new dump was taken.

## Correction to earlier reports

`STATUS.md` / `SUMMARY.md` said "py-reach ✔ (prior session)" for this case. That was
only half right:

- The earlier **REACHABLE** result cited in `wiki/sources/2026-09-28-real-app-triage.md` was for
  `kubectl_mcp_tool.mcp_server` — the route we already believe is **not** attacker-controllable.
- The only py-reach run on the **affected** route (`minimal_wrapper`,
  `py-reach/results/handoff/minimal_wrapper/kmcp_mw.run.log`, 2026-09-23) printed
  **NOT REACHED** — because it was judged with `--app kubectl_mcp_tool`. The server was
  launched as `python -m kubectl_mcp_tool.minimal_wrapper`, so all its code lives in
  **`__main__`**. That is the wrong-`--app` trap the py-reach README warns about
  ("NOT REACHED by construction"). Kept as `verdict_app-kubectl_mcp_tool.WRONG-APP.txt`.

## What was run

| Item | Value |
|---|---|
| Dump | `manual_sbom_mem/lab/dumps/kmcp_mw.elf` (2026-09-23), PID 15469, 1728 modules |
| Graph | `py-reach/results/handoff/minimal_wrapper/kmcp_mw.json` (unchanged) |
| Drive (original) | `drive_mw.sh`: MCP `initialize` → `notifications/initialized` → `tools/list` → `tools/call process_natural_language {"query":"kubectl get pods"}` (benign) |
| Re-judged | `pyreach verdict kmcp_mw.json --app __main__` → `verdict_app-main.txt` |
| Audits | `pyreach check` → T1–T5 **PASS**; `pyreach verify` → **0** line-beyond-EOF, **0** callee-not-near-line |

## Provenance check (manual)

py-reach recorded `target_file_sha256 = e260b304…6983` for `minimal_wrapper.py`. Our clone at
`0c7fb95d0e5670cd5a2fa8499639503c6bfaa4ef` hashes to the same value, and walking the file's
entire git history, **commit `0c7fb95` is the only one with that exact file**. The dump analysed
exactly the ref we record.

## The chain (entry → sink)

| # | Caller → callee | Where | Established by |
|---|---|---|---|
| 1 | FastMCP stdio dispatch → `main.process_natural_language` | `minimal_wrapper.py:563` `server = FastMCP(...)`, `:566` `@server.tool("process_natural_language")`, `:897–903` `server.run_stdio_async()` | **manual** + py-reach `entry_kind: registration` (framework callback, G3) |
| 2 | `main.process_natural_language` → `run_kubectl_command` | `minimal_wrapper.py:596` `result = run_kubectl_command(query)`, inside `if query and query.strip().startswith("kubectl "):` (`:594`) | **py-reach, static edge** |
| 3 | `run_kubectl_command` → `subprocess.run(command, shell=True)` | `minimal_wrapper.py:138–140` | source (target is the first-party wrapper that holds `shell=True`) |

Nine other `get_*` helpers in `minimal_wrapper.py` also reach `run_kubectl_command` statically,
but they build fixed commands; row 2 is the one that passes the caller's `query` through raw.

## Still open for this case (not S3a)

- MCP-over-stdio has no `PocSpec.transport` value (step 3 blocker, unchanged).
- The graph was produced by a plugin build dated 2026-09-23; `pyreach verdict/check/verify`
  were re-run today with the current CLI (v0.2.0) on that JSON.
