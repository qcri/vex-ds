---
title: NAT 3 (PR #218, Gemma 4 26B) run errors and bugs on the 2026-11-22 rebuild
type: source
status: draft
sources: [/home/user/Documents/Vex-DS/rebuild-2026-11-22/RUN-nat.txt, /home/user/Documents/Vex-DS/rebuild-2026-11-22/nat-cisa-rebuild1.log, /home/user/Documents/Vex-DS/rebuild-2026-11-22/nat-cisa-rebuild1-obf.log, /home/user/Documents/Vex-DS/rebuild-2026-11-22/nat-cisa-rebuild1-2.log, ../../handoff/2026-11-23-nat3-hyphen-pretriage-bug.md]
updated: 2026-11-24
updated_by: claude (vex-ds-v4-e9, session d9882cfd)
---

The run of `nat3-cisa-gemma4-26b-a4b` (NVIDIA vulnerability-analysis develop@501a448 + PR #218,
CISA vocabulary, nvidia-nat 1.8.0, Gemma 4 26B-A4B-it FP8 on a local vLLM, no web search) over the
2026-11-22 rebuild scored **413/413 samples in the end** (synthetic 143 canonical + 239 twins,
real-world run 2 15 + 16), with run tags `cisa-rebuild1` and `cisa-rebuild1-obf`. Eight samples
failed on the first pass and all eight passed on a retry with the same command. One NAT bug
(hyphenated packages in pre-triage) does not fail a run but changes its verdicts. The run outputs
are outside git (`/home/user/Documents/Vex-DS/rebuild-2026-11-22/`).

## Run failures (all passed on retry)

| error (verbatim) | samples | first pass | retry |
|---|---|---|---|
| `Stage timed out after 600s` | synthetic-direct 4a6af9 (twin, affected); synthetic-transitive 4e2268 (twin, CNP), 891161 (twin, affected), cb2914 (twin, VCNIEP), acb3da (twin, VCNP) | 11-22 22:42 to 11-23 01:36 | pass 2, 11-23 |
| context window overflow: `FAILED 1378, context_window_tokens=131072, reserved_output_tokens=16384, protocol_margin_tokens=4096, model=hosted_vllm/gemma-4-26b-a4b-it` (1402 on the second) | synthetic-transitive 9400d0 (canonical, VCNP); realworld-transitive 29824c (canonical, affected) | 11-22 18:11; 11-23 11:49 | pass 2 / pass 3, 11-23 |
| `'list' object has no attribute 'strip'` (an exception inside NAT) | synthetic-direct 6cb5f5 (twin, VCNIEP) | 11-22 23:59 | pass 2, 11-23 |

Sample ids are `vexds-20261122-<id>`. The DONE lines with the full error are in the logs above.

- **Retry is enough for all three.** The context overflow is not deterministic: the prompt size
  depends on the agent's tool trace, so the same sample fits on another try. A retry is the same
  `vexds nat3 run` command; it skips samples already scored.
- **Search loop.** acb3da's first, timed-out run called `web_search` **541 times** (each call
  returned "No web search: TAVILY_API_KEY is not set") until the 600 s stage timeout; NAT's
  repeated-call guard did not stop it. Its retry made 33 calls and finished. This is why the SearXNG
  shim caps each sample at 40 searches and 40 extracts
  ([[2026-11-23-nat3-web-search-searxng-shim]]).

## Bug that changes verdicts: hyphenated packages in pre-triage

`src/vuln_analysis/utils/pre_triage.py:735` (blueprint 501a448) looks for the installed package
with `sp.glob(f"{name}*.dist-info")` using the raw PyPI name. Installed dist-info directories
normalise `-` to `_` (e.g. `Flask_Reuploaded-1.4.0.dist-info`), so a hyphenated name is never
found. On the 6 seeds whose library name has a hyphen (flask-reuploaded, linuxfabrik-lib,
redshift-connector, terminal-controller, transmute-core, utcp-cli): `Pre-triage: found=False` in
152/152 runs, and all 27 wrong CNP verdicts on non-CNP samples (27/129 vs 0/184 on the other
seeds, admitted samples). Measured by `vexds report nat-failures` item 6 (PR #158). The paper
keeps the released tool's numbers and explains the bug (Jawed, 11-23); details, repro plan and the
upstream issue draft are in the handoff `handoff/2026-11-23-nat3-hyphen-pretriage-bug.md`.

**Fix (2026-11-24, branch vex-ds-v4-e9/nat3-searxng):** `configs/nat/pep503/pre-triage-pep503.patch`
matches the dist-info dir and `_names_match` on the PEP 503 / wheel-normalised name
(case-insensitive; upper case, e.g. `PyYAML-*.dist-info`, was missed too). It runs as its own tool,
image `vuln-analysis:pr218-501a448-pep503`, entries `nat3-cisa-gemma4-26b-a4b-pep503` and
`nat3-cisa-gemma4-26b-a4b-searxng-pep503` (`src/vexds/evaluate/generators/nat3/README.md`,
"Patched blueprint"); the released-tool entries and rows are unchanged. Smoke test on 3 samples:
`Pre-triage: found=True` for flask-reuploaded and utcp-cli where installed, found=False on the CNP
sample. NVIDIA's develop (a524fef, 2026-09-09) has the same `pre_triage.py` as 501a448: not fixed.

**Second pre-triage bug: reverse dependencies always [] (fixed 2026-11-24, same branch).**
`_compute_reverse_dependencies` (`pre_triage.py:1306`) takes `dirname(dirname(location))`, but
`location` is the dist-info dir (line 757), so it lists `…/python3.X/`, not `site-packages/`:
"found 0 reverse dependencies" in every rebuild run that reached it, so the exploitability
prompt's "## Reverse Dependencies" section (which names M on a transitive sample) never showed.
`configs/nat/pretriage2/pre-triage-fixes.patch` carries both fixes (PEP 503 hunks + the
site-packages dir, exact normalised `Requires-Dist` match, extras-only lines skipped); image
`vuln-analysis:pr218-501a448-pretriage2`, entries `nat3-cisa-gemma4-26b-a4b-pretriage2` and
`-searxng-pretriage2` (README, "Patched blueprint 2"). Smoke test (`-searxng-pretriage2`, 2
synthetic-transitive samples): monai VCNIEP sample f4cb49 "found 1 reverse dependencies", the
prompt section lists `algo-loader==1.0`, verdict VCNIEP = truth (released run: affected).
Same code on develop a524fef; no upstream issue.

**Four more bugs, six fork commits, `*-pretriage3` (2026-11-24, same branch).** An audit of the
run's logs found four more blueprint bugs that change results. Each fix (and the two above) is one
commit on our fork JK-code505/vulnerability-analysis (local, not pushed; drafts of one upstream PR
each in the handoff): branch `pretriage-fixes` on NVIDIA develop a524fef, and `pr218-vexds-fixes`
= 501a448 + the six cherry-picked (no conflicts). Commits (pretriage-fixes / pr218-vexds-fixes):
1. PEP 503 dist-info names: 4373d8a / 68b598a.
2. Reverse dependencies: d8eef20 / 0471a0c.
3. File tools reject the rootfs-relative and container paths the prompt gives them
   (`filesystem_tools.py:94-102`, `package_tools.py:337-345`; layout paths from
   `pre_triage.py:568,576,757`): 1,141 of 3,971 exploitability tool calls returned an error, in
   212 of 413 runs (`Path 'srv' resolves to '/workspace/srv' …`). Fixed by resolving relative and
   container-absolute paths under the filesystem root, still sandboxed: 6356f10 / 9c6f86b.
4. Pre-triage searched only the report's "Affected Package", not the input's package hint; with web
   search the researcher renamed terminal-controller to NVD's `terminal-controller-mcp`, so
   found=False: 93e61ef / aaa1a9a.
5. `list_python_packages` on a site-packages dir answered "No Python packages found": 6b43136 / ee7656b.
6. A fixed version that only the CVE report states ended the run as NOT APPLICABLE (NAT `fixed`,
   Off): all 4 such early exits in this run were wrong (PyYAML 5.3.1 vs "< 5.3.1, fixed 5.3.1";
   templated-dictionary 1.2 vs "< 1.2"; owlmixin 1.2.0 vs "< 0.1.1"; PyJWT 2.12.1 vs branch rows
   2.7.x/2.8.x). Now those installations are `unknown` and Phase 2 runs: 5ecf308 / d2856e1.

`configs/nat/pretriage3/` (patch = `git diff 501a448 d2856e1 -- src`, sha256 47614f78) builds
`vuln-analysis:pr218-501a448-pretriage3` (sha256:4e05587083b4); entries
`nat3-cisa-gemma4-26b-a4b-pretriage3` and `-searxng-pretriage3`. The latter also runs search v2:
tavily_shim v2 (empty answers with unresponsive engines retried, HTTP 503 after 5 in a row, health
on `/usage`, `vexds nat3 search-health`, and `vexds nat3 run` stops before a sample when search is
failing) and SearXNG settings v2 (bing, mojeek, startpage, qwant on; live from this host only
brave, bing and google cse answer). Why: in the 11-24 pilot shim v1 passed on 57 of 58 searches
in ten minutes as HTTP 200 with 0 results. Smoke test (`-searxng-pretriage3`, run tag
pretriage3-smoke, scratch copies, 4 samples; image's fixes in the logs):

| sample | truth | expl. tool errors released -> v3 | pre-triage v3 | verdict released -> v3 |
|---|---|---|---|---|
| 63c664 redshift-connector (synthetic-direct) | affected | 9 -> 0 | found=True (released False) | Off -> affected |
| 333e1f terminal-controller (transitive) | affected | 9 -> 0 | report says terminal-controller-mcp, hint adds terminal-controller, found=True, 1 reverse dep, early exit skipped (report: fixed in 0.1.7 = installed) | CNP -> fixed (Off) |
| c1aaf0 banks (transitive, CNP) | CNP | 11 -> 0 | found=False | CNP -> affected |
| dd8f0c terminal-controller (transitive, VCNBCA) | VCNBCA | 14 -> 0 | found=True, affected, 1 reverse dep | affected -> affected |

Search: 39 searches, 0 empty, 0 retries (zero rate 0.00); 8 extracts. Two caveats from the smoke:
on 333e1f, Gemma's Phase 2 copied the report's "fixed in 0.1.7" back into the installation row,
so fix 6 removed the deterministic exit but not the wrong `fixed`; on the CNP sample c1aaf0 the
agent, now able to read `/srv/app`, found `banks==2.4.1` pinned in the app's `uv.lock` and
`requirements.lock` (L is removed from the environment, not from the lockfiles) and answered
affected. Details: `configs/nat/pretriage3/README.md`, nat3 README "Patched blueprint 3" and
"Search v2".

## Behaviour, not bugs

Counted by `vexds report nat-failures` on the same run (admitted samples): the CVE research found
neither a vulnerable version nor a function in 303/378 synthetic runs, and 19/134 "affected"
outputs contradict NAT's own exploitability verdict (NOT REACHABLE / NOT APPLICABLE). See
[[nat-failure-modes-report]].

## See also
- [[2026-11-16-nat3-gemma4-run]] - the earlier Gemma run (117 samples, 0 run failures)
- [[2026-11-19-nat3-cisa-pr218-and-run-command]] - the entry and `vexds nat3 run`
- [[2026-11-23-nat3-web-search-searxng-shim]] - the per-sample search cap
- [[nat-failure-modes-report]] - failure modes counted from the logs
