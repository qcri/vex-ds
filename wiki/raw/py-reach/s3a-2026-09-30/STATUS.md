# VEX-DS issue #5 — status report: CVE / vulnerable library / application

**Date** 2026-09-30 · **Branch** `claude/real-app-discovery` (repo tree clean — nothing committed)
**Scope run** issue qcri/vex-ds-new#5 **steps 1–2 only**. Steps 3 and 4 were not started.

This is the one-file answer to "what do we have, what did we run, what is left".
Narrative and reasoning: `SUMMARY.md`. Per-case detail: `cases/case-0*.md`.

---

## 1. What "ran" means here — pipeline stages

| Stage | Issue #5 step | What it produces |
|---|---|---|
| **S1 select** | step 1 | the 4 criteria checked (CWE maps · app uses lib · fix evidence · reachable) |
| **S2 clone** | step 2 | clone at an exact ref; repo + commit + tree sha recorded |
| **S3a py-reach** | step 1, criterion 4 | live-process reachability verdict (REACHABLE / NOT REACHED / BLOCKED) |
| **S3b PoC write** | step 3 | LLM-written PoC against the app's entry point |
| **S3c PoC verify** | step 3 | fires on vulnerable version · does *not* fire on fixed · V_dyn confirms library fn ran |
| **S4 seed** | — | `seeds/*.yaml` written for `vexds build` |
| **S5 pipeline** | step 4 | mutations · obfuscations · verification through `vexds build` |

Legend: **done** · **partial** · **not started**

---

## 2. The five candidates — per-stage status

| # | Application | CVE | Vulnerable library (as pinned) | CWE -> category | S1 | S2 | S3a py-reach | S3b PoC write | S3c PoC verify | S4 seed | S5 pipeline |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 04 | kapicorp/kapitan | CVE-2022-24439 | gitpython==3.1.24 (range <=3.1.29) | CWE-94 -> taint_style | partial | done | not started | not started | not started | not started | not started |
| 05 | home-assistant/supervisor | CVE-2022-24439 | gitpython==3.1.29 | CWE-94 -> taint_style | partial | done | not started | not started | not started | not started | not started |
| 06 | nautobot/nautobot | CVE-2022-24439 | GitPython = "~3.1.29" | CWE-94 -> taint_style | partial | done | not started | not started | not started | not started | not started |
| 07 | bytedance/MegaTTS3 | CVE-2025-32434 | torch==2.3.0 (range <2.6.0) | CWE-502 -> deserialization | partial | done | not started | not started | not started | not started | not started |
| 01 | rohitg00/kubectl-mcp-server | CVE-2025-65719 | first-party pkg @ v1.1.1 (range <1.2.0) | CWE-94 -> taint_style | done | done | done (prior session) | not started | not started | not started | not started |

**S1 is "partial" and not "done" for cases 04-07 on purpose:** criteria 1, 2 and 3 are fully
met, but criterion 4 (py-reach) was met only by *static* evidence — `REACH-STATIC`, not a
live-process run. See section 5.

### Exact refs (step 2 output)

| # | Repo | Pre-bump ref (vulnerable state) | Fix-evidence commit |
|---|---|---|---|
| 04 | kapicorp/kapitan | 9921d31253f763a70097e985af0dee4b996a3069 (2023-01-14) | 079866284dda — Bump gitpython from 3.1.24 to 3.1.30 (#921) |
| 05 | home-assistant/supervisor | 83265c4dc5b111a7ee57580ea4d25342c0f25598 (2022-12-29) | 32d0d84c5375 — Bump gitpython from 3.1.29 to 3.1.30 (#4074) |
| 06 | nautobot/nautobot | 13aff79f9a74b635d6db30c781409cb9cd993e10 (2023-01-13) | a3dce17496b6 — Bump gitpython from 3.1.29 to 3.1.30 (#3082) |
| 07 | bytedance/MegaTTS3 | 8d4831e65a199ca8586fc01d5d3364496db90f0e (2025-08-21) | c38135aca500 — Bump torch from 2.3.0 to 2.6.0 |
| 01 | rohitg00/kubectl-mcp-server | 0c7fb95d0e5670cd5a2fa8499639503c6bfaa4ef (v1.1.1, 2025-05-06) | upstream release 1.2.0 |

### Sink, transport and witness (inputs step 3 will need)

| # | Sink (c.loc) | Taint source | PoC transport | V_dyn witness | Blocker |
|---|---|---|---|---|---|
| 04 | git.Repo.clone_from — dependency_manager/base.py:141 | item["source"] in the inventory YAML (base.py:51), unsanitised | file / argv (CLI) | filesystem | none |
| 05 | git.Repo.clone_from — store/git.py:100 | add-on store URL added via Supervisor API | http | filesystem | needs Docker socket + HA OS env |
| 06 | Repo.clone_from — utilities/git.py:65 | GitRepository.remote_url DB record set by a user | http | filesystem | Django + database |
| 07 | torch.load — tts/utils/commons/ckpt_utils.py:50 | the checkpoint file itself | file | filesystem | CVE-mechanism mismatch (section 4) |
| 01 | subprocess.run(cmd, shell=True) — minimal_wrapper.py:138 | tools/call query starting "kubectl " | MCP over stdio — unsupported | filesystem | PocSpec.transport has no MCP value |

---

## 3. What has been done

- **Discovery built and run.** 24 CVEs swept in two rounds; 78 unique (app, CVE) pairs
  passed criteria 1-3. Scanners: `bin/bumpscan.py`, `bin/find_bumps.sh`.
- **CVE metadata verified** against the GitHub Advisory Database for every candidate
  (`bin/verify_cve.sh`, output `raw/cve_verified.tsv`) — not taken from memory. Three
  starting assumptions were wrong and were corrected: Werkzeug CVE-2024-34069 is CWE-352
  (dropped), gradio CVE-2024-1561 is CWE-29, CVE-2024-46946 belongs to `langchain-experimental`.
- **44 applications cloned** at their exact pre-bump refs and screened locally for
  (a) the manifest pin and (b) the CVE'd sink outside tests (`bin/clone_at.sh`, `bin/screen.sh`).
- **5 candidates selected**, each with provenance recorded (`cases/*.provenance.txt`).
- **Negative evidence written up** — the screened-out cohorts, with the reason each failed
  (`cases/case-03`, `case-08`).

## 4. What has NOT been done

| Not done | Why | Consequence |
|---|---|---|
| py-reach on cases 04-07 | pyreach not installed host-side; needs a per-app memory image from the 11-stage QEMU procedure (py-reach/harness/make_lab.sh). Lab container memsbom-vm2 is up. | criterion 4 is static-only; this is the main gap |
| Step 3 — PoC written by an LLM | out of the requested scope (stop at step 3, i.e. before running it) | no affected sample exists yet |
| Step 3 — PoC run-verification | same | no app is admitted yet; the 5 are candidates, not samples |
| Token/cost recording for step 3 | step 3 not run | n/a |
| Seed YAML written | step 3 not run | case 04 has a skeleton only, inside cases/case-04-*.md |
| Step 4 — mutations / obfuscations / verification | out of scope | n/a |
| vexds build executed | never invoked in this session | pipeline compatibility of an app:-mode real-app seed is still untested |
| Seed schema v2 (consumer: provided, app.source/commit/lockfile/library_pin, reach_via) | not implemented | the issue proposes it; cases 04-06 are exactly what it needs |
| bin/sinkfirst.py smoke-tested | written, never executed | treat as a sketch, not a working tool |
| Lockfiles generated for cases 04-07 | AppSpec.lockfile requires a fully pinned closure from a real resolver | needed before vexds build |

## 5. The one criterion not honestly satisfied

Criterion 4 asks for **py-reach**. It was **not run**. What is recorded instead is
`REACH-STATIC`: manifest pin + import + sink call site + a hand-traced caller chain to an
attacker-controlled source.

That is strictly weaker, and this project already has evidence it can be wrong: in
`wiki/sources/2026-09-28-real-app-triage.md`, VEX-Bench cases 1, 2 and 6 all had the static
reading and the live-process answer disagree, and case 3 had the library reachable but the
vulnerable function not used. Do not write `REACH-STATIC` up as reachability.

## 6. Next actions, in order

1. Install py-reach and run it on case 04 (kapicorp/kapitan) — cheapest app to stand up
   (a CLI), and the best candidate. Target `git.Repo.clone_from`.
2. If REACHABLE, do step 3 for case 04: LLM-written PoC with payload
   `ext::sh -c touch% /tmp/vexds_pwned`; accept only if it fires on `gitpython==3.1.24`,
   does not fire on `3.1.30`, and V_dyn reports `library_function_reached=clone_from`.
   Record tokens and cost.
3. Generate the lockfile for case 04 with a real resolver; commit it as `AppSpec.lockfile`.
4. Then cases 05 and 06 — same CVE, same sink, two different taint sources, so one exploit
   buys three real apps for the paper.
5. Resolve the case 07 caveat (re-anchor to the general unsafe-deserialization claim, or
   swap in an app that passes `weights_only=True`) before using it.
6. Resolve the MCP-stdio transport gap for case 01, since it is the one already tracked in
   `handoff/2026-09-28-kubectl-real-app.md` and blocks the pre-existing candidate too.
7. Only once at least one case clears step 3 should schema v2 be written into
   `src/vexds/spec/models.py` and `src/vexds/build/`.

## 7. Where everything lives

    SUMMARY.md   narrative report: method, the reachability finding, full case list
    STATUS.md    this file — stage-by-stage status
    cases/       case-01..08*.md (per-case detail), selected.tsv (machine-readable),
                 *.provenance.txt (repo/commit/tree-sha per clone)
    bin/         the scanners (bumpscan.py, screen.sh, clone_at.sh, verify_cve.sh, sinkfirst.py)
    raw/         apps.tsv / apps2.tsv (all pairs found), cve_verified.tsv (GHSA cross-check)
    clones/      44 applications checked out at their exact refs (2.9 GB, not in the repo)
