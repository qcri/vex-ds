# Real-world application discovery for VEX-DS — issue #5, steps 1–2

**Branch** `claude/real-app-discovery`  ·  **Date** 2026-09-30  ·  **Scope** issue
qcri/vex-ds-new#5, **steps 1 and 2 only** (select applications; clone at an exact ref
and record repo + commit). Step 3 (LLM-written PoC + run-verification) and step 4
(mutations/obfuscations) were **not** started, per the request to stop at step 3.

Everything here lives in this scratchpad. Nothing was written into the repo.

## Result

| Asked | Delivered |
|---|---|
| 10 real-world apps | **5 usable `affected` candidates** (4 clean, 1 caveated) |
| fallback 5 | met |
| minimum 3 | met — 3 of the 5 are independent of each other *and* of the existing kubectl case |

Plus **6 screened-out cases** kept as evidence, of which 5 are genuine
`not_affected` / `vulnerable_code_not_in_execute_path` material.

## The five candidates

| # | Application | ★ | CVE | CWE → category | Pin (vulnerable) | Sink | Reach |
|---|---|---:|---|---|---|---|---|
| 04 | `kapicorp/kapitan` | 1928 | CVE-2022-24439 | CWE-94 → taint_style | `gitpython==3.1.24` | `Repo.clone_from(source, …)` | STATIC ✔ |
| 05 | `home-assistant/supervisor` | 2229 | CVE-2022-24439 | CWE-94 → taint_style | `gitpython==3.1.29` | `git.Repo.clone_from(self.url, …)` | STATIC ✔ |
| 06 | `nautobot/nautobot` | 1616 | CVE-2022-24439 | CWE-94 → taint_style | `GitPython = "~3.1.29"` | `Repo.clone_from(url, …)` | STATIC ✔ |
| 07 | `bytedance/MegaTTS3` | 6097 | CVE-2025-32434 | CWE-502 → deserialization | `torch==2.3.0` | `torch.load(tmp_path, …)` | STATIC ✔ (caveat) |
| 01 | `rohitg00/kubectl-mcp-server` | 961 | CVE-2025-65719 | CWE-94 → taint_style | first-party @ v1.1.1 | `subprocess.run(cmd, shell=True)` | py-reach ✔ (prior run) |

Case 04 is the one to build first: CLI entry point, exact `==` pin, `filesystem` witness,
and **no MCP-stdio transport blocker** — the thing that has held case 01 up.

## The finding that shaped the search

**A dependency bump proves a version was vulnerable. It does not prove the app was
exploitable.** Criterion 3 (fix evidence) is abundant and cheap; criterion 4
(reachability) is what actually selects, and it rejects the large majority.

Concretely — four real applications (PostHog 40k★, GeoNode, Nautobot, geetest-crack) bumped
Pillow onto the CVE-2023-50447 patched version. **None of them calls `ImageMath` at all.**
Had the apps been picked on bump evidence alone, the paper would have gained four
"real-world applications" that cannot carry an `affected` label.

The corollary drove the method: **the good candidates are the ones where the vulnerable
function is the reason the library is a dependency at all.** kapitan/supervisor/nautobot
depend on GitPython *in order to* clone a user-supplied URL, which is precisely CVE-2022-24439.

## Method

Two scanners, both in `bin/`:

1. `bumpscan.py` — bump-first. GitHub commit search for `"bump <lib> from" "to <fixed>"`,
   parse `from X to Y` out of the message, keep the hit only when **X is inside the
   advisory's vulnerable range and Y is not**. The bump commit is the fix evidence; its
   **first parent** is the exact ref at which the app still carries the vulnerable version.
2. `screen.sh` + `clone_at.sh` — clone each hit at that parent and grep locally for
   (a) the manifest pin and (b) the CVE'd sink outside tests.

`sinkfirst.py` (the inverse scan — find apps calling the sink, then check their pins) is
written but **never executed**, so treat it as a sketch, not a working tool: the five
candidates were reached without it. It is the natural next lever if more are wanted, and
it should be smoke-tested before being trusted.

CVE metadata for every candidate was checked against the **GitHub Advisory Database**
(`verify_cve.sh`), not taken from memory. Three of my starting assumptions were wrong and
were corrected: Werkzeug CVE-2024-34069 is CWE-352 (dropped), gradio CVE-2024-1561 is
CWE-29, and CVE-2024-46946 belongs to `langchain-experimental`, not `-community`.

## Coverage

**24 CVEs swept across two rounds** (16 + 8). **85 app/CVE pairs** passed criteria 1–3
(57 in round 1, 28 in round 2). Every pair with a plausible sink was cloned at its pre-bump
ref and screened locally. **Round 2 added no new candidates** — its purpose was to test the
hypothesis that CVEs whose sink *is* the library's purpose would yield more, and it did not:
cookiecutter, joblib and PyYAML all failed criterion 4 for instructive reasons recorded in
`cases/case-08-screened-out.md`.

Raw output in `raw/` (`apps.tsv`, `apps2.tsv`, `cve_verified.tsv`), clones in `clones/`,
per-case write-ups in `cases/`.

## The one criterion I could not fully satisfy

**Criterion 4 asks for py-reach, and py-reach was not run.** The lab container
(`memsbom-vm2`) is up, but `pyreach` is not installed host-side and the tool needs a
**memory image of the live process** produced by an 11-stage QEMU procedure
(`harness/make_lab.sh`) — per application. That is a substantial run in its own right and
is not something step 1–2 discovery can stand in for.

What is recorded instead is marked **`REACH-STATIC`**: manifest pin + import + sink call
site + a hand-traced caller chain to an attacker-controlled source. That is strictly weaker
than py-reach and must not be written up as if it were the same thing — VEX-Bench cases 1,
2 and 6 in `wiki/sources/2026-09-28-real-app-triage.md` are all cases where a static
reading and the live-process answer disagreed.

**Running py-reach on cases 04–07 is the first thing to do before any of this is used.**

## Suggested next steps

1. Run py-reach on case 04 (kapitan) — the cheapest to stand up, and the best candidate.
2. Then step 3 for case 04: LLM-written PoC, `ext::sh -c touch% /tmp/vexds_pwned`,
   accepted only if it fires on `gitpython==3.1.24` and not on `3.1.30`.
3. Cases 05 and 06 give the same CVE and sink in two other apps with two other taint
   sources — a cheap way to get three real apps out of one exploit.
4. If more than five are needed, run `sinkfirst.py`; the bump-first channel is largely
   exhausted for the CWEs the verifier supports.

## Files

    bin/        the scanners and helpers (reusable; nothing repo-specific)
    cases/      one markdown report per case, plus a .provenance.txt per clone
    clones/     each app checked out at its pre-bump ref
    raw/        scanner output and the verified CVE table
