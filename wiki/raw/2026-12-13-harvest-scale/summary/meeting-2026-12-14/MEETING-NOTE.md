# Meeting note, 2026-12-14: fixed-version run, harvest scale test, CWE scope

Figures are in this folder (`fig1`-`fig4`); they are made by `make_figs.py` from the run data.

## 1. Fixed-version run + harmless input (PR #183, open)

**What we did and why.** The fixed-version run installs the fixed release (`fixed_version`) and runs the PoC. If the
effect still fires there, the sample is rejected: the seed's CVE or version facts are wrong.

**The bug.** The old rule counted "the PoC caused no effect" as a pass. But when the app *crashes* on the fixed
release (an API change), the PoC also causes no effect, so a broken app passed as "clean". The run did not test
the fix; it tested a crash.

**The fix.** The fixed run now also runs the **harmless input** on the fixed release:
- the harmless input fails → "app fails on the fixed version" → reject;
- no fixed-version reading for any reason → reject;
- the harvester writes no seed when there is no fix to install (no PyPI release, no fix commit).

**Result, on the 39 admitted parent programs of the paper build** (`vexds recheck fixed`, real containers, 12-13). See Fig. 1.

| Verdict | Programs | Which |
|---|---|---|
| pass | 32 | includes templated_dictionary (now from fix commit bcd90f0) |
| **caught by the harmless input** | 4 | linuxfabrik-lib 5.0.0 direct + transitive (TypeError), monai 1.5.1 direct + transitive (HTTP 500) |
| reject: no fixed version | 3 | terminal-controller direct + transitive, snorkel |

- All 4 caught programs said "PoC: no effect" (old rule: **clean**).
- monai was a hidden false pass: the paper's fixed run said "clean".
- At the next build these seeds drop **92 of the paper build's 415 samples** (323 left).
- **Same thing in today's run:** datasets CVE-2026-66007 (transitive) was rejected because the effect also fires on
  the fixed release 5.0.1.

**For Mohannad: where to drop a seed, at the harvester or at the fixed run?**

| Drop at the harvester (early) | Drop at the fixed run (late) |
|---|---|
| Cheap: no SYNTH, no Docker builds of apps | Costs a full SYNTH + V per seed before the drop |
| Already drops "no fix to install" | Catches anything: API change, effect still fires, crash |
| Could also run the harvester's verified recipe + harmless input on `fixed_version` in its Docker sandbox, to see a semantics change early (not built yet) | Needs nothing new |

Proposal: keep the fixed run as the gate (it is the sound check). Add the recipe-on-fixed check in the harvester
only if the full run shows many late drops. **For now we do a full run and analyse it.**

**Question asked: `fixed_version` vs `upstream_fix`**
- `fixed_version` is the release the **fixed run installs** (for example 5.0.1). It may be empty; then
  `fixed_commit` is installed instead, and without either, no seed is written.
- `upstream_fix` is **where the vulnerable functions were read from**: the release or commit whose diff names
  them (for example "commit bcd90f0daf"), or "none" when there is no upstream fix. It is documentation for
  `sink.vulnerable_functions`. The fixed run never reads it.
- They can differ. A known fix may have no PyPI release (templated_dictionary: `upstream_fix` is a commit,
  installed through `fixed_commit`). A fix can also exist only as a release whose API changed (linuxfabrik).
  (`src/vexds/spec/v2.py:143-154`)

## 2. Harvester scale test (time and cost)

**Setup.**
- **Command:** the full harvester (`--format v2 --judge --recipe --transitive`), on PR #183's code.
- **LLM:** Opus 4.6 on Foundry.
- **Caches:** cold.
- **CVE list:** OSV PyPI advisories, CVE year 2025 or later, one CVE per package, a fixed random order.
- **Accepted:** eligible, with a valid seed.

| Accepted | CVEs harvested | Harvest time | LLM cost |
|---|---|---|---|
| 22  | 40  | 55 min | $1.52 |
| 55  | 100 | 2.5 h  | $3.64 |
| 103 | 190 | 5.4 h  | $7.41 |

- **Per accepted CVE:** about 3.1 min and $0.07.
- **Acceptance rate:** a steady 54% (Fig. 2).
- **Where the time goes** (measured on the first 20): LLM 20%; Docker about 65% (building each library's image), an estimate.
- **Errors:** 0 LLM errors (no rate limiting on the shared key), 0 GitHub refusals once a token was set.
- **Outcomes of the 190** (Fig. 3):
  - 103 accepted.
  - 84 rejected: the c.api pick had low confidence, or was a generic low-level call (`pickle.loads`, `aiohttp`).
  - 3 other: 1 incomplete, 1 crash, 1 "no fix".
- **Of the 103 accepted, 20 can never pass V** (XSS 12, SQLi 6, XML 1, CWE-915 1): see section 4.
- **Harvested seeds are drafts:** the LLM-picked fields are marked "unverified" and the build refuses them.
  - For this test (option A) we built them **as harvested, unreviewed**, on copies.
  - V is the quality gate, and wrong picks show up as rejections.

## 3. Pipeline run (SYNTH, V, MUT, OBF): status at 12:35

**What is building.**
- The 103 accepted seeds minus the 20 with no witness, so **83 seeds, each direct + transitive**.
- They run in three builds, one after another.
- The builds use their own image name, outside the shared Docker lock.

**First build, 22 seeds:** 10 copies done.

| Seed (CWE) | Samples admitted | Why not |
|---|---|---|
| fpdf2 (918), direct / transitive | **12 / 11** | admitted after 4 / 2 SYNTH attempts, $0.28 / $0.15 |
| alerta-server (89) | 0 / 0 | SQLi: no witness (run before we dropped them) |
| crawlee (918) | 0 / 0 | library reach failed: the request did not come from crawlee's code (harvested reach function wrong) |
| dagster (22) | 0 / 0 | "no file written": the bug is a file **read**, but the harvester gave the "file write" witness |
| datasets (22) | 0 / 0 | direct: V_spec failed (app does not call the c.api); transitive: **effect also fires on fixed 5.0.1** |
| code-graph-rag (22) | crash | needs Python 3.12; the build uses 3.11 (issue #122) |

- **So far:** about $0.55 and 15-20 min per seed copy that fails all attempts.
- **Next:** 52 copies (the 50 step), then 82 copies (the 100 step).
- **Rate limit:** no LLM errors so far.

## 4. CWE scope: inconsistency in the paper

The paper names three CWE lists (Fig. 4; Overleaf copy of 12-09):
1. **Appendix, "Vulnerability class"** (p. 24): the harvester's class list = `cwe_categories.yaml`: 89, 79, 78,
   22, 94, 918, 90, 91 + 502, 915. **This is the latest list.**
2. **RQ2, criterion S1** (p. 37): what V can observe: 502, 78, 77, 94, 1336, 22, 23, 35, 918.
3. **Implementation, sanitizer set** (p. 9): 502, 89, 22, 78, 77.

| Compared with the class list | CWEs |
|---|---|
| In both (V can check) | 22, 78, 94, 502, 918 |
| On the list, **V has no witness** | 79 XSS, 89 SQLi, 90 LDAP, 91 XML, 915 |
| Not on the list, **V can check** | 77 command inj., 1336 template inj., 23, 35 path traversal |

- **Consequence:** the harvester accepts 5 CWEs V can never admit (20 of our 103 accepted seeds), and it treats
  77, 1336, 23 and 35 as out of scope (about 38 usable CVEs in this pool).
- **Witness rule:** the harvester gives every non-SSRF CVE the "file write" witness, so path-traversal **reads**
  fail (dagster above).

**Should we implement witnesses for the missing classes?** (A subagent read the code; the effort figures are its judgement.)

| Rank | Class | Oracle idea | Effort | Soundness | Advice |
|---|---|---|---|---|---|
| 1 | SQLi (SQLite only) | hidden canary table on every SQLite connection; fires when a query reads it from the library's code | 1-3 days | high | do first |
| 2 | XML injection | the library's returned XML contains an injected marker element | 1-3 days | high | do second |
| 3 | XSS (structural) | the library's output contains an active script with a per-run marker | 1-3 days after XML | medium (app may escape later → label risk) | only scoped as "library outputs active markup" |
| 4 | LDAP | LDAP server in the container with a canary entry | a week+ | high, few CVEs | defer |
| 5 | CWE-915 | canary attribute on a protected object | 3+ days | low | out of scope |

Precedent: the file-read witness (PR #119) changed 23 files, about 675 lines.

## 5. Bugs and issues

**Already filed: issue #184** (harvester).
1. A PyPI name that belongs to another project is accepted (plane).
2. A broken download crashes the CVE instead of marking it incomplete.
3. No affected version gives an invalid seed.
4. NVD is fetched once, with no retry.
5. The recipe step's tokens are not recorded.

**New since #184** (not filed yet):
- **Scope:** the harvester's CWE list does not match what V can observe (section 4).
- **Witness rule:** a CWE-22 file read gets the "file write" witness (`harvest/facts.py:125`). The file-read
  witness exists but is never chosen.
- **Wrong reach function:** the harvested `library_reach_function` can be wrong (crawlee). This is a risk of
  building unreviewed seeds.
- **Python version:** a package that needs Python ≥3.12 crashes the build (open issue #122).
- **Usable CVEs dropped:** the harvester drops CVEs we could use, the 77 / 1336 / 23 / 35 ones.
