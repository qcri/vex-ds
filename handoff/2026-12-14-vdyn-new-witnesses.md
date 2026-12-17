---
topic: V_dyn witnesses for the CWEs it cannot observe today (SQLi, XML injection, XSS; LDAP and CWE-915 later or never)
status: open
owner:
created: 2026-12-14
branch:
---

## Goal

Jawed (2026-12-14 meeting): while the harvest-scale build runs, test implementing V_dyn witnesses for the classes
in the harvester's CWE list that V cannot observe. Today their CVEs can never be admitted: in the scale test, 20 of
103 accepted seeds (XSS 12, SQLi 6, XML 1, CWE-915 1) were dropped before the build for that reason.

Start with a test implementation (a prototype on its own branch), not a merge. Order agreed in the meeting note:
SQLi on SQLite first, then XML injection; XSS only in its scoped form; LDAP deferred; CWE-915 out of scope.

## Current state

Nothing implemented. A read-only code study (subagent of session 9522fd35, 2026-12-14) produced the design below.
Its file:line references were checked in the code at PR #183 @ f5244de0. The oracle designs and the effort
estimates are its judgement.

**How a witness is wired today.** Precedent: the file_read witness, PR #119, `git diff --stat 8ffd6dda^1 8ffd6dda`
(23 files, about +675 lines). A new witness touches:
- spec Literal: `spec/v2.py:400` and `spec/models.py:427`;
- `resources/probes.yaml`: the probe entry (check, params, effect, lines 55-112) and `witness_probes:` (374-377);
- a probe class (`verify/probes/fs.py:125`, `net.py:59`), registered in `registry.py:177 CHECKS`;
- `registry.effect_for` (305), which fills placeholders; `build/prompt.py:452` puts the effect text into the SYNTH prompt;
- the PoC-client guard: `poc_forbidden_ports` (325) or `read_canary_paths` (346), passed as `VEXDS_POC_DENY_PATHS`
  (dyn.py:1350, 1563, 1613);
- in-app evidence: the audit hook (dyn.py:756-860, `via_lib`) or the sink-call profiler (dyn.py:955-1011, which
  records arguments only, not return values);
- the harvester's witness rule: `harvest/facts.py:125-128` (today: CWE-918 gets ssrf_canary, everything else
  filesystem) and the provenance string at `emit_v2.py:203`;
- tests: a unit file, `tests/fixtures/golden_prompts/`, `test_poc_audit.py`, `test_vdyn_probes.py`; and a wiki decision page.
- `verify/gate.py` needs nothing: the fixed run, the harmless run, the poc_client check and the comment strip apply
  to any witness.
- The oracle runs inside the `--network none` container (gate.py:106, docker.py:731), so services on 127.0.0.1 work.
  Seeds can declare apt `system_deps` (docker.py:654).

**Per class (judgement):**

| Rank | Class | Oracle | Effort | Soundness |
|---|---|---|---|---|
| 1 | CWE-89, SQLite only | wrap `sqlite3.connect` with a factory subclass; each connection gets a TEMP table `vexds_canary` and `set_authorizer`; fire on SQLITE_READ of the canary with `via_lib` (the authorizer runs synchronously inside `execute`, so the stack check works). The `sqlite3.connect/handle` audit event hands over an uninitialized connection, so a wrapper is needed, not the audit hook (checked locally). | M | high |
| 2 | CWE-91 | capture the **return value** of `vulnerable_functions` in the sink profiler (`return` event), parse it with ElementTree, fire on an element or attribute named `vexds_injected` | M (most of it is the return-value capture, which XSS reuses) | high |
| 3 | CWE-79, structural | parse L's return value with an HTML5 parser; fire on `<script>`, an `on*` handler or a `javascript:` URL carrying a per-run nonce | M after #2 | medium: an app that escapes L's output later is not affected but would be labelled affected, unless V captures the real response (a proxy between the PoC and the app) |
| 4 | CWE-90 | an LDAP server in the container (slapd via system_deps, or ldaptor) with a canary entry; fire when a search returns it; bar the PoC from the port | L | high, few Python CVEs |
| 5 | CWE-915 | a canary attribute on a protected object | M-L | low (`__globals__` pollution bypasses `__setattr__`; mass-assignment harm is app-specific) |

Mutations: `mutation_profiles.yaml:102-109` already maps all five (91 `per_seed`). `xi_cwe.yaml` has only a
placeholder for CWE-89 and nothing for 79 or 91. V_stat: `verify/boundary.py:32` maps CWE-89 to sqli, with no entry
for 79, 90, 91 or 915.

## Next steps

1. Prototype the SQLite witness on its own branch (`<agent>/vdyn-sqli-witness`): probe, catalogue entry, effect
   text, PoC guard, harvester witness rule for CWE-89, unit tests. Fill `xi_cwe.yaml` CWE-89 (parameterised `execute`).
2. Test it end to end on the 6 CWE-89 seeds the scale test accepted (from `harvest-scale-2026-12-13/accepted-100.txt`;
   alerta-server-cve-2026-34400 is one, and its harvested c.api `alerta.read` is wrong, so review its seed first).
   Use the scale test's `prepare_seeds.py` approach for copies, and a branch-only image suffix if outside the lock.
3. Report admitted / rejected per seed to Jawed before going on to XML.
4. Then XML (return-value capture), then decide on XSS with Jawed.
5. Write the decision page in `wiki/decisions/` and update the paper's CWE scope (see the CWE-scope table below).

## Gotchas / do not repeat

- The harvester's class list (`resources/cwe_categories.yaml`) and the list of CWEs V can observe differ. The paper
  names both (appendix "Vulnerability class" vs RQ2 criterion S1). Table: `/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/CWE-SCOPE.md`.
- Today all five classes get the `filesystem` witness, so a seed could pass only if its exploit chain happens to
  write into `/tmp/vexds_watch`. That is not the CWE's own effect.
- After framework changes: `make test-slow` on fresh images (AGENTS.md). Docker through the shared lock, or outside it
  with Jawed's OK and a branch-only image suffix (as `0c4a5490`).

## Relevant wiki pages and files

- Meeting note: https://claude.ai/artifact/CHW2hpvcNrNQV2TjhUMNrT (section 4), and
  `/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/meeting-2026-12-14/MEETING-NOTE.md`
- `handoff/2026-11-10-file-read-witness.md` (if present) and PR #119: the precedent
- `handoff/2026-12-13-harvest-scale-100.md`: the scale test that found the gap
