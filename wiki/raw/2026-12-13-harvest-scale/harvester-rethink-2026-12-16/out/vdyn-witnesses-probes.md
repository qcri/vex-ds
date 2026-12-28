# V_dyn: new witnesses, and the "recorded-only" probes

Agent 3b of the harvester rethink, 2026-12-16. Read-only. Code is `origin/main` 9856d8b5 unless a line is marked
`f5244de0:` (PR #183, the commit the harvest-scale test ran at). The handoff's own line numbers are at f5244de0. On
main some of them are a few lines earlier, and both are given where they differ. "Unverified" marks an inference.

---

## A. The planned witnesses

Source: `handoff/2026-12-14-vdyn-new-witnesses.md` (untracked, status `open`, no owner, no branch). It comes from
Jawed's 2026-12-14 meeting (`meeting-2026-12-14/MEETING-NOTE.md` §4) and a read-only code study. **Nothing is
implemented.** The oracle designs and effort estimates are that study's judgement and have not been tested.

### A1. What exists today

| Witness value (`v_dyn.witness`) | Probe (`witness_probes:`, probes.yaml:371-374) | Check class | What fires | CWEs it fits (code + CWE-SCOPE.md) | What the harvester writes |
|---|---|---|---|---|---|
| `filesystem` (default) | `fs_region` | `dir_new_file`, `probes/fs.py` (`DirNewFileProbe`) | a new file in `/tmp/vexds_watch` (probes.yaml:56-76) | CWE-22/23/35 (write), 77, 78, 94, 1336, 502. Code and command execution only show up here when the payload writes a file | every CWE except 918 |
| `ssrf_canary` | `ssrf_canary_hit` | `canary_http_hit`, `probes/net.py` | a request to `127.0.0.1:9301` inside the `--network none` container (probes.yaml:78-96) | CWE-918 | CWE-918 |
| `file_read` | `file_read_canary` | `file_read`, `probes/fs.py` (`FileReadCanaryProbe`) | an `open` for reading of `/tmp/vexds_read/secret.txt` with a frame of the seed library on the stack (`via_lib`) (probes.yaml:97-120) | CWE-22 read, URI-scheme reads (pyjwt, which is CWE-918). Set by hand (decision `2026-11-10-file-read-witness.md` §1) | **never** |

- Spec Literal: `origin/main:src/vexds/spec/v2.py:387` (`f5244de0:` line 400) and `spec/models.py:396`. Both are
  `Literal["filesystem", "ssrf_canary", "file_read"] = "filesystem"`.
- Harvester rule: `origin/main:src/vexds/harvest/facts.py:119-123` (`f5244de0:` 125-128) is
  `return "ssrf_canary" if "CWE-918" in self.cwe else "filesystem"`. The provenance string
  `"CWE-918 -> ssrf_canary, else filesystem"` is at `emit_v2.py:196` (f5244de0: 203).
- Committed `file_read` seeds: only pyjwt direct and transitive (`datasets/paper10*/.../pyjwt-cve-2026-48522*/verification.yaml`).
- No witness exists for CWE-79, 89, 90, 91 or 915 (CWE-SCOPE.md, "Code: V witness that fits" = none). In the scale
  test, 20 of 103 accepted seeds were dropped before the build for that reason: XSS 12, SQLi 6, XML 1, CWE-915 1.

### A2. Planned witnesses, in the agreed order

The order comes from the meeting: SQLi on SQLite first, then XML, then XSS (scoped form only), LDAP deferred,
CWE-915 out of scope. Start with a prototype on its own branch, not a merge.

| # | Class | Oracle (proposed) | Effort | Soundness | Notes |
|---|---|---|---|---|---|
| 1 | **CWE-89, SQLite only** | Wrap `sqlite3.connect` with a factory subclass. Each connection gets a TEMP table `vexds_canary` and a `set_authorizer`, which fires on SQLITE_READ of the canary from a `via_lib` stack. The authorizer runs synchronously inside `execute`, so the stack check works. The `sqlite3.connect/handle` audit event hands over an uninitialised connection, which is why a wrapper is needed and not an audit hook. | M | high | Fill `xi_cwe.yaml` CWE-89 (parameterised `execute`). `boundary.py:31` already maps CWE-89 to `sqli`. |
| 2 | **CWE-91 XML injection** | Capture the **return value** of `vulnerable_functions` in the sink profiler (a `return` event; today the profiler records arguments only, dyn.py:955-1011). Parse it with ElementTree. Fire on an element or attribute named `vexds_injected`. | M, mostly the return-value capture, which XSS reuses | high | `mutation_profiles.yaml` has CWE-91 as `per_seed`. No `xi_cwe`, no V_stat category. |
| 3 | **CWE-79, structural (scoped)** | Parse L's return value with an HTML5 parser. Fire on a `<script>`, an `on*` handler or a `javascript:` URL that carries a per-run nonce. | M after #2 | medium | An app that escapes L's output later is not affected but would be labelled affected, unless V captures the real response (a proxy between the PoC and the app). |
| 4 | CWE-90 LDAP (deferred) | An LDAP server in the container (slapd via `system_deps`, or ldaptor) with a canary entry. Fire when a search returns it. Bar the PoC from the port. | L | high | Few Python CVEs: 5 in the pool, 1 harvested, 0 accepted. |
| 5 | CWE-915 (out of scope) | A canary attribute on a protected object. | M-L | low | `__globals__` pollution bypasses `__setattr__`, and the harm of mass assignment depends on the app. |

Next steps in the handoff:
1. Prototype SQLite on `<agent>/vdyn-sqli-witness`.
2. Test it end to end on the 6 accepted CWE-89 seeds, reviewing alerta's seed first (its `alerta.read` is wrong).
3. Report admitted/rejected to Jawed.
4. Then XML, then decide on XSS.
5. Write a decision page and update the paper's CWE scope.

### A3. How a witness is wired (files it touches)

The precedent is PR #119 (file_read), `git diff --stat 8ffd6dda^1 8ffd6dda`: 23 files, about +675 lines. Lines below
are origin/main unless marked.

1. **Spec Literal:** `spec/v2.py:387`, `spec/models.py:396`. A unit test asserts that `witness_probes` covers every
   Literal value (`wiki/suggestions/vdyn-probes.md:251-253`).
2. **Catalogue:** `resources/probes.yaml`. The probe entry (`family: witness`, `observes`, `check`, `params`, and
   `effect:`, the one prompt line that names the target and never the check, decision 8 of `2026-09-30-synth-targets`),
   plus a row in `witness_probes:` (371-374).
3. **Probe class:** `verify/probes/fs.py` or `net.py` (or a new module), registered in `registry.py:177` `CHECKS`.
4. **Effect text:** `registry.effect_for` (305-322) fills the placeholders and needs a new key for each new
   parameter. `build/prompt.py:452` puts the line into the SYNTH prompt ("THE EFFECT YOU MUST CAUSE: ...").
5. **PoC guard:** `registry.poc_forbidden_ports` (325) or `read_canary_paths` (346), passed as
   `VEXDS_POC_DENY_PATHS` (f5244de0 dyn.py:1350, 1563, 1613). A new witness needs its own "the PoC may not touch the
   canary" rule. For SQLite, the PoC must not open the DB or query the canary table itself. For XML and XSS nothing
   is needed, because the check reads a value inside the app.
6. **In-app evidence:** the coverage runner's audit hook (f5244de0 dyn.py:756-860, `via_lib`) or the sink-call
   profiler (dyn.py:955-1011). XML and XSS need the profiler extended to capture return values.
7. **Harvester rule:** `harvest/facts.py:119-123` and the provenance string at `emit_v2.py:196`.
8. **Tests:** a unit file, `tests/fixtures/golden_prompts/` (the effect line changes the prompt), `test_poc_audit.py`,
   `test_vdyn_probes.py`.
9. **Wiki decision page.**

Nothing changes in `verify/gate.py`. The fixed run, the harmless run (`benign_no_effect` and `fixed_no_effect` read
the witness's own reading in those runs, file-read decision §6), the `poc_client` check and the comment strip all
apply to any witness. The oracle runs inside the `--network none` container, so services on 127.0.0.1 work. Seeds
can declare apt `system_deps` (docker.py:654).

### A4. What the new harvester design changes for them

Today's rule picks the witness from the CWE number. It cannot reach the new witnesses without becoming
"CWE-89 -> sqli", and the scale test shows that the CWE number is a bad proxy for the effect:

- **Within one CWE the effect differs.** The ground truth on 16 seeds (`seed-sink-investigation-2026-12-16/out/gA.md:91`)
  found that the 8 gA CVEs, all CWE-22, 94 or similar, need READ 4, WRITE 3 and EXEC 1. Yet all of them got
  `filesystem` (write). That is the "7 wrong witness" in the brief.
- **The CWE tag points to a witness that cannot fire.** fonttools CVE-2025-66034 is tagged CWE-91, but its advisory
  says "arbitrary file write ... in fontTools.varLib main()" (`build20-skipped-no-oracle/fonttools-cve-2025-66034/seed.yaml`).
  An effect-based pick gives `filesystem`, which can fire. A CWE-91 rule would give the XML witness, which cannot.
- **The witness has preconditions the CWE does not carry.** rucio CVE-2026-29090 is CWE-89, but the sink is
  `FilterEngine.create_postgres_query`, run through psycopg3 against PostgreSQL. An SQLite-only witness does not fit
  it (unverified whether rucio could run against SQLite).

**Proposed rule (my proposal, not decided).** The harvester fills the **Effect** role from the **Sink** role
(`sink.harmful_calls`, the dangerous call) and the fix diff or advisory, and the CWE serves only as a prior or tie-break:

| Sink and effect evidence | Witness |
|---|---|
| file write: `open(..,'w')`, `shutil.*`, `tarfile/zipfile.extract*`, `Path.write_*` | `filesystem` |
| file read: `open(..,'r')`, a template loader's `get_source`, `urlopen('file://')` | `file_read` |
| outbound request: `urlopen`, `requests.*`, `httpx.*`, `socket.connect` | `ssrf_canary` |
| exec, eval, process, unpickle, unsafe template render | `filesystem` (the payload writes a file). Later an exec nonce (vdyn-probes.md:286-289). |
| `sqlite3.Cursor/Connection.execute*`, or SQLAlchemy on a `sqlite://` URL | **`sqli_sqlite`** (new) |
| psycopg, pymysql, other drivers | none: refuse, or a human picks |
| root cause returns XML text built from input (ElementTree or lxml serialisation, string-built XML) | **`xml_inject`** (new) |
| root cause returns HTML (template output, `Markup`, string-built HTML) | **`xss_structural`** (new, scoped) |
| `ldap3.Connection.search`, `python-ldap search_s` | `ldap_canary` (deferred) |
| `setattr`, `__dict__.update` (CWE-915) | none: refuse |

Consequences for the new witnesses:

1. **XML and XSS depend on the Root cause role.** Their oracle captures the return value of `vulnerable_functions`,
   and that field is empty in every harvested seed (brief). They cannot work on a harvested seed until the harvester
   writes `vulnerable_functions`, for example from `vexds seed vulnerable-functions` (#146), which today only prints
   it. SQLite does not have this dependency: its trigger is `via_lib` on the stack, like `file_read`.
2. **No default.** When no row of the table matches, the witness should stay unset (`[needs human]`) and the seed
   should not be buildable. Today the seed silently defaults to `filesystem`, which caused the 7 wrong witnesses and
   would quietly accept CWE-79/89 seeds as "filesystem" again.
3. **The witness declares its precondition** (SQLite driver, return value captured), and the harvester checks it
   against the sink it found. The precondition could live in `probes.yaml` beside `effect:`, for example a
   `requires:` field. That is my proposal.
4. **The CWE scope table changes from per-CWE to per-effect.** The paper's "V can observe" list (RQ2 S1) would then
   say "CWE-89 when the sink is SQLite", not "CWE-89".

---

## B. The "only recorded" probes

### B1. Where the claim comes from

The claim is in **session `5cae57b7` (2026-12-16, 10:58-10:59)**, not in a committed page. Jawed had looked at that
session's harmless-run explainer (artifact `https://claude.ai/artifact/Jii6K6Hv6MuaJuSDiKAofg`) and asked (10:58):
"i see a lot of rec ... why are they only on rec it could be just a bad desgine from me". The answer (10:59):

- Most `rec` cells are right, or do not apply: the table showed "rec" where it should have shown "—".
- Two or three are worth making decisive:
  1. `benign_no_effect`, decisive everywhere: "It's recorded only because of decision 18 ('recorded-only first').
     That was meant as a trial period, and it never got revisited." It reported 0 of 415 admitted programs failing.
  2. `benign_sink_args`, decisive on synthesized parents only. It reported 29 of 29 synthesized parents passing and
     3 real-world parents failing (cirrocumulus, legalassistant, featurebyte).
  3. Optionally `benign_answer`, deciding on the HTTP status only, for OBF variants and VCCA mutants.
- It asked "Which of 1–3 do you want?". The transcript ends after a follow-up about the fixed run, with no decision.

Committed pages that touch the same point:
- `wiki/decisions/2026-09-30-synth-targets.md` §18 (334-376), the origin of "recorded-only first". §22 (594-617)
  repeats "recorded only, as before" with no new reason.
- `wiki/decisions/2026-09-29-vdyn-rework.md` §3 (49-61): audit probes are "supporting for now, to be revisited after
  they have produced data". They were never revisited.
- `handoff/2026-11-22-paper-impl-details.md:85`, which only notes "`benign_no_effect` is RECORDED only, not a gate".
- `wiki/suggestions/vdyn-probes.md:91-95` (§C), the original reason "a correct mutant can still fire them". It is
  about supporting audit probes, not benign probes.
- A comment in `build/run.py:324-325`: "Inert while `benign_no_effect` is recorded only (registry.BENIGN_ROLES)".

`handoff/2026-11-03-poc-context.md` has nothing on probe roles: its only "recorded" is about Semgrep in transitive
mode, line 41.

I re-counted the readings in the paper build (`rebuild-2026-11-25/all-repack-35c01bab/vexds.db`, read-only; 415
admitted = 103 affected + 312 not_affected, plus 5 `under_investigation`):

| Probe | Count |
|---|---|
| `benign_no_effect` | triggered (pass) on all 418 stored readings: 102 affected, 316 not_affected |
| `benign_sink_args` | false on 5 admitted affected programs (parents and variants), true on 97 |
| `vulnerable_function_reached` | never stored for an affected program |

So the session's numbers hold. `vulnerable_function_reached` is missing for affected programs because it is never
taken on an affected run.

### B2. Every V_dyn probe and its role

The roles come from `registry._select` (224-277) for the attack (PoC) run, `BENIGN_ROLES` (123-133),
`JUSTIFICATION_BENIGN_ROLES` (142-159), `JUSTIFICATION_ONLY` (136) and `vcca_reach_role` (373-384) for the harmless
run, and `FIXED_ROLES` (165) for the fixed run.

How a role is read (vdyn-flow §4):
- An **affected** verdict reads only `decides_both` and `decides_affected`.
- A **not_affected** verdict reads only `decides_both` and `decides_not_affected`.
- `recorded` never decides.

So a probe whose role points the other way is also only recorded on that program.

In the Flag column, **FLAG** means recorded only with no documented reason, or with a reason that no longer holds.

| Probe (family) | Run | Parent (affected) | Mutants (not_affected) and OBF variants | Documented reason | Still holds? | Flag |
|---|---|---|---|---|---|---|
| `fs_region` / `ssrf_canary_hit` / `file_read_canary` (witness) | attack | `decides_both` | `decides_both` (must be measured and not fire) | vdyn-flow §4; probe-taxonomy §1 | yes | — |
| `library_reach` (attribution) | attack | `decides_affected`; `recorded` for seeds under `exceptions: library_reach:` (utcp-cli-T only) | effectively not read: a mutant is expected to break the library path | registry.py:242-249; vdyn-flow §4 (181-184); exception reason probes.yaml:396-399 ("no reach file and function have been chosen yet (see #34)") | Mostly. The utcp-cli-T exception is a placeholder that says itself it waits for a reach function. In harvested seeds, reach = the entry point (harvester.md N13, 25/25 `reach_is_sink`), so it attributes to the entry point, not to the root cause. | utcp-cli-T exception: review |
| `runnable` (liveness) | attack | `decides_not_affected`, not read for affected | `decides_not_affected` | "a CLI exploit that crashes the interpreter after firing is still a successful exploit" (vdyn-flow §4:181) | yes; it still drives blame (`run.py:310`) | — |
| `poc_delivered` (liveness) | attack | `decides_not_affected`, not read | `decides_not_affected` | "the effect proves delivery" (registry.py:251-254, PR #33 review) | yes | — |
| `poc_client` (attribution) | attack | `decides_affected` | not read | "a not_affected verdict judges the app, not the script" (synth-targets §16, 298-299) | yes | — |
| `app_audit` (diagnostic) | attack | `recorded` | `recorded` | a correct VCCA mutant still calls subprocess (vdyn-rework §3:58-61; synth-targets §17:315-318); "for now, to be revisited after data exists" | For mutants, yes. For the **parent** the reason does not apply: it is about mutants. The promised revisit never happened. Any audited event fires it (generic.py:233-236; 94 of 103 affected programs), so it is too broad to decide as it stands. An effect-specific variant (a `subprocess` spawn `via_lib` for CWE-78) could. | FLAG, weak (parent only) |
| `feature_off_reached` (justification) | attack | `recorded` (unmeasured: no raise) | `decides_not_affected` for VCNIEP, CNP and VCNP; `recorded` for VCCA and IMAE | feature-off decision 2026-10-21; registry.py:261-265 | yes; it does not apply elsewhere | — |
| `library_not_reached` (justification) | attack | not taken | `decides_not_affected` for VCNIEP and CNP when the seed has a `library_reach_file` and no exception, else `recorded` | #109; FREEZE-DECISIONS (2026-11, option A, "decisive only when the seed names a reach file") | yes | — |
| `poc_sink_args` (justification) | attack | not taken | `recorded`, on VCCA only | raw data that `sink_args_constant` compares (probes.yaml:179-186) | yes: it is an input, not a check | — |
| `benign_no_effect` (control) | harmless | **`recorded`** | **`recorded`** | synth-targets §18: "recorded-only first", a trial. A further reason: an unmeasured reading would reject fixtures without `--benign` (§18:356-360). | **No.** `v_dyn_baselined` already lets unmeasured harmless readings abstain (dyn.py:2337-2350), so flipping it no longer rejects a fixture without `--benign`. `blame()` already treats a failure as the PoC's fault (run.py:321-328). 0 of 415 admitted programs fail it. | **FLAG** (strongest) |
| `benign_handled` (liveness) | harmless | `decides_affected` | `decides_not_affected`; `recorded` for VCNIEP, CNP and VCNP, where `feature_off_handled` decides | §22 (#42); feature-off decision (designed 500s) | yes | — |
| `benign_answer` (liveness) | harmless | `recorded` (stores the answer) | `recorded`, compared with the parent's | "a dead guard or dead function rightly answers differently; decisive for IMAE later" (probes.yaml:254-255; §22:610-612) | Only for feature-off mutants. It does not explain OBF variants or VCCA, which should keep the parent's answer. IMAE is "out" (paper-impl-details:92), so "later" has no owner. The full text cannot decide (random values, per 5cae57b7), but the HTTP status could. | **FLAG** (partial: VCCA and OBF) |
| `benign_sink_args` (justification) | harmless | **`recorded`** | `decides_not_affected` for VCCA; `recorded` elsewhere | VCCA's reason: concepts/mutation-vcca "Evidence". On the parent it is "the value the VCCA constant ... are built from" (D5), so it records the value. **No reason is given for not deciding** whether the harmless input reached the sink. | **No reason.** If the harmless input never reaches the sink, `benign_no_effect` proves little. 5 admitted affected programs read false (all real-world per 5cae57b7: cirrocumulus, legalassistant, featurebyte; I did not trace each one). | **FLAG** (synthesized parents) |
| `component_absent` (justification) | harmless | `recorded` (reads "installed") | `decides_not_affected` for CNP; `recorded` elsewhere | probes.yaml:263-268 (CNP's evidence) | yes; `library_reach` already implies the library is installed | — |
| `feature_off_handled` (liveness) | harmless | `recorded` (unmeasured) | `decides_not_affected` for feature-off mutants, `recorded` elsewhere | feature-off decision | yes; it does not apply elsewhere | — |
| `sink_args_constant` (justification) | harmless | not taken | `decides_not_affected` for VCCA only | #109 | yes | — |
| **`vulnerable_function_reached`** (justification) | harmless | **not taken** (`JUSTIFICATION_ONLY` drops it, registry.py:136, 400-401). Its `BENIGN_ROLES` entry (recorded, recorded) is dead for parents. | VCCA: `decides_not_affected` when the seed lists `vulnerable_functions` and has no library_reach exception, else `recorded` (`vcca_reach_role`, 373-384). Must be measured when decisive (dyn.py:2344-2347). | #136 (P5, 2026-11-17); #143 (harmful_calls, 2026-11-19); vdyn-flow §6:309-329 | VCCA-only: yes. Recorded when the seed lists no `vulnerable_functions`: this is the norm for **every harvested seed** (brief), so on harvested VCCA mutants the check that matters is off by design gap, not by decision. **On the parent's attack run it is never measured**: the runner gets `VEXDS_VULN_FUNCS` only `if benign` (dyn.py:1903-1906). | **FLAG** (see B3) |
| `fixed_no_effect` (control) | fixed | `decides_affected`. On main an unmeasured reading abstains (gate.py:439, 493-505). At f5244de0 (#183) it rejects (gate.py:586-608, Jawed 2026-12-13). | not run (`n/a`) for mutants; run for OBF variants of an affected parent | #34 and §23; decision 2026-11-25-full-runs §1 | yes. The only gap on main is "unmeasured = recorded", which #183 closes. | main only |

Not catalogue probes:
- `location_reached` is recorded and never decides (vdyn-flow §4:155).
- `witness_recorded: {}`: `fs_marker` was retired (probes.yaml:376-379).

### B3. `vulnerable_function_reached` under the four-role model

**What it is today** (`verify/probes/generic.py:331-409`; registry.py:373-384): a harmless-run check for VCCA
mutants only. It passes when one of the seed's `vulnerable_functions` (the **Root cause**) ran. With `harmful_calls`
(the **Sink**), it passes only when the line of one of those calls inside such a def ran. The runner finds each def by
its site-packages file and exact qualname, so the wrapper M of a transitive seed never stands in for L. In the paper
build it is measured on 56 VCCA programs, and it is not taken on any affected program.

**What it could do under the new design.** On the parent's attack run it would be a stronger attribution than
`library_reach`. `library_reach` checks `library_reach_function`, which in harvested seeds is the entry point
`fq_call` itself (harvester.md:129, N13). It shows that the attack entered the API, not that it reached the code the
fix changed. `vulnerable_function_reached` with `harmful_calls` shows Entry point → Root cause → Sink on one run, which
is the chain the four roles describe. Proposal (not decided):

- **Parent attack run:** take it as `decides_affected` when the seed lists reviewed `vulnerable_functions` and
  `harmful_calls`, and as `recorded` otherwise. Unmeasured and decisive rejects, as for VCCA. Code needed:
  `VEXDS_VULN_FUNCS` and `VEXDS_HARMFUL_CALLS` also on the attack run (dyn.py:1906), and an `_select` entry.
- **VCNIEP and CNP:** `library_not_reached` could read the Root cause instead of `library_reach_function`, which is
  stricter: the root cause did not run.
- **VCNP:** leave it out. The dummies replace the root cause itself.
- **Witness interplay:** XML and XSS need the same `vulnerable_functions` (A4 point 1), so filling the Root cause role
  makes both possible.

**Risks**, all unverified until a replay is run:
- (a) A fix may change a helper that the attack never runs. The "any of" semantics softens this, but a wrong
  `vulnerable_functions` list rejects a correct parent.
- (b) The harm may run outside Python or outside L: utcp-cli-T runs it in asyncio, and a C sink like libxml2 is
  invisible to coverage. These need the existing `exceptions:` mechanism.
- (c) On harvested seeds today the field is empty, so it would stay `recorded` there. It only adds value once the
  harvester fills the Root cause and Sink roles.
- (d) A replay of the paper parents is needed to see how many of the 39 would pass. That count is not available
  (never measured).

---

## Open questions

1. **`benign_no_effect`:** flip it to `decides_affected` on the parent only, or on both directions? The data says
   neither rejects anything today. This is session 5cae57b7's option 1, still awaiting Jawed's answer.
2. **`benign_sink_args` on synthesized parents:** make it decisive, and keep it recorded on real-world parents the way
   V_stat is? This is option 2.
3. **`benign_answer`:** decide on the HTTP status only, for OBF variants and VCCA? This is option 3. Otherwise drop
   the stale "decisive for IMAE later" note.
4. **`vulnerable_function_reached` on the parent attack run:** take it as `decides_affected` when the Root cause and
   Sink are reviewed? Should `library_not_reached` read the Root cause? Both need a parent replay first.
5. **Witness selection:** should the harvester pick the witness from the Sink and effect, with the CWE only as a
   prior, and refuse when nothing matches, instead of defaulting to `filesystem`? Where does a witness's precondition
   live (for example `requires:` in probes.yaml)?
6. **XML and XSS:** they need `vulnerable_functions` on harvested seeds. Should `vexds seed vulnerable-functions` write
   the field, with human review, before these witnesses are built?
7. **SQLi scope:** is SQLite-only enough for the paper, given that rucio, one of the 6 accepted CWE-89 CVEs, is
   PostgreSQL? How many of the other 5 use sqlite3? Not checked here.
8. **utcp-cli-T `library_reach` exception:** its reason says a reach function "has not been chosen yet". Is it still
   needed, or can a Root-cause reading replace it?
9. **`app_audit`:** should an effect-specific variant (a spawn `via_lib` for CWE-78, `pickle.find_class` for CWE-502)
   become a parent-side check or a witness, now that it has produced data (vdyn-rework §3's "revisit")?
