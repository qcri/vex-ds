---
topic: migrate qcri/vex-ds issues and project 34 to the new repo
status: done
owner: claude (for CathrineShalby)
created: 2026-09-28
branch: claude/issue-migration
---

## Outcome (2026-10-01): done

All 12 old issues are on qcri/vex-ds (#4-#15) and qcri project 35, with the schema review's new
issues (#16-#23) and #28. Repos renamed: the new repo is qcri/vex-ds, the old one qcri/vex-ds-old.
Old-to-new map, conventions and leftovers: wiki/decisions/2026-10-01-issue-tracking.md. The rest
of this file is the working record (some names in it predate the rename).

## Goal

Create a new GitHub Project for the new repo and redraft **the same issues** of the old repo
`qcri/vex-ds` (project `qcri/projects/34`) in consistent wording, one at a time, each reviewed
by Cathrine. **Scope set by Cathrine on 2026-09-29: one old issue gives one new issue.** No
splitting, merging, dropping or new issues. Paths and facts are updated to the v4 code only
where the old text would otherwise be wrong. The team's instruction: no refactor that ends up
with wrong issues. When there is a gap, ask rather than guess.

Planned repo moves (done by Jawed or Anurag, not by us): `qcri/vex-ds` → `qcri/vex-ds-old`,
and this repo (`JK-code505/VEXDS`) → `qcri/vex-ds`.

## Plan

0. Access. `gh` 2.101.0 is installed at `~/.local/bin/gh`, logged in as CathrineShalby.
   The `project` scope was added on 2026-09-28, so projects can be read and written.
1. Inventory (read-only). Done: the issues and project 34's fields, sprints and views.
2. Redraft each issue in the common format below, one at a time, with Cathrine's approval.
3. Create the new project. A user-owned project cannot be transferred to an org later, so the
   owner (Cathrine's account now, or the qcri org after the move) must be settled first.
4. Create the issues in the project, keeping each one's Status and Sprint.

**New project (created 2026-09-29):** https://github.com/users/CathrineShalby/projects/1,
"VEX-DS ArXiv", private. Made with `gh project copy 34 --source-owner qcri`: same Status options,
Sprint iteration (Sprints 1-4, same dates) and board view, and no items. Owned by Cathrine; to
be moved to qcri later. Projects cannot be transferred, so the move means copying the project
to qcri and re-adding the issues. It cannot be linked to `JK-code505/VEXDS` (a different owner),
but it can hold that repo's issues. Cathrine has WRITE on the repo, and issues are enabled.

**Decided 2026-09-29:** all 12 are recreated, including #13, which is created and then closed
(state reason "not planned", matching wontfix), Status Done, Sprint 1.
Workflow: show the old issue and its redraft side by side, one at a time, then create after approval.

### State on 2026-09-29 (end of first pass)

All 12 issues created (VEXDS#4-#15), all in project 1 with their old Status and Sprint. Left to do:
- ~~replace the prose cross-references with numbers~~: Cathrine chose to leave the issues as drafted (2026-09-29). For reference: #5 "the seed-schema issue" = #12; #8 "the CNP/IMAE issue" = #11; #9 "the CVE-id issue" = #10;
- Cathrine posts schema v2 as a comment on #12;
- the team questions below; whether to comment on and close the old issues;
- after the qcri move: copy the project to qcri and re-add the items;
- wiki: a decision page for this migration and a log line; decide on the "GH #12" references; archive this file.

### Repo moved (2026-09-29)

`JK-code505/VEXDS` is now **`qcri/vex-ds-new`** (the old URL redirects). The old repo is still `qcri/vex-ds`
(not yet renamed `vex-ds-old`). Issue numbers are unchanged. The move dropped the link between JK's
board and the repo (different owners). The issues are still on the board. To link it again, make a
qcri org project (copy JK's board, then re-add the items) and link it to `qcri/vex-ds-new`.
The local `origin` still uses the old URL: repointing it was blocked for Claude, so Cathrine can run
`git remote set-url origin https://github.com/qcri/vex-ds-new.git`.

### Live board (2026-09-29)

JK made the board himself: https://github.com/users/JK-code505/projects/1 ("VEX-DS ArXiv"),
linked to JK-code505/VEXDS. Cathrine can edit it (viewerCanUpdate). Claude added the Sprint iteration
field (same cadence as qcri/34: Sprint 1 from 2026-09-20, 7 days; field `PVTIF_lAHOD7JK4M4BlEZSzhjyutw`),
put #5, #7, #9, #11 and #13 in Sprint 2, and added #6 as Done, Sprint 1. Statuses were set by Cathrine;
#11 is Todo (In Progress on the old board). The script above is no longer needed.
Cathrine's own copy (users/CathrineShalby/projects/1) is now a duplicate: close it once confirmed.

### Created so far (old → new)

| Old | New | Status / Sprint | Created |
|---|---|---|---|
| qcri/vex-ds#9 | JK-code505/VEXDS#4 | Todo / none | 2026-09-29 |
| qcri/vex-ds#10 | JK-code505/VEXDS#14 | Todo / none | 2026-09-29. Undeferred: JK is rebuilding paper10 to about 120 samples, so the paper reports paper10. |
| qcri/vex-ds#11 | JK-code505/VEXDS#15 | Todo / none | 2026-09-29. Retargeted to paper10; skipped-mutation miscount verified fixed; added the V_stat advisory-mode disclosure (monai, snorkel). |
| qcri/vex-ds#12 | JK-code505/VEXDS#5 | In Progress / Sprint 2 | 2026-09-29. Tasks are schema-neutral; schema v2 mapping in Notes (Cathrine's call). |
| qcri/vex-ds#13 | JK-code505/VEXDS#6 | Done / Sprint 1 | 2026-09-29. Created, then closed as not planned; labels enhancement, wontfix. |
| qcri/vex-ds#14 | JK-code505/VEXDS#7 | In Progress / Sprint 2 | 2026-09-29. Cathrine's scripts (`to_seed.py`, `eval_capi.py`) to be added later. |
| qcri/vex-ds#15 | JK-code505/VEXDS#8 | In Progress / none | 2026-09-29. Label documentation; the IMAE/CNP task is left unticked (CNP cannot ship yet). |
| qcri/vex-ds#16 | JK-code505/VEXDS#9 | In Progress / Sprint 2 | 2026-09-29. Old PR #20's findings in Notes; added a task: produce the count with a `vexds` command (AGENTS.md rule). |
| qcri/vex-ds#18 | JK-code505/VEXDS#11 | In Progress / Sprint 2 | 2026-09-29. Retitled to the remaining work (CNP scoring, IMAE fixtures, stale text). |
| qcri/vex-ds#22 | JK-code505/VEXDS#13 | In Progress / Sprint 2 | 2026-09-29. The three old tasks are ticked (done as the new repo); added the src-layout leftovers, the structure edits and the qcri move. |
| qcri/vex-ds#19 | JK-code505/VEXDS#12 | In Progress / none | 2026-09-29. Cathrine posts schema v2 as a comment on it; the Notes point to "the comments below". Open: fix the wiki's "GH #12" references to point here? |
| qcri/vex-ds#17 | JK-code505/VEXDS#10 | Todo / none | 2026-09-29. Keeps the old CWE fix (record the advisory's CWE, map it explicitly), though JK's comment disagreed; see team question 8. |

Sprint field `PVTIF_lAHOCiHtvs4BlCoSzhjw-lg` (Sprint 2 `175f679d`, Sprint 3 `1a911dde`, Sprint 4 `ebb4b6f5`;
Sprint 1 is completed, so it is not in `iterations`: look it up under `completedIterations`).

**Seed schema v2** (proposal pasted by Cathrine 2026-09-29, author not recorded): five files per seed
(`seed.yaml`, `synth.yaml`, `poc.yaml`, `verification.yaml`, `mutation.yaml`); `[llm]` fields are
verified by running them; `category` is derived from `advisory.cwe`. Redrafts keep their tasks
schema-neutral and mention the schema in Notes. Not yet saved in the repo; proposed home
`wiki/suggestions/seed-schema-v2.md` (waiting for Cathrine).

Project IDs for scripting: project `PVT_…` via `gh project view 1 --owner CathrineShalby --format json --jq .id`;
Status field `PVTSSF_lAHOCiHtvs4BlCoSzhjw-kw` (Todo `f75ad846`, In Progress `47fc9ee4`, Done `98236657`).

Every redraft ends with a **Gaps** list: what could not be verified or decided. Anything that would
make the issue wrong is resolved before creation. The rest is added to the team questions.

### Board on the repo (option 1, chosen by Cathrine on 2026-09-29)

GitHub refuses to link a project to a repo with a different owner (`gh project link` says
"'JK-code505/VEXDS' has different owner from 'CathrineShalby'"). So JK runs the script below as
JK-code505. It copies qcri project 34's fields into his account, links the copy to the repo, and
adds #4-#15 with their Status and Sprint. Dry-run tested on 2026-09-29 against Cathrine's project
(the lookups resolve to the same IDs used above). The copy, link and add steps have not been run.
After it runs, two boards exist. Decide which one is live (the repo-linked one, by default) and
close the other, or they will drift. Redo the setup after the qcri move.

```bash
#!/usr/bin/env bash
# Put the "VEX-DS ArXiv" board on JK-code505/VEXDS.
#
# GitHub only links a project to repos with the same owner, so the board must be
# owned by JK-code505. This script:
#   1. copies the fields, sprints and view of qcri project 34 into JK-code505's
#      account (no items), unless a project with this title already exists there;
#   2. links it to JK-code505/VEXDS;
#   3. adds issues #4-#15 with the Status and Sprint they had on 2026-09-29.
# Safe to re-run: it reuses the project and GitHub does not add an issue twice.
#
# Needs: gh logged in as JK-code505 with the project scope
#   gh auth refresh -s project
# and python3.
#
# Try it first without changing anything:  DRY_RUN=1 bash jk_project_setup.sh
set -euo pipefail

OWNER=${OWNER:-JK-code505}
REPO=${REPO:-JK-code505/VEXDS}
TITLE=${TITLE:-"VEX-DS ArXiv"}
SOURCE_OWNER=${SOURCE_OWNER:-qcri}
SOURCE_NUMBER=${SOURCE_NUMBER:-34}
DRY_RUN=${DRY_RUN:-0}

# issue number | Status | Sprint (empty: no sprint)
ITEMS=(
  "4|Todo|"
  "5|In Progress|Sprint 2"
  "6|Done|Sprint 1"
  "7|In Progress|Sprint 2"
  "8|In Progress|"
  "9|In Progress|Sprint 2"
  "10|Todo|"
  "11|In Progress|Sprint 2"
  "12|In Progress|"
  "13|In Progress|Sprint 2"
  "14|Todo|"
  "15|Todo|"
)

run() { if [ "$DRY_RUN" = 1 ]; then echo "  [dry run] $*"; else "$@"; fi; }

# 1. Find or create the project.
NUM=$(gh project list --owner "$OWNER" --format json --limit 100 \
      --jq ".projects[] | select(.title == \"$TITLE\") | .number" | head -n1)
if [ -z "$NUM" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry run] would copy $SOURCE_OWNER project $SOURCE_NUMBER to $OWNER as \"$TITLE\"; stopping here."
    exit 0
  fi
  NUM=$(gh project copy "$SOURCE_NUMBER" --source-owner "$SOURCE_OWNER" \
        --target-owner "$OWNER" --title "$TITLE" --format json --jq .number)
  echo "Created project $NUM: https://github.com/users/$OWNER/projects/$NUM"
else
  echo "Using existing project $NUM: https://github.com/users/$OWNER/projects/$NUM"
fi
PID=$(gh project view "$NUM" --owner "$OWNER" --format json --jq .id)

# 2. Link it to the repo (fails harmlessly if already linked).
run gh project link "$NUM" --owner "$OWNER" --repo "$REPO" || echo "  (link skipped: already linked?)"

# 3. Look up the Status and Sprint field ids in this project.
FIELDS=$(gh api graphql -F n="$NUM" -f login="$OWNER" -f query='
  query($login: String!, $n: Int!) { user(login: $login) { projectV2(number: $n) {
    status: field(name: "Status") { ... on ProjectV2SingleSelectField { id options { id name } } }
    sprint: field(name: "Sprint") { ... on ProjectV2IterationField { id configuration {
      iterations { id title } completedIterations { id title } } } } } } }')
lookup() {  # lookup status_field | sprint_field | status <name> | sprint <title>
  python3 -c '
import json, sys
p = json.loads(sys.argv[1])["data"]["user"]["projectV2"]
kind, name = sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else "")
if kind == "status_field": print(p["status"]["id"])
elif kind == "sprint_field": print(p["sprint"]["id"])
elif kind == "status": print(next(o["id"] for o in p["status"]["options"] if o["name"] == name))
elif kind == "sprint":
    c = p["sprint"]["configuration"]
    print(next(i["id"] for i in c["iterations"] + c["completedIterations"] if i["title"] == name))
' "$FIELDS" "$@"
}
STATUS_FIELD=$(lookup status_field)
SPRINT_FIELD=$(lookup sprint_field)

# 4. Add the issues and set their fields.
for entry in "${ITEMS[@]}"; do
  IFS='|' read -r n status sprint <<< "$entry"
  echo "#$n: $status${sprint:+, $sprint}"
  if [ "$DRY_RUN" = 1 ]; then
    echo "  [dry run] add https://github.com/$REPO/issues/$n; Status option $(lookup status "$status")${sprint:+; Sprint iteration $(lookup sprint "$sprint")}"
    continue
  fi
  ITEM=$(gh project item-add "$NUM" --owner "$OWNER" --url "https://github.com/$REPO/issues/$n" \
         --format json --jq .id)
  gh project item-edit --id "$ITEM" --project-id "$PID" --field-id "$STATUS_FIELD" \
     --single-select-option-id "$(lookup status "$status")" > /dev/null
  if [ -n "$sprint" ]; then
    gh project item-edit --id "$ITEM" --project-id "$PID" --field-id "$SPRINT_FIELD" \
       --iteration-id "$(lookup sprint "$sprint")" > /dev/null
  fi
done
echo "Done: https://github.com/$REPO/projects (and https://github.com/users/$OWNER/projects/$NUM)"
```

### Common format for every redrafted issue

- Title: a sentence-case imperative ("Align …", "Recheck …"). No "(Optional)", no typos.
- Body: `**Problem.**` paragraph, then `**Fix.**` with `- [ ]` tasks. This is the format most
  old issues already use. Add a `**Notes.**` section only for facts from the old comments
  that are still true.
- One line saying where it came from: `Migrated from qcri/vex-ds#N.` (update the name if the old repo is renamed).
- Paths use the v4 layout.

The draft mapping below predates this scope. Keep it only as a record of v4 facts to check
while redrafting. Its split, drop and new-issue proposals are **withdrawn**.
5. Write a wiki decision page for the issue scheme and add the log line. Archive this file.

## Inventory (2026-09-28)

12 issues: #9–#19 and #22. 11 are open; #13 is closed as wontfix. #1–#8, #20 and #21 are PRs.
There are no milestones, and only GitHub's default labels.
Open PRs: #8 (qwen generator fixes), #20 (issue 16 contamination provenance), #21 (IMAE/CNP).
The CNP/IMAE code from #21 **is** in v4 (`_REGISTRY` in `src/vexds/build/mutate.py`, lines 1018–1041).
Whether #8 and #20 are in v4 is unknown.

### Project 34 ("VEX-DS ArXiv", private, org qcri)

- Custom fields: **Status** (Todo / In Progress / Done) and **Sprint** (iteration, 7 days,
  starting Sundays: Sprint 1 from 2026-09-20 is completed; Sprints 2, 3 and 4 from 2026-09-27,
  10-04 and 10-11). Everything else is a built-in field.
- One view: "View 1", board layout, no filter. No milestones and no custom labels are used.
- Items: Todo #9, #10, #11, #17. In Progress #15, #19, plus #12, #14, #16, #18, #22 (the last five in Sprint 2).
  Done: #13 (Sprint 1).
- The new project should copy this: the same Status options, the same Sprint cadence, one board view.

## Draft mapping (not yet reviewed)

Action: **keep** (same scope, paths rewritten for v4), **rescope**, **split**, **drop**.

| Old | Title (short) | Proposed action | v4 facts |
|---|---|---|---|
| #9 | Xi_cwe vs San_cwe naming, stale §2.5 | keep, update paths | still `Xi_cwe` in `resources/xi_cwe.yaml`, `verify/spec.py`, `build/writer.py:49` (emitted into samples), `build/mutate.py:26`; `§2.5` still at `xi_cwe.yaml:9`. Rename-or-note decision is open. |
| #10 | ply VCNP mutation did not apply | rescope | direct run: ply clean (12 samples). Transitive paper10: ply **rejected 5/5**, cause not diagnosed. The last attempt's wrapper (`datasets/paper10/ply-cve-2025-56005-transitive/rejected/attempt-4/code/grammar_service/__init__.py`) does use `yacc.yacc(picklefile=...)`, so the old form-mismatch did not recur. Since 1468cdc, fresh builds save each rejection's per-role verdict (`run.py:397-399`); paper10's was migrated and says "verdict not recorded". Proposed new scope: rerun ply with current code, read `rejected/*/verdict.json`, fix. |
| #11 | 118 vs 117 recheck against DB | rescope | `datasets/rq1_llm_synth_final/` is not in v4. What remains: make rq1 metrics count a skipped mutation as an attempt, not a sample, plus a DB cross-check command for the paper's dataset. |
| #12 | real-world consumers on cloned apps | rescope, maybe split | **Being worked in this repo** by another session: `handoff/2026-09-28-kubectl-real-app.md` (kubectl first, docling later; VEX-Bench's 6 Python cases set aside). Results: `wiki/sources/2026-09-28-real-app-triage.md`. The migrated issue must match that handoff; do not edit its files. Latest selection criteria are in the 2026-09-28 comments. Needs the "provided app, SYNTH writes the PoC only" path from #19. Is the reachability tooling (Volatility plugin) going into this repo? |
| #13 | tornado CVE-2025-47287 (closed, wontfix) | drop | out of scope: DoS / CWE-770 is not supported by the verifier. Worth one line in the wiki. |
| #14 | systematic seed harvesting | keep, rescope | `to_seed.py` and `eval_capi.py` are not in this repo. They should arrive as `vexds` subcommands (AGENTS.md rule). The output format depends on #19. Open: the sink-vs-public-wrapper convention for `c.api`; PoC generation hitting guardrails. |
| #15 | discussion on mutation limitations | split into concrete issues (see below), close the discussion | write-up in `wiki/raw/v3-docs/NOTE-mutation-limitations.md` |
| #16 | CVE publication dates vs model cutoff | keep | PR #20 is open in the old repo. The comment asks for the new contamination paragraph and mentions "38 seeds" vs 10 now. |
| #17 | verify CVE ids, CWEs, versions, models | keep, rescope | v4 seeds still carry `CVE-2026-10478` and an NVD `advisory_uri`. The real source is `AIKIDO-2026-10478`. Policy question: store the advisory CWE and the mapped class separately (ties to #19). |
| #18 | implement CNP and IMAE | rescope to what is left | implemented in v4. Left: CNP's V_dyn cannot observe the component's absence (needs a per-mutant image); IMAE yields 1 sample (needs shell-sink fixtures); stale docstring at mutate.py:15-27. |
| #19 | schema for seed and config files | keep (core) | v4 `spec/models.py` still has `SynthSpec.prompt_template` and verifier settings in the seed. The wiki cites "GH #12" for the per-stage config split (`decisions/2026-09-27-src-layout.md:97`, `suggestions/repo-restructure.md:48,135`). In qcri/vex-ds, #12 is the real-world-apps issue, so the reference is either wrong (and means #19) or points to a different repo. Ask before changing it. |
| #22 | clean up and refactor the repo | drop (done by v4) | leftovers from the src-layout decision: split `mutate.py` and `store/db.py`; dataset `MANIFEST.json`; Jawed's pending structure edits. |

### Proposed split of #15

1. VCNP does not match CISA's `vulnerable_code_not_present` (the library stays installed). This is a group decision among (a) document, (b) rename, (c) artifact-level VCNP.
2. "Admitted because it crashed": V_dyn records only `runnable`/`side_effect`, so the blanket `except` admits crashing mutants.
3. utcp-cli: Mut and V_spec target different symbols. This also matches the v4 "wrapper shape unmatched".
4. VCCNBCA: V_spec skips non-gate keyword args, and the taint set follows only bare names.
5. `resources/cwe_categories.yaml` is read by no code, and the per-seed `category` is never validated.
6. Nothing emits `VexStatus.fixed` (the version-bump mutation is unimplemented).

### Candidate new issues (from v4 runs, not in the old repo)

- banks transitive: `litellm==1.51.1` is no longer on PyPI.
- pyjwt direct: 4 `alias_imports` variants fail V_dyn.
- terminal-controller transitive seed lacks `safe_alternatives` (the direct seed has it).
- ~~Makefile `SEEDS_DIR` and stale v3 make targets~~: fixed upstream in b14399c.
- From the wiki's open issues (added upstream 2026-09-28), candidates only:
  - check v3's RQ2 for exploit leakage (`poc.body` copied into NAT's workspace)
  - the committed `rq1_metrics.json` costs are 3x too high

## Upstream changes pulled 2026-09-29 (60d9ddf → 1468cdc)

- The dataset layout is now by program lineage (`wiki/decisions/2026-09-28-dataset-layout.md`). Rejected attempts go to `<seed>/rejected/attempt-<n>/`, which holds the verdict for fresh builds.
- The v3 leftovers are fixed (b14399c).
- The #12 real-app work was claimed in `handoff/2026-09-28-kubectl-real-app.md`.
- qcri/vex-ds is unchanged: same 12 issues, same board.

## Approved issue texts (ready to create once the repo has moved)

Approved one at a time by Cathrine. Create them in this order. Replace `vex-ds-old` if the rename differs.

### 1. From old #9 — approved 2026-09-28

- **Title:** Align sanitizer-set naming with the paper (Xi_cwe vs San_cwe) and fix the stale section reference
- **Project:** Status Todo, no sprint. **Assignee:** CathrineShalby. **Labels:** none.
- **Body:**

````markdown
The sanitizer/mitigation set is named inconsistently between the paper and the code, and its data file carries a stale paper cross-reference. Neither affects behaviour, but both cost a reviewer time when mapping paper symbols onto code.

*Migrated from qcri/vex-ds-old#9; paths updated for the `src/vexds` layout.*

## 1. Naming: `Xi_cwe` (code) vs `San_cwe` (paper)

The paper calls the set `San_cwe` (Table 2, the `inline_mitigations_already_exist` row; the framework and reference-implementation sections). The code calls it `Xi_cwe`:

- `src/vexds/resources/xi_cwe.yaml`: file name and header comment
- `src/vexds/build/writer.py:49`: the witness rule string. **This is written into every emitted sample's JSON**, so the mismatch is visible in released data, not only in comments.
- `src/vexds/verify/spec.py`: module docstring, `load_xi_cwe()` (exported from `vexds.verify`), and the V_spec failure messages
- `src/vexds/build/mutate.py:26`: module docstring
- `src/vexds/relabel/independence.py:129`: already says "Xi_cwe / San_cwe"
- `tests/unit/test_transitive.py:78`: references the file name

Options, in decreasing order of churn:
- **(a)** Rename to `San_cwe` / `san_cwe.yaml` throughout. This changes the witness string in newly emitted samples, so already-built datasets (`paper10`, `paper10-direct`) would differ from new builds until they are rebuilt.
- **(b)** Keep `Xi_cwe` in code, and state in `xi_cwe.yaml` and the README that `Xi_cwe` is the paper's `San_cwe`.

## 2. Stale text in the `xi_cwe.yaml` header

- Line 9 cites "paper §2.5", which is from an older draft. The set is now introduced in the framework section (Constructive labeling, under Mutation) and curated in the Reference Implementation section. Cite the section **title** rather than a number, so it does not go stale again.
- Line 7 says "this file ships with the dataset". In v4 it ships with the framework (`src/vexds/resources/`), not with a dataset.

## Tasks
- [ ] Decide (a) or (b)
- [ ] Apply it to the files above
- [ ] Fix the header text in `xi_cwe.yaml` (lines 7–9)
````

**Correction pending re-approval (2026-09-29).** The file list above is incomplete: my first
search was truncated. `Xi_cwe` also appears in `src/vexds/build/mutate.py` lines 643, 716-717, 974,
1029 and 1036 (IMAE code and its error messages), in `src/vexds/verify/__init__.py` (the `load_xi_cwe`
export), and in `tests/unit/test_imae_cnp_mutations.py` (test names and asserted messages). Under
option (a), those tests' asserted strings change too.

Notes carried to other issues: the stale IMAE note in `relabel/independence.py:132`
("0 samples… no MUT transformer consumes it yet") goes to the rescoped #18.

## Questions for the team (to be answered before step 4)

1. ~~Which build the paper reports~~: answered 2026-09-29. JK will rebuild paper10 to about 120 samples.
2. Are old PRs #8, #20 and #21 merged into the new repo's code, or still to be ported?
3. #9 (now VEXDS#4): rename to `San_cwe` (changes the witness string in emitted samples) or keep `Xi_cwe` with a note? Does the current paper still call it `San_cwe`, in the sections the issue names? (`paper/latex/` is empty here, so this rests on the old issue's 2026-09-03 text.)
4. #12: does the memory-forensics reachability tooling belong in this repo?
5. #15: agree to split it into the six issues above?
6. Assignees: keep the old assignees per issue?
7. Old issues: **left untouched** (Cathrine, 2026-09-29); revisit after the qcri move.
8. VEXDS#10 (old #17), for JK: your 17 Sep comment says the substituted CWEs are deliberate and
   accurate. The new issue keeps the old fix (record the advisory's CWE, map it to a class
   explicitly), which is also schema v2's rule. Agree? And how should PyYAML's CWE-20 map?

## Gotchas

- `third_party/nat-vuln-analysis` has an emptied index (237 staged deletions) and a checked-out
  commit (`a524fef`) that differs from the recorded one (`874aa51`). Do not commit it.
- `~/.local/bin` may not be on the user's PATH.

## Relevant files

- `wiki/decisions/2026-09-27-src-layout.md` (v3-to-v4 path map)
- `wiki/sources/2026-09-27-paper10-synth-rerun.md`, `wiki/sources/2026-09-28-paper10-direct-rerun.md`
- `wiki/raw/v3-docs/NOTE-mutation-*.md`
