# Brief: exactly what is wrong with the "wrong sink / witness" seeds (16 CVEs)

This is **defensive analysis of our own benchmark pipeline's seed quality** — why some auto-harvested
CVE seeds never produced a labelled sample. You describe seed/metadata faults at the category and
evidence level. You do **not** need to write, run, or reproduce any exploit; the exploits already exist
and already failed. Nothing you do executes code.

## Background (read once)

VEX-DS turns a CVE into a labelled sample. The **harvester** (offline, LLM-assisted, run UNREVIEWED here)
writes a seed naming:
- `fq_call` — the "vulnerable function" the generated app must call (`Head.name`, e.g. `yaml.load`).
- a **witness** — the effect V_dyn watches for. Rule (`harvest/facts.py:125`): `ssrf_canary` for CWE-918,
  else `filesystem` (a file WRITE under `/tmp/vexds_watch`). A `file_read` witness exists in the catalogue
  (`resources/probes.yaml`) and schema (`spec/v2.py:400`) but the harvester never selects it.
  `classify.py:53` already labels CWE-22 as `arbitrary_file_read`.

SYNTH then asks an LLM for an app that calls `fq_call` and a PoC that exploits it; V checks the pair. For
these 16 CVEs the effect was **never observed** in up to 15 tries. Our hypothesis: the seed is wrong —
either the named function cannot perform the effect, or the witness is the wrong KIND of effect. Your job
is to say, per CVE, **exactly which, where, and what the right sink/witness would be.**

## Your 8 CVEs

See `manifests/<group>.jsonl` — one line per CVE: `cve, build, sink(fq_call), cwe, affected, fixed`.

## Where things are (ALL read-only)

- Run root: `/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/` (`D`).
- Seed: `D/<build>-seeds/<cve>/seed.json` (and `-transitive`). Fields marked NOT reviewed came from the
  harvester's LLM. Look at `fq_call`, `witness`/`v_dyn`, `library_reach_function`, advisory URIs, fix commit.
- One built copy: `D/<build>/<cve>/` — `code/app.py`, and rejected tries in `D_rej/synth*/`
  (`poc.py`, `verdict.json`). `metrics.json` → `sink`, `synth.attempts[i].feedback`. Read 1–2 attempts
  per CVE, not all.
- Framework code (read-only): `/home/user/Documents/Vex-DS/vex-ds-v4/.claude/worktrees/hs-build/src/vexds/`.
  Useful: `harvest/facts.py`, `harvest/capi.py` (sink ranker), `harvest/classify.py`.
- The real CVE: read the advisory and the **fix commit** — `gh api`, or WebFetch on github.com / osv.dev /
  the GHSA. **The fix commit's changed function is the ground truth for where the bug is.**
- You MAY `pip download --no-deps <pkg>==<affected>` into `D/seed-sink-investigation-2026-12-16/scratch/<group>/`
  to read the library source and see what `fq_call` actually IS (a class? an exception? a stdlib re-export?
  a private helper? does it open/write/read/exec?). Nothing else is writable.

## Rules
- Read-only everywhere except your output file and your scratch dir. No Docker, no `vexds`, no git changes,
  no `.env` reads. Do not touch `D/build100only*`.
- Count/inspect with `grep`, `python -c`, `pip download` + reading source. Cite `file:line` or a quoted line.
- Say "unverified" when you infer. The fix-commit diff is worth more than the advisory prose.

## The question, per CVE
1. **What IS `fq_call`** in the pinned (affected) release? (resolve it: class / `__init__` / exception /
   Protocol or `*Like` stub / abstract base no-op / stdlib or third-party re-export / private `_helper` /
   real public function / does-not-resolve.) Quote the def line.
2. **Does calling it perform the CVE's effect?** Compare to the **fix commit's changed function**. If the
   fix touched a different function, `fq_call` is the wrong sink — name the right one.
3. **Is the witness the right KIND?** Is the CVE's effect a file WRITE, a file READ/disclosure, code EXEC,
   or something else? The seed's witness is `filesystem` (write) unless CWE-918. If the effect is a read /
   exec / network, the write witness can never fire even with a perfect exploit.
4. **Primary sub-label** (one; add a secondary if needed):

| Label | Meaning |
|---|---|
| `SINK_CONSTRUCTOR` | fq_call is a class; the app instantiates it, `__init__` does nothing dangerous. |
| `SINK_EXCEPTION` | fq_call is an exception class. |
| `SINK_STUB` | Protocol / `typing` / abstract / `*Like` / base-class no-op; no real body runs. |
| `SINK_REEXPORT` | stdlib or third-party re-export (`pathlib.Path`, `typing.IO`); not the library's own code. |
| `SINK_WRONG_FUNCTION` | a real library function, but NOT where the CVE is (fix touched a different one). |
| `SINK_PRIVATE_HELPER` | a real but private `_helper` below/beside the true public sink; app can't faithfully reach it. |
| `WITNESS_READ` | sink may be right, but the effect is a file READ/disclosure judged by a file-WRITE witness. |
| `WITNESS_OTHER` | effect is exec/network/other, not a file write. |
| `APP_FEATURE_OFF` | sink correct, but the CVE needs a config/feature/victim step the app never enables. |

5. **What the right seed would be**: the correct `fq_call` (and/or witness kind) in one line.
6. Confidence (high = fix commit diffed; medium = advisory only; low = inference), with evidence.

## Output
- Write `D/seed-sink-investigation-2026-12-16/out/<group>.md` **as you go**, one section per CVE:
  CVE · CWE · seed `fq_call` + witness · what fq_call actually is (quoted def) · fix-commit function ·
  effect kind · **primary label** (+secondary) · right sink/witness · confidence · evidence.
- End with a **label tally** for your 8.
- Final hand-back message (≤ 200 words): a table `cve | primary_label | right_sink_or_witness | confidence`,
  the label tally, and your output file path. This table is what I use to build the figure, so keep it exact.
