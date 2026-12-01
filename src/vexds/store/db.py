"""SQLite index over every program the pipeline generates.

The database is the queryable spine that lets you find and relaunch any
generated program. It deliberately stores *pointers*, not bytes: the program
source lives on disk as a Docker build context (see `progstore.py`), and each
`programs` row records its relative path + content sha plus the metadata
needed to query and replay it.

Schema (one row per the obvious thing):

    seeds          input config (library, CVE, location)
    runs           one pipeline invocation over a seed
    programs       one program generated at ANY step (synth | mutate |
                   obfuscate), linked to its parent by parent_program_id;
                   `store` says which set it is in: D | D_obf | D_rej, and
                   `rej_kind` / `rej_cause` / `rej_blamed` / `rej_reused` why a D_rej one was
                   rejected (store/rejection.py; NULL outside D_rej)
                   (wiki/decisions/2026-11-25-separate-stores.md)
    verdicts       the V = V_spec /\\ V_stat /\\ V_dyn result for a program
    samples        the emitted JSON sample (the admitted/labelled view)
    harness_runs   one Docker replay of a program (see replay.py)

Everything here is additive: the pipeline still writes its JSON samples to
disk exactly as before. The DB is an index layered on top.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from vexds.store import progstore, rejection
from vexds.spec.models import Seed, VexJustification, VexStatus
from vexds.verify import VerdictBreakdown
from vexds.verify.stat import engine_verdicts


SCHEMA = """
CREATE TABLE IF NOT EXISTS seeds (
    seed_id          TEXT PRIMARY KEY,
    library_purl     TEXT,
    library_version  TEXT,
    cve_id           TEXT,
    cwe              TEXT,          -- json list
    location_fq_call TEXT,
    advisory_uri     TEXT,
    raw_yaml         TEXT,
    created_at       TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    run_id           TEXT PRIMARY KEY,
    seed_id          TEXT REFERENCES seeds(seed_id),
    synth_model      TEXT,
    synth_backend    TEXT,
    pipeline_git_rev TEXT,
    started_at       TEXT,
    finished_at      TEXT,
    status           TEXT
);

CREATE TABLE IF NOT EXISTS programs (
    program_id        TEXT PRIMARY KEY,
    run_id            TEXT REFERENCES runs(run_id),
    step              TEXT,         -- synth | mutate | obfuscate
    parent_program_id TEXT REFERENCES programs(program_id),
    transform         TEXT,         -- mutation class / obfuscator id (null=synth)
    repo_path         TEXT,         -- relative to the out dir: <seed_id>/<lineage>
    source_sha        TEXT,         -- sha256 of app.py
    entry_point       TEXT,
    runtime           TEXT,
    manifest          TEXT,         -- json: pinned deps
    poc_path          TEXT,
    expected_effect   TEXT,
    exposed_port      INTEGER,
    expect_affected   INTEGER,      -- which label the replay harness re-checks
    justification     TEXT,         -- target justification (null when affected)
    created_at        TEXT,
    store             TEXT,         -- D | D_obf | D_rej (null: built before the stores)
    rej_kind          TEXT,         -- D_rej only: synth_rejected | mut_rejected | obf_rejected | obf_refused
    rej_cause         TEXT,         -- D_rej only: the failed check or roles (store/rejection.py)
    rej_blamed        TEXT,         -- D_rej SYNTH attempts: consumer | poc | seed (null: unknown)
    rej_reused        INTEGER       -- D_rej only: 1 when taken from an earlier build (--reuse-app)
);

CREATE TABLE IF NOT EXISTS verdicts (
    verdict_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id      TEXT REFERENCES programs(program_id),
    expect_affected INTEGER,
    v_spec_ok       INTEGER,
    v_stat_ok       INTEGER,
    v_dyn_ok        INTEGER,
    admitted        INTEGER,
    evidence        TEXT,           -- json
    created_at      TEXT
);

CREATE TABLE IF NOT EXISTS samples (
    sample_id     TEXT PRIMARY KEY,
    program_id    TEXT REFERENCES programs(program_id),
    verdict_id    INTEGER REFERENCES verdicts(verdict_id),
    vex_status    TEXT,
    justification TEXT,
    held_out      INTEGER,
    json_path     TEXT,
    created_at    TEXT
);

CREATE TABLE IF NOT EXISTS harness_runs (
    harness_run_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id           TEXT REFERENCES programs(program_id),
    docker_image         TEXT,
    exit_code            INTEGER,
    stdout               TEXT,
    stderr               TEXT,
    side_effect_observed INTEGER,
    coverage_reached     INTEGER,
    v_spec_ok            INTEGER,   -- full V re-derived in the container
    v_stat_ok            INTEGER,
    v_dyn_ok             INTEGER,
    admitted             INTEGER,
    launched_at          TEXT,
    duration_s           REAL
);

-- The tool-disjoint re-labeler's audit verdict.
-- A SEPARATE table from `verdicts`: `verdicts` holds the *construction*
-- verdict (the full V_spec /\\ V_stat /\\ V_dyn oracle, whose V_stat engine is
-- Bandit by default); `relabels` holds an INDEPENDENT rater's re-verdict from
-- an engine that shares no code and no rule ids with the construction's V_stat
-- (Semgrep / CodeQL / Pysa). Keeping them apart prevents conflating "the label
-- we built" with "the audit of that label", and lets N re-labelers coexist
-- keyed by (tool, tool_version, ruleset_hash). kappa is then a pure DB query.
-- Additive + IF NOT EXISTS => existing DBs upgrade transparently on connect().
CREATE TABLE IF NOT EXISTS relabels (
    relabel_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id       TEXT REFERENCES programs(program_id),
    sample_id        TEXT REFERENCES samples(sample_id),
    tool             TEXT,        -- 'semgrep' | 'codeql'
    tool_version     TEXT,        -- exact pinned version string
    ruleset_hash     TEXT,        -- sha256 over the ruleset (cache key component)
    -- construction label being audited, denormalized so kappa needs only this table:
    construction_status        TEXT,   -- affected | not_affected | under_investigation
    construction_justification TEXT,   -- CISA justification or NULL
    -- the re-labeler's independent verdict:
    relabel_status        TEXT,   -- affected | not_affected | unresolved
    relabel_justification TEXT,   -- inferred CISA justification or NULL
    -- precomputed agreement so kappa is a trivial GROUP BY:
    agree_status  INTEGER,        -- 1 if construction_status == relabel_status
    agree_just    INTEGER,        -- 1 if justifications match (NULL when affected)
    is_teeth_control INTEGER,     -- 1 if this is an affected-sample sanity check
    finding_count INTEGER,        -- taint-rule hits (0 => not_affected branch)
    raw_output    TEXT,           -- json: analyzer output + decision-tree trace
    created_at    TEXT
);

-- The SCORED output of an external VEX *generator* (e.g. NVIDIA's NAT
-- vuln-analysis blueprint) run against the frozen dataset. This is a SCORER's
-- output only: it never gates admission and never mutates `samples`/`verdicts`/
-- `relabels`. Kept in its own table (mirrors `relabels`) so metrics (FNR/FPR/
-- RAWR/confusion matrix) are a pure DB read and re-runs are cheap. The
-- construction (ground-truth) label is denormalized here so scoring needs only
-- this table. `mapped_*` are the PRE-REGISTERED CISA mapping applied to NAT's
-- raw output vocab (see resources/cisa_mapping.json); out-of-vocab -> 'Off'.
-- Cache key: (sample_id, generator, generator_model, nat_version).
-- Additive + IF NOT EXISTS => existing DBs upgrade transparently on connect().
CREATE TABLE IF NOT EXISTS generator_verdicts (
    gen_verdict_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id            TEXT REFERENCES programs(program_id),
    sample_id             TEXT REFERENCES samples(sample_id),
    generator             TEXT,     -- 'nat'
    generator_model       TEXT,     -- de-confounded LLM, e.g. 'qwen3.6-nothink'
    nat_version           TEXT,     -- generator/blueprint version string
    -- raw NAT output vocabulary (before the CISA mapping):
    nat_status_raw        TEXT,     -- TRUE | FALSE | UNKNOWN
    nat_justification_raw TEXT,     -- NAT final label, e.g. code_not_reachable
    -- pre-registered CISA mapping applied:
    mapped_status         TEXT,     -- affected | not_affected | Off
    mapped_justification  TEXT,     -- one of the CISA five | NULL (affected) | Off
    -- ground-truth (construction) label being scored, denormalized:
    truth_status          TEXT,     -- affected | not_affected
    truth_justification   TEXT,     -- CISA justification | NULL (affected)
    -- precomputed agreement so metrics are a trivial GROUP BY:
    agree_status  INTEGER,          -- 1 if mapped_status == truth_status
    agree_just    INTEGER,          -- 1 if justifications match (NULL when truth affected)
    raw_output    TEXT,             -- json: full NAT output blob + run meta
    created_at    TEXT
);

-- Transitive-synth CodeQL V_stat SHADOW mode (wiki/raw/v3-docs/DECISION-vstat-shadow-mode.md).
-- One row per seed per shadow batch. V_dyn `require_library_reach` is the admission
-- gate (`admitted`); CodeQL app->L is recorded ADVISORY (`codeql_app_to_L`, never
-- gates). `would_admit_hard_gate` = admitted AND codeql path, i.e. what a future hard
-- gate WOULD admit -- this column is the go/no-go instrument. Attribution
-- (`n_attempts`, `admit_attempt`, `stage_fail`, `mad_iters`, `mad_model_authored`)
-- records how many tries and where before admission. Additive + IF NOT EXISTS so
-- existing DBs upgrade transparently on connect().
CREATE TABLE IF NOT EXISTS shadow_verdicts (
    shadow_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    batch                TEXT,         -- shadow batch id (dataset dir + git rev)
    seed                 TEXT,         -- seed name, e.g. 'pyjwt'
    cwe                  TEXT,
    sandbox              TEXT,         -- 'docker' (build requirement) | 'venv'
    closure_sha          TEXT,         -- sha256 of the fixture closure (P+M+manifest)
    -- admission (V_dyn is the gate) --
    v_dyn_faithful       INTEGER,      -- library_function_reached (L's own code ran)
    v_spec_ok            INTEGER,
    admitted             INTEGER,      -- == v_dyn_faithful (+ v_spec) -- the real gate
    -- advisory static witness (CodeQL) -- NEVER gates --
    codeql_app_to_L      INTEGER,      -- >=1 app->L static path
    codeql_verdict       TEXT,         -- FAITHFUL | MIRROR | no-path | ...
    would_admit_hard_gate INTEGER,     -- admitted AND codeql_app_to_L (go/no-go)
    -- retry / stage attribution (how many tries and where) --
    n_attempts           INTEGER,
    admit_attempt        INTEGER,      -- index of the attempt that was admitted (-1=none)
    stage_fail           TEXT,         -- first failing gate when not admitted
    mad_iters            INTEGER,      -- Models-as-Data repair iterations spent
    mad_model_authored   INTEGER,      -- 1 if an LLM MaD model was authored
    verifier_model       TEXT,         -- V_stat author (e.g. 'opus-4.6@:8201/session-B')
    evidence             TEXT,         -- json: reach_evidence, taint_path, codeql raw
    created_at           TEXT
);

CREATE INDEX IF NOT EXISTS idx_programs_run    ON programs(run_id);
CREATE INDEX IF NOT EXISTS idx_programs_parent ON programs(parent_program_id);
CREATE INDEX IF NOT EXISTS idx_verdicts_prog   ON verdicts(program_id);
CREATE INDEX IF NOT EXISTS idx_samples_prog    ON samples(program_id);
CREATE INDEX IF NOT EXISTS idx_harness_prog    ON harness_runs(program_id);
CREATE INDEX IF NOT EXISTS idx_relabels_prog   ON relabels(program_id);
CREATE INDEX IF NOT EXISTS idx_relabels_cache
    ON relabels(program_id, tool, tool_version, ruleset_hash);
CREATE INDEX IF NOT EXISTS idx_genverdicts_prog  ON generator_verdicts(program_id);
CREATE INDEX IF NOT EXISTS idx_genverdicts_cache
    ON generator_verdicts(sample_id, generator, generator_model, nat_version);
"""


def _attempt_no(name: str) -> int:
    """n of a `synth.attempt-<n>` (or `attempt-<n>`) folder name."""
    return int(name.rsplit("-", 1)[1])


#: The rejection columns of `programs` (and their types), added to an older DB when it is opened.
REJ_COLUMNS = ("rej_kind", "rej_cause", "rej_blamed", "rej_reused")
_REJ_TYPES = {"rej_reused": "INTEGER"}


def open_readonly(db_path: str | Path) -> sqlite3.Connection:
    """Open a DB without changing it or its folder: read-only, and immutable when it
    has no WAL content, since a read-only open of a WAL database still makes empty
    -wal/-shm files beside it (a freeze must stay byte-identical)."""
    db_path = Path(db_path)
    wal = db_path.with_name(db_path.name + "-wal")
    immutable = "" if wal.is_file() and wal.stat().st_size else "&immutable=1"
    conn = sqlite3.connect(f"file:{db_path}?mode=ro{immutable}", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open (creating if needed) the DB and ensure the schema exists.

    Uses a busy timeout + WAL journaling so concurrent seed runs sharing one
    `--out` directory don't fail with `database is locked`.
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SCHEMA)
    # A DB from before the stores has no programs.store (CREATE TABLE IF NOT EXISTS
    # leaves an existing table as it is); its rows keep store NULL until
    # `vexds migrate-stores` writes them.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(programs)")}
    if "store" not in cols:
        conn.execute("ALTER TABLE programs ADD COLUMN store TEXT")
    # Nor the rejection columns (Jawed, 2026-11-26): a D_rej row without them is typed
    # by `vexds migrate-stores`.
    for col in REJ_COLUMNS:
        if col not in cols:
            conn.execute(f"ALTER TABLE programs ADD COLUMN {col} {_REJ_TYPES.get(col, 'TEXT')}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_programs_store ON programs(store)")
    conn.commit()
    return conn


def current_git_rev() -> str | None:
    """HEAD of the pipeline repo, recorded so a run is tied to the code that
    produced it. Best-effort; None outside a git checkout."""
    from vexds.paths import REPO_ROOT as repo_root
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if out.returncode != 0:
            return None
        return out.stdout.strip() or None
    except Exception:
        return None


def _new_run_id() -> str:
    return f"run-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:8]}"


def _new_program_id() -> str:
    return f"prog-{uuid.uuid4().hex[:10]}"


def verdict_evidence(breakdown: VerdictBreakdown) -> dict:
    """Per-oracle observations of a verdict, as stored in `verdicts.evidence`."""
    return {
        "v_dyn": {
            "location_reached": breakdown.v_dyn.location_reached,
            "side_effect_observed": breakdown.v_dyn.side_effect_observed,
            "runnable": breakdown.v_dyn.runnable,
            "duration_s": round(breakdown.v_dyn.duration_s, 3),
            "detail": breakdown.v_dyn.detail,
            # Which property broke, not just pass/fail. Additive inside the
            # existing JSON blob -- no schema change; per-probe COLUMNS are a
            # later phase.
            "probes": [p.to_dict() for p in breakdown.v_dyn.probes],
        },
        "v_stat": {
            "rule": breakdown.v_stat.rule,
            "issues_for_rule": breakdown.v_stat.issues_for_rule,
            "detail": breakdown.v_stat.detail,
            "engines": engine_verdicts(breakdown.v_stat.raw),
        },
        "v_spec": {
            "location_calls_found": breakdown.v_spec.location_calls_found,
            "detail": breakdown.v_spec.detail,
        },
    }


def verdict_summary(breakdown: VerdictBreakdown) -> dict:
    """Pass/fail per oracle plus their evidence (e.g. for a rejected attempt)."""
    return {
        "v_spec_ok": breakdown.v_spec.ok,
        "v_stat_ok": breakdown.v_stat.ok,
        "v_dyn_ok": breakdown.v_dyn.ok,
        "admitted": breakdown.admitted,
        "evidence": verdict_evidence(breakdown),
    }



def generator_agreement(mapped_status: str | None, mapped_justification: str | None,
                        truth_status: str, truth_justification: str | None
                        ) -> tuple[int, int | None]:
    """(agree_status, agree_just) of a generator_verdicts row. agree_just is None when the
    truth is `affected` (no justification axis); an 'Off' label is a disagreement."""
    agree_status = int(mapped_status == truth_status)
    if truth_status == "affected":
        return agree_status, None
    return agree_status, int((mapped_justification or "") == (truth_justification or ""))

class Recorder:
    """Stateful writer the pipeline calls as it generates artifacts.

    Holds the DB connection plus the output base dir (so program bytes land
    next to the JSON samples). All writes are committed immediately, so a
    crash mid-run still leaves a queryable record of everything produced so
    far.
    """

    def __init__(self, conn: sqlite3.Connection, base_dir: Path):
        self.conn = conn
        self.base_dir = Path(base_dir)

    # -- run lifecycle -----------------------------------------------------

    def start_run(self, seed: Seed, *, synth_model: str, synth_backend: str | None) -> str:
        self._record_seed(seed)
        run_id = _new_run_id()
        self.conn.execute(
            "INSERT INTO runs (run_id, seed_id, synth_model, synth_backend, "
            "pipeline_git_rev, started_at, status) VALUES (?,?,?,?,?,?,?)",
            (
                run_id,
                seed.seed_id,
                synth_model,
                synth_backend,
                current_git_rev(),
                _now(),
                "running",
            ),
        )
        self.conn.commit()
        return run_id

    def finish_run(self, run_id: str, status: str) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at = ?, status = ? WHERE run_id = ?",
            (_now(), status, run_id),
        )
        self.conn.commit()

    def _record_seed(self, seed: Seed) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO seeds (seed_id, library_purl, library_version, "
            "cve_id, cwe, location_fq_call, advisory_uri, raw_yaml, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                seed.seed_id,
                seed.library.purl,
                seed.library.version,
                seed.cve.id,
                json.dumps(seed.cve.cwe),
                seed.cve.location.fq_call,
                seed.cve.advisory_uri,
                seed.model_dump_json(),
                _now(),
            ),
        )
        self.conn.commit()

    # -- artifacts ---------------------------------------------------------

    def record_program(
        self,
        run_id: str,
        step: str,
        *,
        seed: Seed,
        source: str,
        program_dir: Path,
        poc_py: str | None,
        expect_affected: bool,
        justification: VexJustification | None = None,
        parent_program_id: str | None = None,
        transform: str | None = None,
        extra_file_overrides: dict[str, str] | None = None,
        store: str = progstore.STORE_D,
        rejection: dict | None = None,
    ) -> str:
        """Persist a program: write its code to `<program_dir>/code/`
        (progstore.materialize) and insert the pointer row. `program_dir` is the
        program's lineage folder inside its store (`progstore.store_path`), and
        `store` the set it belongs to. `expect_affected`/
        `justification` are the label replay will re-check. `extra_file_overrides`
        (code-relative path -> content) replaces pristine wrapper files -- used to
        archive a transitive mutant's MUTATED wrapper M. `poc_py` is the program's PoC
        script (None when it has none); the row records where it is stored.
        `rejection`: a D_rej program's record (store/rejection.py `record`).
        Returns the new program_id."""
        pdir = progstore.materialize(
            program_dir, source=source, seed=seed,
            extra_file_overrides=extra_file_overrides,
        )
        return self.index_program(
            run_id, step, seed=seed, program_dir=pdir, store=store,
            source_sha=progstore.content_sha(source), has_poc=poc_py is not None,
            expect_affected=expect_affected, justification=justification,
            parent_program_id=parent_program_id, transform=transform, rejection=rejection)

    def index_program(
        self,
        run_id: str,
        step: str,
        *,
        seed: Seed | None,
        program_dir: Path,
        store: str,
        source_sha: str | None,
        has_poc: bool,
        expect_affected: bool,
        justification: VexJustification | None = None,
        parent_program_id: str | None = None,
        transform: str | None = None,
        rejection: dict | None = None,
    ) -> str:
        """Insert the pointer row of a program folder that is already written
        (a rejected SYNTH attempt, a refused rewrite, a migrated dataset).
        `seed` None (a migrated seed SYNTH never admitted, which stored no
        seed.json) leaves the harness columns empty. `rejection` (the rej_* columns)
        is given for a D_rej program and only for one. Returns the new program_id."""
        if store not in progstore.STORES:
            raise ValueError(f"unknown store {store!r}")
        if (rejection is not None) != (store == progstore.STORE_REJ):
            raise ValueError(f"a {store} program {'needs' if rejection is None else 'has no'} "
                             f"rejection record")
        rej = rejection or {}
        program_id = _new_program_id()
        harness = progstore.build_harness_spec(
            seed,
            expect_affected=expect_affected,
            justification=justification,
        ) if seed is not None else {"entry_point": None, "runtime": None,
                                    "requirements": None, "exposed_port": None}
        base = self.base_dir.resolve()
        rel_path = Path(program_dir).resolve().relative_to(base).as_posix()
        seed_rel = progstore.seed_dir_of(Path(program_dir).resolve()).relative_to(base).as_posix()
        self.conn.execute(
            "INSERT INTO programs (program_id, run_id, step, parent_program_id, "
            "transform, repo_path, source_sha, entry_point, runtime, manifest, "
            "poc_path, expected_effect, exposed_port, expect_affected, "
            "justification, created_at, store, rej_kind, rej_cause, rej_blamed, rej_reused) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                program_id,
                run_id,
                step,
                parent_program_id,
                transform,
                rel_path,
                source_sha,
                harness["entry_point"],
                harness["runtime"],
                json.dumps({"pinned_deps": harness["requirements"]}),
                # A rejected attempt keeps its own poc.py; every other program
                # shares the seed's.
                ((f"{rel_path}/poc.py" if (Path(program_dir) / "poc.py").is_file()
                  else f"{seed_rel}/{progstore.SHARED_DIR}/poc.py") if has_poc else None),
                harness.get("expected_effect"),   # dropped from new runs (#19); NULL
                harness["exposed_port"],
                int(expect_affected),
                justification.value if justification else None,
                _now(),
                store,
                rej.get("rej_kind"),
                rej.get("rej_cause"),
                rej.get("rej_blamed"),
                int(rej["rej_reused"]) if rejection else None,
            ),
        )
        self.conn.commit()
        return program_id

    def record_attempts(self, run_id: str, seed: Seed | None, seed_dir: Path) -> list[str]:
        """Index the rejected SYNTH attempts of a seed (`D_rej/synth.attempt-<n>/`,
        written by `progstore.write_rejected`) that have no row yet: one program
        row (step synth, transform `attempt-<n>`, store D_rej, the rej_* columns
        from its rejection.json) and one verdict row from its verdict.json. An
        attempt with no rejection.json (copied from an older build) gets one from its
        verdict, and one whose verify errored is skipped: it is not a rejected candidate.
        Returns the new program ids, by attempt number."""
        rej = Path(seed_dir) / progstore.STORE_REJ
        known = {r["repo_path"] for r in self.conn.execute(
            "SELECT repo_path FROM programs WHERE store = ?", (progstore.STORE_REJ,))}
        new = []
        for d in sorted(rej.glob("synth.attempt-*"), key=lambda p: _attempt_no(p.name)):
            rel = d.resolve().relative_to(self.base_dir.resolve()).as_posix()
            if rel in known or not (d / "verdict.json").is_file():
                continue
            stored = json.loads((d / "verdict.json").read_text())
            rec = rejection.read(d)
            if rec is None:
                if rejection.is_infra_error(stored):
                    continue
                rec = rejection.record(rejection.SYNTH_REJECTED, rejection.synth_cause(
                    stored.get("verdict"), stored.get("error")))
                rejection.write(d, rec)
            app = progstore.code_dir(d) / "app.py"
            pid = self.index_program(
                run_id, "synth", seed=seed, program_dir=d, store=progstore.STORE_REJ,
                source_sha=progstore.content_sha(app.read_text()) if app.is_file() else None,
                has_poc=(d / "poc.py").is_file(), expect_affected=True,
                transform=d.name.split(".", 1)[1], rejection=rec)
            self.record_verdict_summary(pid, expect_affected=True,
                                        summary=stored.get("verdict"), error=stored.get("error"))
            new.append(pid)
        return new

    def record_verdict(
        self,
        program_id: str,
        *,
        expect_affected: bool,
        breakdown: VerdictBreakdown,
    ) -> int:
        evidence = verdict_evidence(breakdown)
        cur = self.conn.execute(
            "INSERT INTO verdicts (program_id, expect_affected, v_spec_ok, "
            "v_stat_ok, v_dyn_ok, admitted, evidence, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                program_id,
                int(expect_affected),
                int(breakdown.v_spec.ok),
                int(breakdown.v_stat.ok),
                int(breakdown.v_dyn.ok),
                int(breakdown.admitted),
                json.dumps(evidence),
                _now(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def record_verdict_summary(
        self,
        program_id: str,
        *,
        expect_affected: bool,
        summary: dict | None,
        error: str | None = None,
    ) -> int:
        """A verdict row from a stored `verdict_summary` (a rejected attempt's
        verdict.json). Without one (no verify run, e.g. a PoC that does not take
        --benign) every oracle is 0 and `evidence` holds the error."""
        summary = summary or {}
        evidence = dict(summary.get("evidence") or {})
        if error:
            evidence["error"] = error
        cur = self.conn.execute(
            "INSERT INTO verdicts (program_id, expect_affected, v_spec_ok, "
            "v_stat_ok, v_dyn_ok, admitted, evidence, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                program_id,
                int(expect_affected),
                int(bool(summary.get("v_spec_ok"))),
                int(bool(summary.get("v_stat_ok"))),
                int(bool(summary.get("v_dyn_ok"))),
                int(bool(summary.get("admitted"))),
                json.dumps(evidence),
                _now(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def record_sample(
        self,
        sample_id: str,
        *,
        program_id: str,
        verdict_id: int,
        status: VexStatus,
        justification: VexJustification | None,
        held_out: bool,
        json_path: str | Path,
    ) -> None:
        self.conn.execute(
            "INSERT INTO samples (sample_id, program_id, verdict_id, vex_status, "
            "justification, held_out, json_path, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (
                sample_id,
                program_id,
                verdict_id,
                status.value,
                justification.value if justification else None,
                int(held_out),
                str(json_path),
                _now(),
            ),
        )
        self.conn.commit()

    def record_harness_run(
        self,
        program_id: str,
        *,
        docker_image: str,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        side_effect_observed: bool | None,
        coverage_reached: bool | None,
        v_spec_ok: bool | None,
        v_stat_ok: bool | None,
        v_dyn_ok: bool | None,
        admitted: bool | None,
        duration_s: float,
    ) -> int:
        def b(x: bool | None) -> int | None:
            return None if x is None else int(x)

        cur = self.conn.execute(
            "INSERT INTO harness_runs (program_id, docker_image, exit_code, stdout, "
            "stderr, side_effect_observed, coverage_reached, v_spec_ok, v_stat_ok, "
            "v_dyn_ok, admitted, launched_at, duration_s) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                program_id,
                docker_image,
                exit_code,
                stdout,
                stderr,
                b(side_effect_observed),
                b(coverage_reached),
                b(v_spec_ok),
                b(v_stat_ok),
                b(v_dyn_ok),
                b(admitted),
                _now(),
                duration_s,
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def record_relabel(
        self,
        program_id: str,
        *,
        sample_id: str,
        tool: str,
        tool_version: str,
        ruleset_hash: str,
        construction_status: str,
        construction_justification: str | None,
        relabel_status: str,
        relabel_justification: str | None,
        finding_count: int,
        raw_output: dict,
        is_teeth_control: bool = False,
    ) -> int:
        """Persist one tool-disjoint re-labeler verdict.

        Mirrors `record_verdict`'s style: immediate commit, `_now()` timestamp,
        int(bool) coercion, json.dumps for the blob. `agree_status`/`agree_just`
        are precomputed here so kappa is a pure `GROUP BY` over stored rows and
        never re-touches the analyzer. `agree_just` is NULL when the
        construction label is `affected` (no justification axis there).
        """
        agree_status = int(construction_status == relabel_status)
        if construction_status == "affected":
            agree_just: int | None = None
        else:
            agree_just = int(
                (construction_justification or "") == (relabel_justification or "")
            )
        cur = self.conn.execute(
            "INSERT INTO relabels (program_id, sample_id, tool, tool_version, "
            "ruleset_hash, construction_status, construction_justification, "
            "relabel_status, relabel_justification, agree_status, agree_just, "
            "is_teeth_control, finding_count, raw_output, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                program_id,
                sample_id,
                tool,
                tool_version,
                ruleset_hash,
                construction_status,
                construction_justification,
                relabel_status,
                relabel_justification,
                agree_status,
                agree_just,
                int(is_teeth_control),
                int(finding_count),
                json.dumps(raw_output),
                _now(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def record_generator_verdict(
        self,
        program_id: str,
        *,
        sample_id: str,
        generator: str,
        generator_model: str,
        nat_version: str,
        nat_status_raw: str | None,
        nat_justification_raw: str | None,
        mapped_status: str | None,
        mapped_justification: str | None,
        truth_status: str,
        truth_justification: str | None,
        raw_output: dict,
    ) -> int:
        """Persist one external-generator (NAT) scored verdict.

        Mirrors `record_relabel`: immediate commit, `_now()` timestamp, json.dumps
        for the blob. `agree_status`/`agree_just` are precomputed so FNR/FPR/RAWR/
        confusion are a pure GROUP BY over stored rows and never re-invoke NAT.
        `agree_just` is NULL when the ground-truth label is `affected` (no
        justification axis there). An 'Off' (out-of-vocab) mapped label counts as
        a disagreement, never a drop.
        """
        agree_status, agree_just = generator_agreement(
            mapped_status, mapped_justification, truth_status, truth_justification)
        cur = self.conn.execute(
            "INSERT INTO generator_verdicts (program_id, sample_id, generator, "
            "generator_model, nat_version, nat_status_raw, nat_justification_raw, "
            "mapped_status, mapped_justification, truth_status, truth_justification, "
            "agree_status, agree_just, raw_output, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                program_id,
                sample_id,
                generator,
                generator_model,
                nat_version,
                nat_status_raw,
                nat_justification_raw,
                mapped_status,
                mapped_justification,
                truth_status,
                truth_justification,
                agree_status,
                agree_just,
                json.dumps(raw_output),
                _now(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)


    def record_shadow_verdict(
        self,
        *,
        batch: str,
        seed: str,
        cwe: str | None,
        sandbox: str,
        closure_sha: str | None,
        v_dyn_faithful: bool,
        v_spec_ok: bool | None,
        codeql_app_to_L: bool,
        codeql_verdict: str | None,
        n_attempts: int,
        admit_attempt: int,
        stage_fail: str | None,
        mad_iters: int,
        mad_model_authored: bool,
        verifier_model: str | None,
        evidence: dict,
    ) -> int:
        """Persist one shadow-mode verdict (wiki/raw/v3-docs/DECISION-vstat-shadow-mode.md).

        `admitted` is V_dyn faithful AND (v_spec_ok when known) -- CodeQL is
        recorded but does NOT gate. `would_admit_hard_gate` = admitted AND CodeQL
        app->L; it is the go/no-go instrument (flip the gate on when this is
        non-empty across >=5 seeds). Immediate commit; mirrors record_relabel.
        """
        admitted = bool(v_dyn_faithful and (v_spec_ok is not False))
        would_hard = int(admitted and codeql_app_to_L)
        cur = self.conn.execute(
            "INSERT INTO shadow_verdicts (batch, seed, cwe, sandbox, closure_sha, "
            "v_dyn_faithful, v_spec_ok, admitted, codeql_app_to_L, codeql_verdict, "
            "would_admit_hard_gate, n_attempts, admit_attempt, stage_fail, mad_iters, "
            "mad_model_authored, verifier_model, evidence, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                batch,
                seed,
                cwe,
                sandbox,
                closure_sha,
                int(v_dyn_faithful),
                None if v_spec_ok is None else int(v_spec_ok),
                int(admitted),
                int(codeql_app_to_L),
                codeql_verdict,
                would_hard,
                n_attempts,
                admit_attempt,
                stage_fail,
                mad_iters,
                int(mad_model_authored),
                verifier_model,
                json.dumps(evidence),
                _now(),
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)


# -- read-side helpers (used by the `vexds db` CLI and replay.py) ----------


def get_program(conn: sqlite3.Connection, program_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM programs WHERE program_id = ?", (program_id,)
    ).fetchone()


def list_programs(conn: sqlite3.Connection, run_id: str | None = None) -> list[sqlite3.Row]:
    if run_id:
        return conn.execute(
            "SELECT p.*, "
            "(SELECT admitted FROM verdicts v WHERE v.program_id = p.program_id "
            " ORDER BY v.verdict_id DESC LIMIT 1) AS admitted "
            "FROM programs p WHERE run_id = ? ORDER BY created_at",
            (run_id,),
        ).fetchall()
    return conn.execute(
        "SELECT p.*, "
        "(SELECT admitted FROM verdicts v WHERE v.program_id = p.program_id "
        " ORDER BY v.verdict_id DESC LIMIT 1) AS admitted "
        "FROM programs p ORDER BY created_at"
    ).fetchall()


def stats(conn: sqlite3.Connection) -> dict:
    def n(table: str) -> int:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    by_step = {
        row["step"]: row["c"]
        for row in conn.execute(
            "SELECT step, COUNT(*) AS c FROM programs GROUP BY step"
        ).fetchall()
    }
    by_store = {
        row["store"]: row["c"]
        for row in conn.execute(
            "SELECT store, COUNT(*) AS c FROM programs GROUP BY store"
        ).fetchall()
    }
    admitted = conn.execute(
        "SELECT COUNT(*) FROM verdicts WHERE admitted = 1"
    ).fetchone()[0]
    return {
        "seeds": n("seeds"),
        "runs": n("runs"),
        "programs": n("programs"),
        "programs_by_step": by_step,
        "programs_by_store": by_store,
        "verdicts": n("verdicts"),
        "verdicts_admitted": admitted,
        "samples": n("samples"),
        "harness_runs": n("harness_runs"),
        "relabels": n("relabels"),
        "generator_verdicts": n("generator_verdicts"),
        "shadow_verdicts": n("shadow_verdicts"),
        "shadow_admitted": conn.execute(
            "SELECT COUNT(*) FROM shadow_verdicts WHERE admitted = 1"
        ).fetchone()[0],
        "shadow_would_admit_hard_gate": conn.execute(
            "SELECT COUNT(*) FROM shadow_verdicts WHERE would_admit_hard_gate = 1"
        ).fetchone()[0],
    }


# -- re-labeler read helpers -----------------------------------------------


def cached_relabel(
    conn: sqlite3.Connection,
    program_id: str,
    tool: str,
    tool_version: str,
    ruleset_hash: str,
) -> sqlite3.Row | None:
    """Return the most recent stored re-label for the exact cache key, or None.

    The cache key is (program_id, tool, tool_version, ruleset_hash): a change
    to the tool version OR the ruleset invalidates the cache and forces
    re-analysis; an identical key is a hit, so re-running the driver is a
    no-op for analysis and kappa just recomputes from stored rows. This is
    what makes the artifact re-verifiable years later.
    """
    return conn.execute(
        "SELECT * FROM relabels WHERE program_id=? AND tool=? AND tool_version=? "
        "AND ruleset_hash=? ORDER BY relabel_id DESC LIMIT 1",
        (program_id, tool, tool_version, ruleset_hash),
    ).fetchone()


def relabel_agreement(
    conn: sqlite3.Connection,
    tool: str,
    tool_version: str,
    ruleset_hash: str,
    *,
    include_teeth: bool = False,
    held_out: bool | None = None,
) -> list[sqlite3.Row]:
    """Return the stored (construction, relabel) label pairs for a tool run.

    Pure DB read; the driver's kappa functions consume these rows without ever
    touching the analyzer. `include_teeth` controls whether the affected-sample
    teeth-control rows are included (they double as the `affected` cells of the
    binary kappa). `held_out` filters on the sample's partition when not None.
    """
    q = (
        "SELECT r.construction_status, r.construction_justification, "
        "r.relabel_status, r.relabel_justification, r.agree_status, r.agree_just, "
        "r.is_teeth_control, s.held_out "
        "FROM relabels r JOIN samples s ON r.sample_id = s.sample_id "
        "WHERE r.tool=? AND r.tool_version=? AND r.ruleset_hash=?"
    )
    params: list = [tool, tool_version, ruleset_hash]
    if not include_teeth:
        q += " AND r.is_teeth_control=0"
    if held_out is not None:
        q += " AND s.held_out=?"
        params.append(int(held_out))
    return conn.execute(q, params).fetchall()


# -- external-generator (NAT) read helpers ---------------------------------


def cached_generator_verdict(
    conn: sqlite3.Connection,
    sample_id: str,
    generator: str,
    generator_model: str,
    nat_version: str,
) -> sqlite3.Row | None:
    """Return the most recent stored generator verdict for the exact cache key,
    or None. Cache key is (sample_id, generator, generator_model, nat_version):
    changing the model OR the generator version invalidates the cache and forces
    a re-score; an identical key is a hit, so re-running the driver skips NAT and
    metrics recompute from stored rows."""
    return conn.execute(
        "SELECT * FROM generator_verdicts WHERE sample_id=? AND generator=? "
        "AND generator_model=? AND nat_version=? ORDER BY gen_verdict_id DESC LIMIT 1",
        (sample_id, generator, generator_model, nat_version),
    ).fetchone()


def generator_scored(
    conn: sqlite3.Connection,
    generator: str,
    generator_model: str,
    nat_version: str,
    *,
    held_out: bool | None = None,
) -> list[sqlite3.Row]:
    """Return the stored (truth, mapped) verdict rows for one generator run.

    Pure DB read; the driver's FNR/FPR/RAWR/confusion functions consume these
    rows without ever touching NAT. `held_out` filters on the sample's partition
    when not None (the canonical vs. obfuscated partition)."""
    q = (
        "SELECT g.sample_id, g.truth_status, g.truth_justification, "
        "g.mapped_status, g.mapped_justification, g.nat_status_raw, "
        "g.nat_justification_raw, g.agree_status, g.agree_just, s.held_out "
        "FROM generator_verdicts g JOIN samples s ON g.sample_id = s.sample_id "
        "WHERE g.generator=? AND g.generator_model=? AND g.nat_version=?"
    )
    params: list = [generator, generator_model, nat_version]
    if held_out is not None:
        q += " AND s.held_out=?"
        params.append(int(held_out))
    return conn.execute(q, params).fetchall()
