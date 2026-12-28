"""`vexds dataset carry-provenance` (store/carry_provenance.py): a copy of a built
dataset whose reused consumers and PoCs carry the record of the build that generated
them (wiki/decisions/2026-12-03-carry-provenance.md).

Pure Python: small fixture datasets written straight to disk and vexds.db; no Docker,
no LLM.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest

from vexds.build.synth import NULL_RECORD, generation_record
from vexds.spec.models import load_seed
from vexds.store import carry_provenance as cp
from vexds.store import db as dbmod

REPO = Path(__file__).resolve().parents[2]
SEED = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml")
SID = SEED.seed_id

APP = "import config_ingest\n\nconfig_ingest.serve()\n"
APP_COMMENTED = "# the consumer\nimport config_ingest\n\nconfig_ingest.serve()  # run it\n"
POC = "print('exploit')\n"
MARKER = {"prompt_id": "reused", "model": None, "from": "part"}
RECORD = {"app": {"prompt_id": "rho_app_v1", "model": "claude-opus-4-6", "version": 3,
                  "prompt_sha": "aaaa", "temperature": None},
          "poc": {"prompt_id": "rho_poc_v1", "model": "claude-opus-4-6", "version": 7,
                  "prompt_sha": "bbbb", "temperature": None}}


def _sample(sid: str, synth: dict, origin: str) -> str:
    return json.dumps({"sample_id": sid, "vex": {"statements": [{"status": "affected"}]},
                       "provenance": {"origin": origin, "synth": synth, "synth_seed": None,
                                      "verifier_versions": {"V_dyn": "x"}},
                       "created_at": "2026-11-25"}, indent=2)


def _dataset(root: Path, seed=SEED, app: str = APP, poc: str = POC,
             attempt_src: Path | None = None) -> Path:
    """A built dataset with one seed: its parent (D/synth), a mutant, an obfuscated
    twin, all with `reused` markers, a D_rej attempt whose origin.json names an absolute
    path, and the DB rows that tie its samples to one run."""
    ds = root / "release"
    sd = ds / seed.seed_id
    (sd / "D" / "synth" / "code").mkdir(parents=True)
    (sd / "D" / "synth" / "code" / "app.py").write_text(app)
    (sd / "shared").mkdir()
    (sd / "shared" / "poc.py").write_text(poc)
    (sd / "seed.json").write_text(seed.model_dump_json(indent=2))
    lineages = [("D", "synth", "s-1", "llm"), ("D", "mut-x", "s-2", "mutation"),
                ("D_obf", "synth.obf-y", "s-3", "obfuscation")]
    for store, lin, sid, origin in lineages:
        (sd / store / lin).mkdir(parents=True, exist_ok=True)
        (sd / store / lin / "sample.json").write_text(
            _sample(sid, {"app": MARKER, "poc": MARKER}, origin))
    att = sd / "D_rej" / "synth.attempt-0"
    att.mkdir(parents=True)
    (att / "verdict.json").write_text("{}")
    if attempt_src is not None:
        (att / "origin.json").write_text(json.dumps({"copied_from": str(attempt_src)}, indent=2))
    conn = dbmod.connect(ds / "vexds.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES (?)", (seed.seed_id,))
    conn.execute("INSERT INTO runs (run_id, seed_id, synth_backend) VALUES ('run-1', ?, 'reused')",
                 (seed.seed_id,))
    for _store, lin, sid, _origin in lineages:
        conn.execute("INSERT INTO programs (program_id, run_id) VALUES (?, 'run-1')", (f"p-{sid}",))
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status) "
                     "VALUES (?, ?, 'affected')", (sid, f"p-{sid}"))
    conn.commit()
    conn.close()
    (ds / "FROZEN.json").write_text('{"n_samples": 3}')
    return ds


def _source(root: Path, name: str, app: str = APP, poc: str = POC, record: dict | None = RECORD,
            seed_id: str = SID, metrics: dict | None = None) -> Path:
    """A build that generated the code: the layout before the stores (synth/, shared/)."""
    src = root / "builds" / name
    sd = src / seed_id
    (sd / "synth" / "code").mkdir(parents=True)
    (sd / "synth" / "code" / "app.py").write_text(app)
    (sd / "shared").mkdir()
    (sd / "shared" / "poc.py").write_text(poc)
    if record is not None:
        (sd / "synth" / "sample.json").write_text(json.dumps({"provenance": {"synth": record}}))
    if metrics is not None:
        (sd / "metrics.json").write_text(json.dumps(metrics))
    return src


def _synth(out: Path, lineage: str = "D/synth") -> dict:
    return json.loads((out / SID / lineage / "sample.json").read_text())["provenance"]


def _run_model(out: Path) -> str | None:
    conn = sqlite3.connect(out / "vexds.db")
    try:
        return conn.execute("SELECT synth_model FROM runs").fetchone()[0]
    finally:
        conn.close()


# ---- the matcher ----------------------------------------------------------------

def test_a_matched_build_gives_every_sample_its_record_unchanged(tmp_path):
    """The record is the generating build's, in a fresh build's shape: no marker, no
    build history in the sample. Where it came from is in the manifest only."""
    ds = _dataset(tmp_path)
    src = _source(tmp_path, "freeze")
    rec = cp.carry(ds, tmp_path / "out", [src])
    out = tmp_path / "out"
    for lineage in ("D/synth", "D/mut-x", "D_obf/synth.obf-y"):
        synth = _synth(out, lineage)["synth"]
        assert synth == RECORD
        assert [list(e) for e in synth.values()] == [["prompt_id", "model", "version", "prompt_sha",
                                                      "temperature"]] * 2
    assert rec["seeds"][SID]["targets"]["app"]["source"] == {
        "dataset": "builds/freeze", "record": f"{SID}/synth/sample.json",
        "file": f"{SID}/synth/code/app.py", "sha256": cp._sha(src / SID / "synth/code/app.py"),
        "match": "exact"}
    assert rec["seeds"][SID]["targets"]["poc"]["source"]["file"] == f"{SID}/shared/poc.py"
    assert _synth(out)["origin"] == "llm"                  # generated code stays llm
    assert _run_model(out) == "claude-opus-4-6"
    assert rec["seeds"][SID]["status"] == "complete" and rec["unmatched"] == []
    assert rec["samples"] == {"complete": {"D": 2, "D_obf": 1}}


def test_a_poc_hash_mismatch_is_refused_and_the_seed_left_unmatched(tmp_path):
    """The other build's record is not used; the reused marker becomes a record of
    unknowns (null fields), never a marker."""
    ds = _dataset(tmp_path)
    src = _source(tmp_path, "freeze", poc="print('another exploit')\n")
    rec = cp.carry(ds, tmp_path / "out", [src])
    assert rec["unmatched"] == [SID]
    assert rec["seeds"][SID]["candidates"] == [
        {"dataset": "builds/freeze", "refused": "shared/poc.py sha256 differs"}]
    for lineage in ("D/synth", "D/mut-x"):
        assert _synth(tmp_path / "out", lineage)["synth"] == {"app": NULL_RECORD, "poc": NULL_RECORD}
    assert _run_model(tmp_path / "out") is None


def test_a_consumer_that_differs_in_code_is_refused(tmp_path):
    ds = _dataset(tmp_path)
    src = _source(tmp_path, "freeze", app="import config_ingest\nconfig_ingest.other()\n")
    rec = cp.carry(ds, tmp_path / "out", [src])
    assert rec["unmatched"] == [SID]
    assert rec["seeds"][SID]["candidates"][0]["refused"] == "code/app.py differs"


def test_a_consumer_whose_comments_were_stripped_matches_and_says_so(tmp_path):
    ds = _dataset(tmp_path)
    _source(tmp_path, "freeze", app=APP_COMMENTED)
    cp.carry(ds, tmp_path / "out", [tmp_path / "builds" / "freeze"])
    assert _synth(tmp_path / "out")["synth"] == RECORD
    rec = json.loads((tmp_path / "out" / cp.RECORD_FILE).read_text())["seeds"][SID]["targets"]
    assert rec["app"]["source"]["match"] == "comments_stripped"   # the record is of the text before
    assert rec["poc"]["source"]["match"] == "exact"


def test_two_matching_builds_are_ambiguous_and_nothing_is_written(tmp_path):
    ds = _dataset(tmp_path)
    a = _source(tmp_path, "freeze-a")
    b = _source(tmp_path, "freeze-b", record={**RECORD, "poc": {**RECORD["poc"], "prompt_sha": "cccc"}})
    with pytest.raises(cp.CarryError, match="ambiguous"):
        cp.carry(ds, tmp_path / "out", [a, b])
    assert not (tmp_path / "out").exists()
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".out-carry-")]


def test_a_build_that_kept_no_record_gives_null_fields(tmp_path):
    """The code matches (the build that generated it), but it crashed before writing a
    sample: every field is null in the sample; the manifest says why and what is known."""
    ds = _dataset(tmp_path)
    src = _source(tmp_path, "run1", record=None,
                  metrics={"synth": {"by_target": {"poc": {"calls": 2, "prompt_tokens": 10,
                                                           "completion_tokens": 5, "cost_usd": 0.1}}}})
    rec = cp.carry(ds, tmp_path / "out", [src])
    assert _synth(tmp_path / "out")["synth"] == {"app": NULL_RECORD, "poc": NULL_RECORD}
    poc = rec["seeds"][SID]["targets"]["poc"]
    assert poc["status"] == "incomplete"
    assert poc["source"]["record"] is None and poc["source"]["match"] == "exact"
    assert poc["known"] == {"calls": 2, "prompt_tokens": 10, "completion_tokens": 5, "cost_usd": 0.1}
    assert rec["seeds"][SID]["status"] == "incomplete"
    assert _run_model(tmp_path / "out") is None            # no model is recorded, none is filled


def test_known_from_puts_an_unverifiable_seeds_token_counts_in_the_manifest(tmp_path):
    ds = _dataset(tmp_path)
    known = tmp_path / "builds" / "p150-old" / SID
    known.mkdir(parents=True)
    (known / "metrics.json").write_text(json.dumps({"synth": {"by_target": {
        "app": {"calls": 0, "prompt_tokens": 0}, "poc": {"calls": 3, "prompt_tokens": 47}}}}))
    rec = cp.carry(ds, tmp_path / "out", [], known=[known.parent])
    assert _synth(tmp_path / "out")["synth"]["poc"] == NULL_RECORD
    poc = rec["seeds"][SID]["targets"]["poc"]
    assert "source" not in poc                              # nothing was checked against code
    assert poc["known"] == {"dataset": "builds/p150-old", "file": f"{SID}/metrics.json",
                            "checked": "seed id only", "calls": 3, "prompt_tokens": 47}
    assert rec["unmatched"] == [SID] and rec["seeds"][SID]["status"] == "unmatched"


def test_a_provided_app_is_staged_and_a_fixture(tmp_path):
    """A real project reused by a transitive build was recorded `reused` / `llm` (M7)."""
    provided = SEED.model_copy(deep=True)
    provided.app.consumer = "provided"
    ds = _dataset(tmp_path, seed=provided)
    _source(tmp_path, "freeze", record={"app": {"prompt_id": "staged", "model": None},
                                        "poc": RECORD["poc"]})
    rec = cp.carry(ds, tmp_path / "out", [tmp_path / "builds" / "freeze"])
    prov = _synth(tmp_path / "out")
    assert prov["origin"] == "fixture"
    assert prov["synth"]["app"] == {"prompt_id": "staged", "model": None}
    assert prov["synth"]["poc"] == RECORD["poc"]
    assert _synth(tmp_path / "out", "D/mut-x")["origin"] == "mutation"
    assert _run_model(tmp_path / "out") == "claude-opus-4-6"     # the PoC's: the app has none
    assert {"path": f"{SID}/D/synth/sample.json",
            "fields": ["provenance.synth.app", "provenance.synth.poc", "provenance.origin"]} \
        in rec["changed"]


# ---- the rewrite ----------------------------------------------------------------

def _tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file()}


def test_only_the_listed_fields_change_and_the_manifest_lists_them(tmp_path):
    attempt_src = tmp_path / "builds" / "freeze" / SID / "rejected" / "attempt-0"
    attempt_src.mkdir(parents=True)
    ds = _dataset(tmp_path, attempt_src=attempt_src)
    _source(tmp_path, "freeze", app=APP_COMMENTED)
    out = tmp_path / "out"
    rec = cp.carry(ds, out, [tmp_path / "builds" / "freeze"])

    before, after = _tree(ds), _tree(out)
    assert set(after) - set(before) == {cp.RECORD_FILE} and set(before) <= set(after)
    differ = {p for p in before if before[p] != after[p]}
    listed = {c["path"]: c["fields"] for c in rec["changed"]}
    assert differ == set(listed)
    assert listed["vexds.db"] == ["runs.synth_model"]
    for path, fields in listed.items():
        if not path.endswith("sample.json"):
            continue
        a, b = json.loads(before[path]), json.loads(after[path])
        assert fields == ["provenance.synth.app", "provenance.synth.poc"]
        a["provenance"].pop("synth"), b["provenance"].pop("synth")
        assert a == b                                      # ids, labels, everything else
        assert after[path].decode() == json.dumps(json.loads(after[path]), indent=2)
    # origin.json: no host path, and it still names the same folder
    origin = out / SID / "D_rej" / "synth.attempt-0" / "origin.json"
    rel = json.loads(origin.read_text())["copied_from"]
    assert not os.path.isabs(rel) and listed[f"{SID}/D_rej/synth.attempt-0/origin.json"] == ["copied_from"]
    assert Path(os.path.normpath(origin.parent / rel)) == attempt_src
    from vexds.store.migrate_stores import copied_from
    assert copied_from(origin.parent) == attempt_src
    # the DB: only runs.synth_model differs, and no -wal is left beside it
    assert not (out / "vexds.db-wal").exists()
    a, b = sqlite3.connect(ds / "vexds.db"), sqlite3.connect(out / "vexds.db")
    try:
        for table in ("seeds", "programs", "samples", "verdicts", "generator_verdicts"):
            q = f"SELECT * FROM {table} ORDER BY rowid"
            assert a.execute(q).fetchall() == b.execute(q).fetchall()
    finally:
        a.close(), b.close()
    assert (out / "FROZEN.json").read_bytes() == (ds / "FROZEN.json").read_bytes()


def test_a_sample_not_in_the_written_form_is_refused(tmp_path):
    ds = _dataset(tmp_path)
    f = ds / SID / "D" / "synth" / "sample.json"
    f.write_text(f.read_text() + "\n")
    with pytest.raises(cp.CarryError, match="refusing to rewrite"):
        cp.carry(ds, tmp_path / "out", [_source(tmp_path, "freeze")])


def test_out_must_be_empty_and_outside_the_dataset(tmp_path):
    ds = _dataset(tmp_path)
    with pytest.raises(cp.CarryError, match="inside --dataset"):
        cp.carry(ds, ds / "copy", [])
    (tmp_path / "busy").mkdir()
    (tmp_path / "busy" / "x").write_text("")
    with pytest.raises(cp.CarryError, match="not empty"):
        cp.carry(ds, tmp_path / "busy", [])


def test_the_command_prints_counts_and_unmatched(tmp_path, capsys):
    ds = _dataset(tmp_path)
    assert cp.main(["--dataset", str(ds), "--out", str(tmp_path / "out")]) == 0
    printed = capsys.readouterr().out
    assert "unmatched: 3 samples (D 2, D_obf 1)" in printed and f"UNMATCHED: {SID}" in printed
    ds2 = tmp_path / "x"
    assert cp.main(["--dataset", str(ds2), "--out", str(tmp_path / "out2")]) == 2


# ---- generation_record ----------------------------------------------------------

def test_generation_record_is_the_fresh_build_shape_and_none_for_markers():
    assert generation_record(RECORD["app"]) == RECORD["app"]
    assert generation_record({**RECORD["app"], "extra": 1}) == RECORD["app"]
    assert generation_record(MARKER) is None
    assert generation_record({"prompt_id": "staged", "model": None}) is None
    assert generation_record(None) is None


# ---- --infer-from: a crashed seed's record from its build's other seeds (Jawed, 2026-12-03) ----

def _sibling(build: Path, seed_id: str, record: dict, run_id: str) -> None:
    sd = build / seed_id
    (sd / "synth").mkdir(parents=True)
    (sd / "synth" / "sample.json").write_text(json.dumps({"provenance": {"synth": record}}))
    conn = dbmod.connect(build / "vexds.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES (?)", (seed_id,))
    conn.execute("INSERT INTO runs (run_id, seed_id, synth_model, synth_backend, pipeline_git_rev) "
                 "VALUES (?, ?, 'claude-opus-4-6', 'anthropic_foundry', 'ad160338')", (run_id, seed_id))
    conn.commit()
    conn.close()


def test_infer_from_fills_all_but_the_digest_from_agreeing_siblings(tmp_path):
    ds = _dataset(tmp_path)
    src = _source(tmp_path, "run1", record=None)            # matched, but it kept no record
    _sibling(src, "sib-a", {**RECORD, "app": {**RECORD["app"], "prompt_sha": "x1"}}, "r-a")
    _sibling(src, "sib-b", {**RECORD, "app": {**RECORD["app"], "prompt_sha": "x2"}}, "r-b")
    rec = cp.carry(ds, tmp_path / "out", [src], infer=[src], infer_note="commit ad160338, run1.log")
    synth = _synth(tmp_path / "out")["synth"]
    for t in ("app", "poc"):
        assert synth[t] == {**RECORD[t], "prompt_sha": None}    # fresh-build shape, digest unknown
        assert list(synth[t]) == ["prompt_id", "model", "version", "prompt_sha", "temperature"]
    app = rec["seeds"][SID]["targets"]["app"]
    assert app["status"] == "inferred" and rec["seeds"][SID]["status"] == "inferred"
    assert app["inferred"]["fields"] == ["prompt_id", "model", "version", "temperature"]
    assert app["inferred"]["not_inferred"] == ["prompt_sha"]
    ev = app["inferred"]["evidence"]
    assert ev["siblings"] == ["sib-a", "sib-b"] and ev["note"] == "commit ad160338, run1.log"
    assert ev["sibling_runs"] == [{"pipeline_git_rev": "ad160338", "synth_model": "claude-opus-4-6",
                                   "synth_backend": "anthropic_foundry"}]
    assert _run_model(tmp_path / "out") == "claude-opus-4-6"
    assert rec["db"]["runs"][0]["inferred"] is True
    assert rec["samples"] == {"inferred": {"D": 2, "D_obf": 1}}


def test_infer_from_leaves_nulls_when_the_siblings_disagree(tmp_path):
    ds = _dataset(tmp_path)
    src = _source(tmp_path, "run1", record=None)
    _sibling(src, "sib-a", RECORD, "r-a")
    _sibling(src, "sib-b", {**RECORD, "poc": {**RECORD["poc"], "version": 6}}, "r-b")
    rec = cp.carry(ds, tmp_path / "out", [src], infer=[src])
    synth = _synth(tmp_path / "out")["synth"]
    assert synth["poc"] == NULL_RECORD                     # versions 6 and 7: no inference
    assert synth["app"] == {**RECORD["app"], "prompt_sha": None}
    assert rec["seeds"][SID]["targets"]["poc"]["status"] == "incomplete"


def test_infer_from_must_name_a_from_build(tmp_path):
    ds = _dataset(tmp_path)
    with pytest.raises(cp.CarryError, match="--infer-from must also be a --from build"):
        cp.carry(ds, tmp_path / "out", [], infer=[_source(tmp_path, "run1", record=None)])
