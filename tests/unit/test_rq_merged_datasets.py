"""`vexds report rq2/rq3/rq3-flips` with a repeated --dataset (merged populations).

Marginal scopes: build_metrics on the union of every dataset's rows.
Paired flips: twins pair inside their own DB, counts are summed, and the
Wilson CI and McNemar are recomputed from the sums.
One --dataset: the same JSON and console output as the code before --dataset
became repeatable (golden files made with #157 at 23d76639), plus only the
n_excluded_unadmitted fields, on a fixture with no unadmitted rows.
Unadmitted rows (truth under_investigation) leave every metric and every pair.
"""

import json
from pathlib import Path

import pytest

from vexds.evaluate.generators.registry import GeneratorSpec
from vexds.evaluate.metrics import rq2, rq3, rq3_flips
from vexds.evaluate.stats import mcnemar, rate
from vexds.store import db as dbmod

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "rq_metrics"
PLACEHOLDER = "<DATASET>"

SPEC = GeneratorSpec(
    name="nat-test", tool="nat", enabled=True, frozen=False,
    generator="nat", generator_model="test-model", generator_version="v-test",
    metrics_suffix="", env={}, nothink_proxy=False, blueprint_commit=None,
    provenance={"note": "unit-test spec"},
)

NIEP = "vulnerable_code_not_in_execute_path"
CNP = "component_not_present"

# (program_id, parent_program_id, held_out, truth_status, truth_just,
#  mapped_status, mapped_just); mapped_status None = no generator verdict stored.
# Both datasets reuse the SAME program ids with different verdicts, so a join
# across DBs would change the paired flips.
DATASET_A = [
    ("p1", None, 0, "affected", None, "affected", None),
    ("p2", None, 0, "not_affected", NIEP, "not_affected", NIEP),
    ("p3", None, 0, "affected", None, "Off", "Off"),
    ("p4", None, 0, "not_affected", NIEP, "not_affected", CNP),
    ("p5", None, 0, "affected", None, None, None),          # unscored parent
    ("t1", "p1", 1, "affected", None, "not_affected", NIEP),  # masking
    ("t2", "p2", 1, "not_affected", NIEP, "affected", None),  # false alarm
    ("t3", "p3", 1, "affected", None, "affected", None),      # Off -> affected
    ("t4", "p4", 1, "not_affected", NIEP, "not_affected", NIEP),  # no flip
    ("t5", "p5", 1, "affected", None, "affected", None),      # unmatched
]
DATASET_B = [
    ("p1", None, 0, "affected", None, "affected", None),
    ("p2", None, 0, "affected", None, "affected", None),
    ("p3", None, 0, "not_affected", CNP, "affected", None),
    ("t1", "p1", 1, "affected", None, "not_affected", CNP),   # masking
    ("t2", "p2", 1, "affected", None, "not_affected", NIEP),  # masking
    ("t3", "p3", 1, "not_affected", CNP, "Off", "Off"),       # affected -> Off
    ("t4", "p1", 1, "affected", None, "affected", None),      # no flip
]


def make_dataset(root: Path, name: str, programs) -> Path:
    ds = root / name
    conn = dbmod.connect(ds / "vexds.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES ('s1')")
    conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('r1', 's1')")
    for pid, parent, held_out, ts, tj, ms, mj in programs:
        conn.execute("INSERT INTO programs (program_id, run_id, parent_program_id) "
                     "VALUES (?, 'r1', ?)", (pid, parent))
        sid = f"{name}-{pid}"
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, "
                     "justification, held_out) VALUES (?, ?, ?, ?, ?)",
                     (sid, pid, ts, tj, held_out))
        if ms is None:
            continue
        conn.execute(
            "INSERT INTO generator_verdicts (program_id, sample_id, generator, "
            "generator_model, nat_version, mapped_status, mapped_justification, "
            "truth_status, truth_justification, agree_status, agree_just) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, sid, SPEC.generator, SPEC.generator_model, SPEC.generator_version,
             ms, mj, ts, tj, int(ms == ts), None if ts == "affected" else int(mj == tj)))
    conn.commit()
    conn.close()
    return ds


@pytest.fixture(autouse=True)
def _spec(monkeypatch):
    # main() resolves --generator through the registry; use the test spec.
    monkeypatch.setattr(rq2, "resolve_spec", lambda name: SPEC)


@pytest.fixture
def two(tmp_path):
    return (make_dataset(tmp_path, "dsA", DATASET_A),
            make_dataset(tmp_path, "dsB", DATASET_B))


def _rows(ds: Path, held_out):
    conn = dbmod.connect(ds / "vexds.db")
    rows = dbmod.generator_scored(conn, SPEC.generator, SPEC.generator_model,
                                  SPEC.generator_version, held_out=held_out)
    conn.close()
    return rows


def _flips(ds: Path) -> dict:
    conn = dbmod.connect(ds / "vexds.db")
    out = rq3_flips.paired_flips(conn, SPEC)
    conn.close()
    return out


def test_merged_marginal_scopes_are_build_metrics_on_the_union(two, tmp_path):
    a, b = two
    out = rq2.write_metrics([a, b], mode="both", out=tmp_path / "m.json", spec=SPEC)
    got = json.loads(out.read_text())

    assert got["dataset"] == f"{a} + {b}"
    assert got["datasets"] == [str(a), str(b)]
    for scope, held_out in (("canonical", False), ("held_out", True), ("combined", None)):
        expected = rq2.build_metrics(_rows(a, held_out) + _rows(b, held_out))
        assert got["scopes"][scope] == json.loads(json.dumps(expected)), scope

    # The raw counts add up across the two datasets.
    single = {}
    for ds in (a, b):
        p = rq2.write_metrics(ds, mode="both", out=tmp_path / f"{ds.name}.json", spec=SPEC)
        single[ds.name] = json.loads(p.read_text())["scopes"]
    for scope in ("canonical", "held_out", "combined"):
        m, sa, sb = got["scopes"][scope], single["dsA"][scope], single["dsB"][scope]
        assert m["n"] == sa["n"] + sb["n"]
        for key in ("n_truth_affected", "pred_not_affected", "pred_off"):
            assert m["fnr_split"][key] == sa["fnr_split"][key] + sb["fnr_split"][key]
        for metric in ("status_accuracy", "fnr", "fpr"):
            num = sum(int(s[metric]["raw"].split("/")[0]) for s in (sa, sb))
            den = sum(int(s[metric]["raw"].split("/")[1]) for s in (sa, sb))
            assert m[metric]["raw"] == f"{num}/{den}"
    assert got["scopes"]["canonical"]["n"] == 4 + 3
    assert got["scopes"]["held_out"]["n"] == 5 + 4


def test_merged_flips_sum_counts_and_rerun_mcnemar(two, tmp_path):
    a, b = two
    fa, fb = _flips(a), _flips(b)
    # Pairs stay inside each DB: A has 4 pairs (t5's parent is unscored), B has 4.
    assert (fa["n_pairs"], fa["n_unmatched_excluded"]) == (4, 1)
    assert (fb["n_pairs"], fb["n_unmatched_excluded"]) == (4, 0)

    metrics = tmp_path / "m.json"
    rq3.main(["--dataset", str(a), "--dataset", str(b), "--out", str(metrics)])
    pf = json.loads(metrics.read_text())["paired_flips"]

    assert pf["n_pairs"] == fa["n_pairs"] + fb["n_pairs"] == 8
    assert pf["n_unmatched_excluded"] == 1
    flips = sum(int(f["flip_rate"]["raw"].split("/")[0]) for f in (fa, fb))
    assert pf["flip_rate"] == rate(flips, 8)
    keys = set(fa["directions"]) | set(fb["directions"])
    assert pf["directions"] == {k: fa["directions"].get(k, 0) + fb["directions"].get(k, 0)
                                for k in keys}
    assert pf["masking_flips"] == 1 + 2
    assert pf["false_alarm_flips"] == 1 + 0
    # McNemar on the SUMMED discordant pairs (b=3, c=1), not per-dataset stats.
    assert pf["mcnemar_masking_vs_false_alarm"] == mcnemar(3, 1)
    assert pf["datasets"] == [str(a), str(b)]
    assert [d["n_pairs"] for d in pf["per_dataset"]] == [4, 4]
    assert {f["dataset"] for f in pf["flipped_samples"]} == {str(a), str(b)}
    assert len(pf["flipped_samples"]) == flips


def test_rq3_flips_merges_into_given_metrics(two, tmp_path):
    a, b = two
    metrics = tmp_path / "m.json"
    rq2.main(["--dataset", str(a), "--dataset", str(b), "--both", "--out", str(metrics)])
    rq3_flips.merge_into([a, b], metrics, spec=SPEC)
    assert json.loads(metrics.read_text())["paired_flips"]["n_pairs"] == 8


def _normalized(path: Path, ds: Path) -> str:
    return path.read_text().replace(str(ds), PLACEHOLDER)


def _golden_plus_exclusion_fields(name: str) -> str:
    """The pre-change golden JSON with the n_excluded_unadmitted fields (all 0)
    added where the new code writes them; nothing else may differ."""
    old = json.loads((GOLDEN / name).read_text())
    assert (GOLDEN / name).read_text() == json.dumps(old, indent=2)
    old["definitions"]["n_excluded_unadmitted"] = rq2_definition()
    for scope, m in old["scopes"].items():
        old["scopes"][scope] = {k: v for k, v in m.items() if k != "n"}
        old["scopes"][scope] = {"n": m["n"], "n_excluded_unadmitted": 0, **old["scopes"][scope]}
    if "paired_flips" in old:
        pf = {}
        for k, v in old["paired_flips"].items():
            pf[k] = v
            if k == "n_unmatched_excluded":
                pf["n_excluded_unadmitted"] = 0
        old["paired_flips"] = pf
    return json.dumps(old, indent=2)


def rq2_definition() -> str:
    return ("verdict rows whose ground truth is neither affected nor not_affected "
            "(under_investigation: the mutation was never admitted); left out of every "
            "metric of the scope, and of the paired flips.")


def test_single_dataset_output_is_unchanged(tmp_path, capsys):
    """Golden files were written by the pre-change code (#157 at 23d76639)."""
    ds = make_dataset(tmp_path, "dsA", DATASET_A)

    rq2.main(["--dataset", str(ds)])
    rq2_out = capsys.readouterr().out.replace(str(ds), PLACEHOLDER)
    rq3.main(["--dataset", str(ds)])
    rq3_out = capsys.readouterr().out.replace(str(ds), PLACEHOLDER)

    # Default output paths are unchanged, inside the dataset dir.
    assert _normalized(ds / "rq2_metrics.json", ds) == _golden_plus_exclusion_fields("single.rq2.json")
    assert _normalized(ds / "rq3_metrics.json", ds) == _golden_plus_exclusion_fields("single.rq3.json")
    assert rq2_out == (GOLDEN / "single.rq2.stdout").read_text()
    assert rq3_out == (GOLDEN / "single.rq3.stdout").read_text()
    data = json.loads((ds / "rq3_metrics.json").read_text())
    assert data["dataset"] == str(ds) and "datasets" not in data


# DATASET_A plus unadmitted labels: an under_investigation canonical (u1) with a
# twin, and an under_investigation twin (t6) of a scored parent.
DATASET_A_UNADMITTED = DATASET_A + [
    ("u1", None, 0, "under_investigation", None, "Off", "Off"),
    ("tu1", "u1", 1, "affected", None, "affected", None),
    ("t6", "p1", 1, "under_investigation", None, "not_affected", NIEP),
]


def test_unadmitted_row_leaves_every_metric():
    rows = [dict(r) for r in _rows_of(DATASET_A, held_out=0)]
    ui = {"truth_status": "under_investigation", "truth_justification": None,
          "mapped_status": "Off", "mapped_justification": "Off", "agree_status": 0}
    clean, dirty = rq2.build_metrics(rows), rq2.build_metrics(rows + [ui])
    assert dirty["n"] == clean["n"] == 4
    assert dirty["status_accuracy"] == clean["status_accuracy"]
    assert dirty["n_off_out_of_vocab"] == clean["n_off_out_of_vocab"]
    assert (clean["n_excluded_unadmitted"], dirty["n_excluded_unadmitted"]) == (0, 1)
    assert {k: v for k, v in dirty.items() if k != "n_excluded_unadmitted"} == \
        {k: v for k, v in clean.items() if k != "n_excluded_unadmitted"}


def _rows_of(programs, held_out):
    return [{"truth_status": ts, "truth_justification": tj, "mapped_status": ms,
             "mapped_justification": mj, "agree_status": int(ms == ts)}
            for _, _, h, ts, tj, ms, mj in programs if h == held_out and ms is not None]


def test_unadmitted_rows_in_scopes_and_flips(tmp_path):
    clean = make_dataset(tmp_path, "clean", DATASET_A)
    dirty = make_dataset(tmp_path, "dirty", DATASET_A_UNADMITTED)
    got = {}
    for ds in (clean, dirty):
        out = tmp_path / f"{ds.name}.json"
        rq3.main(["--dataset", str(ds), "--out", str(out)])
        got[ds.name] = json.loads(out.read_text())
    c, d = got["clean"], got["dirty"]
    for scope, excluded in (("canonical", 1), ("held_out", 1), ("combined", 2)):
        assert d["scopes"][scope]["n_excluded_unadmitted"] == excluded
        assert c["scopes"][scope]["n_excluded_unadmitted"] == 0
    # Canonical: u1 leaves every metric.
    for key in ("n", "status_accuracy", "fnr", "fpr", "rawr", "n_off_out_of_vocab", "table6"):
        assert d["scopes"]["canonical"][key] == c["scopes"]["canonical"][key], key
    # Held-out: t6 leaves; tu1 has an admitted label, so it is scored (1 more,
    # truth affected, predicted affected) even though it cannot be paired.
    dh, ch = d["scopes"]["held_out"], c["scopes"]["held_out"]
    assert dh["n"] == ch["n"] + 1
    assert (ch["status_accuracy"]["raw"], dh["status_accuracy"]["raw"]) == ("3/5", "4/6")
    assert dh["n_off_out_of_vocab"] == ch["n_off_out_of_vocab"]
    # tu1 (parent unadmitted) and t6 (twin unadmitted) are not pairs.
    cf, df = c["paired_flips"], d["paired_flips"]
    assert (df["n_pairs"], df["n_excluded_unadmitted"]) == (cf["n_pairs"], 2)
    assert cf["n_excluded_unadmitted"] == 0
    assert df["flip_rate"] == cf["flip_rate"]
    assert df["directions"] == cf["directions"]
    assert df["n_unmatched_excluded"] == cf["n_unmatched_excluded"]

    # Merged: the exclusions add up too.
    out = tmp_path / "merged.json"
    rq3.main(["--dataset", str(dirty), "--dataset", str(clean), "--out", str(out)])
    m = json.loads(out.read_text())
    assert m["scopes"]["combined"]["n_excluded_unadmitted"] == 2
    assert m["paired_flips"]["n_excluded_unadmitted"] == 2
    assert [p["n_excluded_unadmitted"] for p in m["paired_flips"]["per_dataset"]] == [2, 0]


@pytest.mark.parametrize("argv_tail, module", [
    (["--both"], rq2),
    ([], rq3),
])
def test_several_datasets_without_out_is_an_error(two, argv_tail, module):
    a, b = two
    with pytest.raises(SystemExit, match="need --out"):
        module.main(["--dataset", str(a), "--dataset", str(b), *argv_tail])
    assert not (a / "rq3_metrics.json").exists()


def test_several_datasets_without_metrics_is_an_error(two):
    a, b = two
    with pytest.raises(SystemExit, match="need --metrics"):
        rq3_flips.merge_into([a, b], None, spec=SPEC)


def test_missing_db_names_the_dataset(two, tmp_path):
    a, _ = two
    missing = tmp_path / "nope"
    with pytest.raises(SystemExit, match=f"no DB at {missing / 'vexds.db'}"):
        rq2.write_metrics([a, missing], mode="both", out=tmp_path / "m.json", spec=SPEC)


def test_unadmitted_twin_of_an_unscored_parent_is_excluded_not_unmatched(tmp_path):
    ds = make_dataset(tmp_path, "dsA", DATASET_A + [
        ("p9", None, 0, "affected", None, None, None),                # unscored parent
        ("t9", "p9", 1, "under_investigation", None, "affected", None),
    ])
    clean = _flips(make_dataset(tmp_path, "clean", DATASET_A))
    got = _flips(ds)
    assert got["n_excluded_unadmitted"] == clean["n_excluded_unadmitted"] + 1
    assert got["n_unmatched_excluded"] == clean["n_unmatched_excluded"]


def test_same_dataset_spelled_twice_is_an_error(two, tmp_path, monkeypatch):
    a, _ = two
    monkeypatch.chdir(a.parent)
    for spelling in (Path(a.name), a / ".." / a.name):
        with pytest.raises(SystemExit, match="more than once"):
            rq2.write_metrics([a, spelling], mode="both", out=tmp_path / "m.json", spec=SPEC)


def test_sample_in_two_datasets_is_an_error(tmp_path):
    # Same name in two roots: the same sample ids in two DBs.
    a = make_dataset(tmp_path / "x", "dsA", DATASET_A)
    b = make_dataset(tmp_path / "y", "dsA", DATASET_A)
    metrics = tmp_path / "m.json"
    with pytest.raises(SystemExit, match="scored in two datasets"):
        rq2.write_metrics([a, b], mode="both", out=metrics, spec=SPEC)
    metrics.write_text(json.dumps({"dataset": f"{a} + {b}", "datasets": [str(a), str(b)]}))
    with pytest.raises(SystemExit, match="scored in two datasets"):
        rq3_flips.merge_into([a, b], metrics, spec=SPEC)


def test_rq3_flips_metrics_of_another_population_is_an_error(two, tmp_path):
    a, b = two
    metrics = tmp_path / "m.json"
    rq2.write_metrics([a, b], mode="both", out=metrics, spec=SPEC)
    before = metrics.read_text()
    for given in ([a], [a, b, tmp_path / "dsC"]):
        with pytest.raises(SystemExit, match="not the --dataset values"):
            rq3_flips.merge_into(given, metrics, spec=SPEC)
    assert metrics.read_text() == before
    # Same population, other spelling and order: accepted.
    rq3_flips.merge_into([b, a / ".." / "dsA"], metrics, spec=SPEC)
    single = tmp_path / "single.json"
    rq2.write_metrics(a, mode="both", out=single, spec=SPEC)
    with pytest.raises(SystemExit, match="not the --dataset values"):
        rq3_flips.merge_into(b, single, spec=SPEC)
