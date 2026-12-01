"""`vexds report rq2/rq3/rq3-flips` with a repeated --dataset (merged populations).

Marginal scopes: build_metrics on the union of every dataset's rows.
Paired flips: twins pair inside their own DB, counts are summed, and the
Wilson CI and McNemar are recomputed from the sums.
One --dataset: the same JSON and console output as the code before --dataset
became repeatable (golden files made with #157 at 23d76639), plus only the
n_excluded_unadmitted fields and the per-label paired flips (JSON keys after
flipped_samples, a console table before the last line), on a fixture with no
unadmitted rows. The per-label change leaves the golden files unchanged.
Unadmitted rows (truth under_investigation) leave every metric and every pair.
Per-label paired flips: keyed by the parent's truth label, summing to the
pooled counts; justification flips for not_affected labels; twin/parent truth
label mismatches counted.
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
VCNP = "vulnerable_code_not_present"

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


# Per-label paired flips of DATASET_A, the only addition to the golden
# paired_flips besides n_excluded_unadmitted.
GOLDEN_A_PER_LABEL = {
    "affected": {
        "n_pairs": 2, "n_flips": 2, "flip_rate": rate(2, 2),
        "directions": {"Off -> affected": 1, "affected -> not_affected": 1},
        "n_truth_mismatch": 0},
    NIEP: {
        "n_pairs": 2, "n_flips": 1, "flip_rate": rate(1, 2),
        "directions": {"not_affected -> affected": 1},
        "n_truth_mismatch": 0,
        "n_both_not_affected": 1, "n_justification_flips": 1,
        "justification_flip_rate": rate(1, 1),
        "justification_directions": {f"{CNP} -> {NIEP}": 1}},
}
GOLDEN_A_PER_LABEL_STDOUT = (
    "per truth label (status flips | justification flips among pairs both mapped not_affected):\n"
    "  label         flips    rate  Wilson95               just    rate  Wilson95\n"
    "  affected        2/2     1.0  [0.3424, 1.0]             -\n"
    "  VCNIEP          1/2     0.5  [0.0945, 0.9055]        1/1     1.0  [0.2065, 1.0]\n")


def _golden_plus_exclusion_fields(name: str) -> str:
    """The pre-change golden JSON with the n_excluded_unadmitted fields (all 0)
    and the per-label paired flips added where the new code writes them;
    nothing else may differ."""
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
        pf["per_label_definition"] = rq3_flips.PER_LABEL_DEFINITION
        pf["per_label"] = GOLDEN_A_PER_LABEL
        pf["n_truth_label_mismatch"] = 0
        pf["truth_label_mismatches"] = []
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
    golden_rq3 = (GOLDEN / "single.rq3.stdout").read_text()
    last = "merged into <DATASET>/rq3_metrics.json\n"
    assert golden_rq3.endswith(last)
    assert rq3_out == golden_rq3[:-len(last)] + GOLDEN_A_PER_LABEL_STDOUT + last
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


# ── per-label paired flips ───────────────────────────────────────────────────

def _assert_labels_sum_to_pooled(pf):
    labels = pf["per_label"].values()
    assert sum(e["n_pairs"] for e in labels) == pf["n_pairs"]
    flips = sum(e["n_flips"] for e in labels)
    assert pf["flip_rate"]["raw"] == f"{flips}/{pf['n_pairs']}"
    summed: dict = {}
    for e in labels:
        for k, v in e["directions"].items():
            summed[k] = summed.get(k, 0) + v
    assert summed == pf["directions"]


def test_per_label_counts(tmp_path):
    pf = _flips(make_dataset(tmp_path, "dsA", DATASET_A))
    assert json.loads(json.dumps(pf["per_label"])) == GOLDEN_A_PER_LABEL
    assert list(pf["per_label"]) == ["affected", NIEP]  # rq2 Table 6 row order
    _assert_labels_sum_to_pooled(pf)
    assert pf["n_truth_label_mismatch"] == 0


# Justification flips: only for not_affected labels, only when both sides are
# mapped not_affected, and never counted as status flips.
DATASET_JUST = [
    ("p1", None, 0, "not_affected", VCNP, "not_affected", VCNP),
    ("p2", None, 0, "not_affected", VCNP, "not_affected", None),  # absent = Off
    ("p3", None, 0, "not_affected", VCNP, "affected", None),
    ("p4", None, 0, "affected", None, "not_affected", CNP),
    ("p5", None, 0, "not_affected", CNP, "not_affected", CNP),
    ("t1", "p1", 1, "not_affected", VCNP, "not_affected", CNP),   # just flip
    ("t2", "p2", 1, "not_affected", VCNP, "not_affected", "Off"),  # Off == Off
    ("t3", "p3", 1, "not_affected", VCNP, "not_affected", NIEP),  # status flip only
    ("t4", "p4", 1, "affected", None, "not_affected", NIEP),      # affected: no just field
    ("t5", "p5", 1, "not_affected", CNP, "not_affected", CNP),    # no flip
    ("t6", "p1", 1, "not_affected", VCNP, "not_affected", VCNP),  # no flip
]


def test_justification_flip_is_separate_from_status_flips(tmp_path):
    pf = _flips(make_dataset(tmp_path, "dsJ", DATASET_JUST))
    assert pf["n_pairs"] == 6
    assert pf["flip_rate"]["raw"] == "1/6"  # only t3 flips status
    assert pf["directions"] == {"affected -> not_affected": 1}
    vcnp = pf["per_label"][VCNP]
    assert (vcnp["n_pairs"], vcnp["n_flips"]) == (4, 1)
    assert vcnp["n_both_not_affected"] == 3  # t1, t2, t6 (t3's parent is affected)
    assert vcnp["n_justification_flips"] == 1
    assert vcnp["justification_flip_rate"] == rate(1, 3)
    assert vcnp["justification_directions"] == {f"{VCNP} -> {CNP}": 1}
    cnp = pf["per_label"][CNP]
    assert (cnp["n_both_not_affected"], cnp["n_justification_flips"]) == (1, 0)
    assert cnp["justification_directions"] == {}
    aff = pf["per_label"]["affected"]
    assert "n_justification_flips" not in aff and "justification_flip_rate" not in aff
    assert list(pf["per_label"]) == ["affected", CNP, VCNP]
    _assert_labels_sum_to_pooled(pf)


def test_merged_per_label_sums_counts_and_recomputes_rates(two, tmp_path):
    a, b = two
    fa, fb = _flips(a), _flips(b)
    metrics = tmp_path / "m.json"
    rq3.main(["--dataset", str(a), "--dataset", str(b), "--out", str(metrics)])
    pf = json.loads(metrics.read_text())["paired_flips"]
    assert set(pf["per_label"]) == set(fa["per_label"]) | set(fb["per_label"])
    for label, e in pf["per_label"].items():
        ea = fa["per_label"].get(label, {})
        eb = fb["per_label"].get(label, {})
        for k in ("n_pairs", "n_flips", "n_truth_mismatch"):
            assert e[k] == ea.get(k, 0) + eb.get(k, 0), (label, k)
        assert e["flip_rate"] == rate(e["n_flips"], e["n_pairs"])
        if label != "affected":
            n = ea.get("n_both_not_affected", 0) + eb.get("n_both_not_affected", 0)
            k = ea.get("n_justification_flips", 0) + eb.get("n_justification_flips", 0)
            assert (e["n_both_not_affected"], e["n_justification_flips"]) == (n, k)
            assert e["justification_flip_rate"] == rate(k, n)
    # affected: A 2/2 + B 3/3 pairs (B: t1, t2 masking; t4 no flip) -> 4/5.
    assert pf["per_label"]["affected"]["flip_rate"] == rate(4, 5)
    assert pf["per_label"]["affected"]["directions"] == {
        "Off -> affected": 1, "affected -> not_affected": 3}
    # CNP comes only from B (t3: affected -> Off); NIEP only from A.
    assert pf["per_label"][CNP]["directions"] == {"affected -> Off": 1}
    assert pf["per_label"][NIEP] == json.loads(json.dumps(fa["per_label"][NIEP]))
    _assert_labels_sum_to_pooled(pf)


def test_truth_label_mismatch_is_counted(tmp_path, capsys):
    bad = DATASET_A + [
        ("t7", "p2", 1, "not_affected", CNP, "not_affected", NIEP),  # parent NIEP
        ("t8", "p1", 1, "not_affected", NIEP, "affected", None),     # parent affected
    ]
    pf = _flips(make_dataset(tmp_path, "dsM", bad))
    # Still counted under the parent's label, and in the pooled pairs.
    assert pf["n_pairs"] == 6
    assert pf["per_label"][NIEP]["n_pairs"] == 3
    assert pf["per_label"][NIEP]["n_truth_mismatch"] == 1
    assert pf["per_label"]["affected"]["n_pairs"] == 3
    assert pf["per_label"]["affected"]["n_truth_mismatch"] == 1
    assert CNP not in pf["per_label"]
    assert pf["n_truth_label_mismatch"] == 2
    assert sorted(pf["truth_label_mismatches"], key=lambda m: m["sample_id"]) == [
        {"sample_id": "dsM-t7", "parent_label": NIEP, "twin_label": CNP},
        {"sample_id": "dsM-t8", "parent_label": "affected", "twin_label": NIEP},
    ]
    _assert_labels_sum_to_pooled(pf)

    # Merged: summed, and each mismatch tagged with its dataset.
    clean = make_dataset(tmp_path, "dsA", DATASET_A)
    out = tmp_path / "m.json"
    capsys.readouterr()
    rq3.main(["--dataset", str(tmp_path / "dsM"), "--dataset", str(clean), "--out", str(out)])
    assert "twin truth label differs from its parent's: 2 pair(s)" in capsys.readouterr().out
    m = json.loads(out.read_text())["paired_flips"]
    assert m["n_truth_label_mismatch"] == 2
    assert {x["dataset"] for x in m["truth_label_mismatches"]} == {str(tmp_path / "dsM")}
    assert m["per_label"][NIEP]["n_truth_mismatch"] == 1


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
