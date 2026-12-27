"""`vexds report paper`: per-CVE tables, Sankeys, complexity and SYNTH failure causes.

The classification helpers are checked on small inputs; the whole report runs on
the committed datasets, which it refuses (built before the chain trace).
"""

from __future__ import annotations

import json

import pytest

from vexds.evaluate.metrics import paper
from vexds.paths import REPO_ROOT


def _mutant(justification, **kw):
    return {"id": kw.pop("id", "x"), "justification": justification, **kw}


@pytest.mark.parametrize("mutant, outcome", [
    (_mutant("component_not_present", applied=True, admitted=True), "yes"),
    (_mutant("component_not_present", applied=True, admitted=False), "rejected"),
    (_mutant("component_not_present", applied=False, admitted=False, skipped="run at startup"), "refused"),
    (_mutant("component_not_present", id="skip_component_not_present", applied=False, admitted=False), "skip"),
])
def test_form_outcome_tells_refused_from_skipped(mutant, outcome):
    assert paper.form_outcome([mutant], "component_not_present") == outcome


def test_a_form_with_no_record_counts_as_skipped():
    assert paper.form_outcome([], "vulnerable_code_not_present") == "skip"


def _verdict(spec=True, causes=()):
    return {"verdict": {"v_spec_ok": spec, "v_stat_ok": True, "v_dyn_ok": False,
                        "evidence": json.dumps({"v_dyn": {"detail": "", "runs": [], "causes": list(causes)}})}}


@pytest.mark.parametrize("verdict, cause", [
    (_verdict(spec=False), "v_spec"),
    (_verdict(causes=["x_a:Pass_eps_order", "x_a:Pass_F_c"]), "x_a:Pass_F_c"),   # chain order
    (_verdict(causes=["x_a:Client", "x_a:Pass_F_c"]), "x_a:Client"),     # Client before the steps
    (_verdict(causes=["x_h:notEff", "x_a:Pass_api_c"]), "x_a:Pass_api_c"),
    (_verdict(causes=["x_h:Ok"]), "x_h:Ok"),
    (_verdict(), "other"),
])
def test_rejection_cause_is_the_first_deciding_check_that_failed(verdict, cause):
    assert paper.rejection_cause(verdict) == cause


def test_a_verdict_stored_before_the_chain_trace_is_refused():
    from vexds.verify.dyn import OldVerdict
    old = {"verdict": {"v_spec_ok": True, "evidence": {"v_dyn": {"detail": "fs_region=False(x)",
                                                                  "probes": []}}}}
    with pytest.raises(OldVerdict, match="rebuild"):
        paper.rejection_cause(old)


def test_the_tables_blame_is_the_causes():
    """The "Blamed on" column of V's checks is rejection.BLAMED_BY_CAUSE, which equals
    SYNTH's own blame (build.run.blame; tests/unit/test_stores.py)."""
    from vexds.store import rejection
    blamed = {c: b.lower() for c, b, _ in paper.CAUSES}
    assert {c: blamed[c] for c in rejection.SYNTH_CHECKS} == \
        {c: rejection.BLAMED_BY_CAUSE[c] for c in rejection.SYNTH_CHECKS}


@pytest.mark.parametrize("seed_id, name", [
    ("openml.org-0961cb8-ghsa-5wvp-7f3h-6wmm-transitive", "openml.org"),
    ("ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive", "ats-resume-analyzer"),
    ("titiler-multidim-ghsa-27vj-qcqg-25rc", "titiler-multidim"),
])
def test_app_name_from_a_real_app_seed_id(seed_id, name):
    assert paper.app_name(seed_id) == name


@pytest.fixture
def committed(migrated_dataset):
    return [("synthetic-direct", migrated_dataset("paper10-direct")),
            ("synthetic-transitive", migrated_dataset("paper10"))]


def test_the_committed_datasets_built_before_the_chain_trace_are_refused(committed, tmp_path):
    """Builds made before V_dyn's chain trace are not read (Jawed, 2026-12-21): they are
    rebuilt, or reported from a checkout of #188's head. The report says so, it does not
    guess (no name map from the probes to the observations)."""
    from vexds.verify.dyn import OldVerdict
    args = ["--no-complexity", "--out", str(tmp_path)]
    for kind, d in committed:
        args += ["--part", f"{kind}={d}"]
    with pytest.raises(OldVerdict, match="built before the chain trace; rebuild"):
        paper.main(args)


SPEC = REPO_ROOT / "datasets" / "paper10-direct" / "spec" / "seeds"


@pytest.fixture
def failed_seed(tmp_path):
    """A dataset with one seed whose SYNTH never admitted an app: no sample, no seed.json."""
    if not (SPEC / "numexpr-cve-2023-39631").is_dir():
        pytest.skip("numexpr spec not in this checkout")
    seed_dir = tmp_path / "ds" / "numexpr-cve-2023-39631"
    seed_dir.mkdir(parents=True)
    (seed_dir / "metrics.json").write_text(json.dumps({
        "seed_id": "numexpr-cve-2023-39631", "cve": "CVE-2023-39631", "mutants": [],
        "synth": {"admitted": False, "attempts": [{"app_try": 0, "admitted": False}]},
        "counts": {"n_samples": 0, "disagreements": 0}}))
    return seed_dir.parent


def _columns(tex: str) -> set[int]:
    """The column spec's count and the cells of every table row: one value when they all match."""
    head, body = tex.split(r"\begin{tabular}{", 1)
    spec, body = body.split("}\n", 1)
    rows = [ln for ln in body.splitlines() if ln.rstrip().endswith("\\\\") and "multicolumn" not in ln]
    return {sum(c in "lcr" for c in spec.replace("@{}", ""))} | {ln.count(" & ") + 1 for ln in rows}


def test_a_real_world_part_with_no_sample_writes_every_file(failed_seed, tmp_path):
    out = tmp_path / "out"
    paper.main(["--part", f"realworld-transitive={failed_seed}", "--seeds", str(SPEC), "--out", str(out)])
    assert {p.name for p in out.iterdir()} == {"numbers.json", "per-cve-realworld.tex", "sankey-realworld.tex",
                                               "synth-failures.tex"}
    assert len(_columns((out / "synth-failures.tex").read_text())) == 1


def test_a_failed_run_leaves_no_output(failed_seed, tmp_path, monkeypatch):
    def crash(*a, **kw):
        raise SystemExit("an old program layout")
    monkeypatch.setattr(paper.realism, "measure_parts", crash)
    with pytest.raises(SystemExit):
        paper.main(["--part", f"realworld-transitive={failed_seed}", "--seeds", str(SPEC),
                    "--out", str(tmp_path / "out")])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ds"]


def test_an_empty_failures_table_has_matching_columns():
    tex, _ = paper.failures_table([])
    assert len(_columns(tex)) == 1


def test_a_seed_without_seed_json_is_read_from_its_spec(failed_seed):
    [row] = paper.load_rows([("synthetic-direct", failed_seed, False)], paper.spec_seeds([SPEC]))
    assert (row["library"], row["admitted"], row["crashed"], row["failed_attempts"]) == \
        ("numexpr", False, False, 1)


def test_a_flagged_form_is_red_and_a_likely_one_has_a_question_mark():
    row = {"seed_id": "s", "kind": "synthetic-direct", "crashed": False, "admitted": True, "apps": 1, "pocs": 1,
           "forms": {"CNP": "yes", "VCNP": "yes", "VCNIEP": "yes", "VCCA": "yes"},
           "flags": {"VCNP": "#136 P7", "VCCA": "#136 P5?"}, "obf_kept": 2, "obf_tried": 2, "obf_planned": 2,
           "pysa": "path", "codeql": "path", "wall_min": 1.0, "cost_usd": 0.1, "n": 7}
    cells = paper._cells(row, True)
    assert cells[3] == r"\textcolor{red}{\checkmark}" and cells[5] == r"\textcolor{red}{\checkmark?}"
    caption = paper._flag_caption([row])
    assert r"\#136 P7" in caption and "not checked (\\#136 P5)" in caption


def _affected(**engines):
    return {"vex": {"statements": [{"status": "affected"}]},
            "evidence": {"v_stat_alerts": [{"engines": engines}]}}


@pytest.mark.parametrize("engines, expected", [
    ({"codeql_ok": True, "n_taint": 3, "pysa_ok": True, "pysa_issues": 1}, ("path", "path")),
    # finished with no path on an affected sample: disagrees with the label, still ran
    ({"codeql_ok": False, "n_taint": 0, "pysa_ok": False, "pysa_issues": 0}, ("none", "none")),
    ({"codeql_ok": True, "n_taint": 2, "pysa_ok": None, "pysa_issues": None}, ("n/a", "path")),
    ({}, ("n/a", "n/a")),
])
def test_vstat_tells_no_path_from_no_verdict(engines, expected):
    assert paper._vstat(_affected(**engines)) == expected


def test_a_crashed_build_shows_the_samples_it_recovered():
    row = {"crashed": True, "n": 5}
    assert paper._cells(row, False)[-1] == "5"


def test_a_cohort_where_every_build_failed_still_draws():
    rows = [{"admitted": False, "crashed": False, "kind": "synthetic-direct"}]
    sk = paper.sankey_flows(rows, lambda r: "g")
    assert "no affected sample" in paper.sankey_tikz(sk, ["g"], "seeds", "fig:x")


def test_refused_twins_get_a_column_only_when_there_are_some():
    row = {"seed_id": "s", "kind": "synthetic-direct", "crashed": False, "admitted": True, "apps": 1, "pocs": 1,
           "forms": {"CNP": "yes", "VCNP": "yes", "VCNIEP": "yes", "VCCA": "yes"}, "obf_kept": 3, "obf_tried": 3,
           "obf_refused": 1, "obf_planned": 4, "pysa": "path", "codeql": "path", "wall_min": 1.0,
           "cost_usd": 0.1, "n": 7, "profile": paper.PROFILES[0], "library": "lib", "cve": "CVE-1",
           "build": "direct", "separate": False}
    assert paper._cells(row, True, True)[-6] == "3/3/1/4"
    assert "kept/built/refused/planned" in paper.per_cve_synthetic([row])
    assert "kept/built/planned" in paper.per_cve_synthetic([{**row, "obf_refused": 0}])


def test_the_tables_use_the_paper_terms():
    """decisions/2026-11-24-paper-terminology: consumer, intermediate package $M$, $V$ rejects
    a candidate; the data names (`disagreement`, the colour cdisagreement) stay."""
    tex = paper.per_cve_synthetic([_row(profile=paper.PROFILES[0], library="lib", cve="CVE-1",
                                        build="transitive", separate=False)])
    assert "Synthesized consumers, per CVE" in tex and "through an intermediate package $M$" in tex
    assert "($V$ rejected it; the rejected candidate stays" in tex and r"(and \emph{Consumer})" in tex
    assert r"\textbf{Build} & Consumer & PoC &" in tex
    sk = paper.sankey_flows([_row(profile="p", obf_kept_by_label={}, obf_broken_by_label={})], lambda r: "g")
    assert sk["flows"][("g", "disagreement")] == 1
    fig = paper.sankey_tikz(sk, ["g"], "synthesized consumers", "fig:x")
    assert "{rejected ($1$)}" in fig and r"\fill[cdisagreement," in fig
    assert "plans five candidates" in fig and "The others are rejected by $V$, or lost to" in fig
    assert fig.count("proportional to candidate count") == 2 and "sample count" not in fig
    failures, _ = paper.failures_table([_row(rejection_causes=["v_spec", "x_h:Ok", "x_a:Pass_eps"],
                                             failed_attempts=3, pocs=4)])
    assert r"$V_{\text{spec}}$ refused the consumer & consumer & " in failures
    assert "consumer fails on a harmless input & consumer & " in failures
    assert "the attack causes no effect & PoC & " in failures and "one consumer and one PoC" in failures
    for text in (tex, fig, failures):
        for old in ("apps", "App}", "wrapper", "oracle", "canonical", "disagreement ("):
            assert old not in text, old


def test_a_cve_whose_builds_disagree_on_the_profile_is_counted_once():
    rows = [{"library": "banks", "cve": "CVE-1", "profile": "unsafe_parser", "profile_set": False},
            {"library": "banks", "cve": "CVE-1", "profile": "sanitizable_input", "profile_set": True},
            {"library": "yaml", "cve": "CVE-2", "profile": "unsafe_parser", "profile_set": True}]
    [check] = paper.one_profile_per_cve(rows)
    assert [r["profile"] for r in rows] == ["sanitizable_input", "sanitizable_input", "unsafe_parser"]
    assert check.startswith("CVE-1 (banks)")


# ---- --synth-from: SYNTH facts from the build a --reuse-app rebuild reused ----------------

def _row(seed_id="s", **kw):
    """A built row as the rebuild stores it: one reused try, no cost."""
    return {"seed_id": seed_id, "kind": "synthetic-direct", "crashed": False, "admitted": True,
            "rejected_by": None, "apps": 1, "pocs": 1,
            "forms": {"CNP": "yes", "VCNP": "rejected", "VCNIEP": "yes", "VCCA": "refused"},
            "obf_kept": 5, "obf_tried": 6, "obf_planned": 6, "pysa": "path", "codeql": "none",
            "wall_min": 3.0, "cost_usd": 0.0, "n": 10, "rejection_causes": [], "failed_attempts": 0, **kw}


def _freeze_seed(ds, seed_id="s", wall_s=600, cost=0.12):
    """A seed dir of the earlier build: two apps, three PoCs, one rejected attempt on record."""
    d = ds / seed_id
    (d / "D_rej" / "synth.attempt-0").mkdir(parents=True)
    (d / "metrics.json").write_text(json.dumps({
        "seed_id": seed_id, "wall_s": wall_s,
        "synth": {"admitted": True, "cost_usd": cost, "attempts": [
            {"app_try": 0, "admitted": False}, {"app_try": 1, "admitted": False}, {"app_try": 1, "admitted": True}]}}))
    (d / "D_rej" / "synth.attempt-0" / "verdict.json").write_text(json.dumps(_verdict(spec=False)))
    return d


def test_synth_from_takes_the_synth_facts_and_keeps_the_labels(tmp_path):
    freeze = tmp_path / "freeze"
    _freeze_seed(freeze)
    rows = [_row(), _row("only-rebuilt")]
    paper.take_synth_from(rows, paper.synth_sources([freeze]))
    r, other = rows
    assert (r["apps"], r["pocs"], r["wall_min"], r["cost_usd"]) == (2, 3, 10.0, 0.12)
    assert (r["rejection_causes"], r["failed_attempts"]) == (["v_spec"], 2)
    assert (r["forms"], r["obf_kept"], r["pysa"], r["codeql"], r["n"]) == \
        (_row()["forms"], 5, "path", "none", 10)
    assert r["synth_from"] == str(freeze)
    assert other == {**_row("only-rebuilt"), "synth_from": "part"}


def test_a_seed_in_two_synth_from_datasets_is_an_error(tmp_path):
    _freeze_seed(tmp_path / "a")
    _freeze_seed(tmp_path / "b")
    with pytest.raises(SystemExit, match="is in both"):
        paper.synth_sources([tmp_path / "a", tmp_path / "b"])


def test_a_seed_that_crashed_in_the_earlier_build_shows_no_synth_facts(tmp_path):
    """The earlier build stopped after SYNTH (seed.json, no metrics.json): -- in App, PoC,
    Time and Cost, the labels of the rebuild, and a crashed build in the failures table."""
    (tmp_path / "freeze" / "s").mkdir(parents=True)
    (tmp_path / "freeze" / "s" / "seed.json").write_text("{}")
    rows = [_row()]
    paper.take_synth_from(rows, paper.synth_sources([tmp_path / "freeze"]))
    cells = paper._cells(rows[0], True)
    assert cells[:2] == ["--", "--"] and cells[-3:] == ["--", "--", "10"]
    assert cells[2:6] == [r"\checkmark", r"$\times$", r"\checkmark", "--"]
    tex, _ = paper.failures_table(rows)
    assert "Builds that crashed after admission &  & 1 & 1" in tex


def test_a_failed_seed_given_as_part_and_synth_from_renders_as_without(failed_seed, tmp_path):
    """numexpr from a copy of the earlier build: same row, one caption sentence more."""
    def table(*extra):
        out = tmp_path / f"out{len(extra)}"
        paper.main(["--part", f"synthetic-direct={failed_seed}", "--seeds", str(SPEC), "--no-complexity",
                    "--out", str(out), *extra])
        return out
    plain, merged = table(), table("--synth-from", str(failed_seed))
    for name in ("per-cve-synthetic.tex", "synth-failures.tex"):
        a, b = (p.joinpath(name).read_text().splitlines() for p in (plain, merged))
        assert [x for x in a if "caption" not in x] == [x for x in b if "caption" not in x]
        assert "reused from" not in "\n".join(a) and "reused from" in "\n".join(b)
    numbers = json.loads((merged / "numbers.json").read_text())
    assert numbers["synth_from"] == [str(failed_seed)]
    assert [r["synth_from"] for r in numbers["seeds"]] == [str(failed_seed)]
    assert "synth_from" not in json.loads((plain / "numbers.json").read_text())


# ---- live apps: `app.disclosure: pending` + `app.alias` in the seed, no flag needed ----------

RW_SPEC = REPO_ROOT / "datasets" / "realworld-transitive" / "spec" / "seeds"
ATS = "ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive"     # pending, alias App B
DOCSIFER = "docsifer-db8f4bb-ghsa-wf5f-4jwr-ppcp-transitive"           # no marker


@pytest.fixture
def live_part(tmp_path):
    """A real-world part with a marked seed (ATS) and an unmarked one (docsifer), both failed
    in SYNTH (metrics.json, no seed.json), so each is read from its spec."""
    if not all((RW_SPEC / s).is_dir() for s in (ATS, DOCSIFER)):
        pytest.skip("real-world specs not in this checkout")
    for seed_id in (ATS, DOCSIFER):
        d = tmp_path / "ds" / seed_id
        d.mkdir(parents=True)
        (d / "metrics.json").write_text(json.dumps({
            "seed_id": seed_id, "cve": "CVE-2025-64512", "mutants": [],
            "synth": {"admitted": False, "attempts": [{"app_try": 0, "admitted": False}]},
            "counts": {"n_samples": 0, "disagreements": 0}}))
    return tmp_path / "ds"


def _realworld_table(part, out, *extra) -> str:
    paper.main(["--part", f"realworld-transitive={part}", "--seeds", str(RW_SPEC), "--no-complexity",
                "--out", str(out), *extra])
    return (out / "per-cve-realworld.tex").read_text()


def test_a_seed_marked_pending_shows_its_alias_without_a_flag(live_part, tmp_path):
    tex = _realworld_table(live_part, tmp_path / "out")
    assert "ats-resume-analyzer" not in tex and " & App B & transitive & " in tex
    assert r"\texttt{docsifer}" in tex                      # no marker: named
    assert "Consumers that are live and unpatched are not named." in tex
    assert r"\textbf{CVE (library)} & \textbf{Consumer} &" in tex and " 2 consumers & " in tex
    numbers = json.loads((tmp_path / "out" / "numbers.json").read_text())
    assert {r["seed_id"]: r["alias"] for r in numbers["seeds"]} == {ATS: "App B", DOCSIFER: None}


def test_anonymize_wins_over_the_alias_and_still_hides_an_unmarked_seed(live_part, tmp_path):
    tex = _realworld_table(live_part, tmp_path / "out", "--anonymize", f"{ATS}=App X",
                           "--anonymize", f"{DOCSIFER}=App Z")
    assert " & App X & " in tex and " & App Z & " in tex and "App B" not in tex
    assert "ats-resume-analyzer" not in tex and "docsifer" not in tex


def test_without_a_marker_or_a_flag_no_app_is_hidden():
    assert paper.anonymized([{"seed_id": DOCSIFER, "alias": None}], {}) == {}
    assert paper.anonymized([{"seed_id": ATS, "alias": "App B"}], {}) == {ATS: "App B"}


def test_the_spec_decides_disclosure_over_the_seed_the_build_stored(tmp_path):
    """An app disclosed (or found live) after its build: the repo's spec says so; a seed with
    no spec in the repo falls back to the stored seed."""
    from types import SimpleNamespace
    if not (RW_SPEC / ATS).is_dir():
        pytest.skip("real-world specs not in this checkout")
    stored = lambda d, a: SimpleNamespace(app=SimpleNamespace(disclosure=d, alias=a))  # noqa: E731
    specs = paper.spec_seeds([RW_SPEC])
    assert paper.undisclosed_alias(tmp_path / ATS, stored(None, None), specs) == "App B"
    assert paper.undisclosed_alias(tmp_path / DOCSIFER, stored("pending", "App Q"), specs) is None
    assert paper.undisclosed_alias(tmp_path / "elsewhere", stored("pending", "App Q"), specs) == "App Q"
    assert paper.undisclosed_alias(tmp_path / "elsewhere", SimpleNamespace(app=None), specs) is None


@pytest.mark.parametrize("consumer, app, error", [
    ("provided", {"disclosure": "disclosed", "alias": "App B"}, "pending"),   # the one value
    ("provided", {"disclosure": "pending"}, "needs app.alias"),
    ("provided", {"disclosure": "pending", "alias": " "}, "needs app.alias"),
    ("provided", {"alias": "App B"}, "set app.disclosure: pending"),
    ("synthesized", {"disclosure": "pending", "alias": "App B"}, "provided app"),  # no owner to tell
])
def test_an_invalid_disclosure_is_refused(consumer, app, error):
    import yaml
    from pydantic import ValidationError
    from vexds.spec.v2 import SynthFile
    if not (RW_SPEC / ATS).is_dir():
        pytest.skip("real-world specs not in this checkout")
    doc = yaml.safe_load((RW_SPEC / ATS / "synth.yaml").read_text())
    doc["consumer"] = consumer
    doc["app"] = {**{k: v for k, v in doc["app"].items() if k not in ("disclosure", "alias")}, **app}
    with pytest.raises(ValidationError, match=error):
        SynthFile(**doc)


def test_the_legacy_app_block_carries_the_marker_and_refuses_a_bad_one():
    from pydantic import ValidationError
    from vexds.spec.models import AppSpec
    app = AppSpec(source="a/", lockfile="a/r.lock", disclosure="pending", alias="App B")
    assert (app.disclosure, app.alias) == ("pending", "App B")
    assert AppSpec(source="a/", lockfile="a/r.lock").disclosure is None
    for bad in ({"disclosure": "yes", "alias": "App B"}, {"disclosure": "pending"}, {"alias": "App B"}):
        with pytest.raises(ValidationError):
            AppSpec(source="a/", lockfile="a/r.lock", **bad)


# ---- D_rej typed by kind and cause (Jawed, 2026-11-26) --------------------------------

def test_the_causes_follow_v_then_the_checks_outside_it():
    from vexds.store import rejection
    names = [c for c, _, _ in paper.CAUSES]
    assert names[:len(rejection.SYNTH_CHECKS)] == list(rejection.SYNTH_CHECKS)
    assert {"v_stat", "comment_strip", "unverified", "chain_incomplete"} <= set(names)
    assert "reuse_gate" not in names and names[-1] == "other"


def _typed_part(tmp_path):
    """A part whose DB types its D_rej, and whose metrics.json also lists a refused rewrite."""
    from vexds.store import db as dbmod
    ds = tmp_path / "part"
    seed_dir = ds / "s"
    seed_dir.mkdir(parents=True)
    (seed_dir / "metrics.json").write_text(json.dumps({
        "seed_id": "s", "synth": {"attempts": [{"app_try": 0, "admitted": False},
                                               {"app_try": 0, "admitted": False}]},
        "obfuscations": [{"parent": "x", "obfuscator": "alias_imports", "refused": "not runnable"}],
        "counts": {"held_out_refused": 1}}))
    conn = dbmod.connect(ds / "vexds.db")
    for pid, rel, kind, cause in [("a", "s/D_rej/synth.attempt-1", "synth_rejected", "v_stat"),
                                  ("b", "s/D_rej/synth.attempt-0", "synth_rejected", "comment_strip"),
                                  ("c", "s/D_rej/mut-x.obf-alias_imports", "obf_refused", "not_runnable"),
                                  ("d", "s/D_rej/mut-x", "mut_rejected", "v_dyn")]:
        conn.execute("INSERT INTO programs (program_id, repo_path, store, rej_kind, rej_cause) "
                     "VALUES (?,?,?,?,?)", (pid, rel, "D_rej", kind, cause))
    conn.commit()
    conn.close()
    return seed_dir


def test_causes_and_refused_rewrites_are_read_from_the_db(tmp_path):
    """The causes are the attempts' rej_cause, in attempt order; the refused rewrites are
    counted once, from D_rej, not again from metrics.json (counts.held_out_refused)."""
    seed_dir = _typed_part(tmp_path)
    assert paper.seed_rejections(seed_dir) == (["comment_strip", "v_stat"], 1)
    assert paper.synth_facts(seed_dir)["rejection_causes"] == ["comment_strip", "v_stat"]
    (seed_dir / "metrics.json").write_text(json.dumps({"seed_id": "s", "counts": {"held_out_refused": 7}}))
    assert paper.seed_rejections(seed_dir)[1] == 1


def test_without_a_db_the_rejection_json_is_read_before_the_verdict(tmp_path):
    from vexds.store import rejection
    d = tmp_path / "s" / "D_rej" / "synth.attempt-0"
    d.mkdir(parents=True)
    (d / "verdict.json").write_text(json.dumps(_verdict(spec=False)))
    assert paper.seed_rejections(tmp_path / "s") == (["v_spec"], 0)
    rejection.write(d, rejection.record("synth_rejected", "comment_strip"), "a comment")
    r = tmp_path / "s" / "D_rej" / "synth.obf-rename_locals"
    rejection.write(r, rejection.refused("rename-back: x"))
    assert paper.seed_rejections(tmp_path / "s") == (["comment_strip"], 1)
    # A cause the table has no row for was written before the chain trace (`fs_region`,
    # `reuse_gate`, ...): the build is rebuilt, not read as `other` (review 12-21).
    from vexds.verify.dyn import OldVerdict
    # The names of the 12-21 table (x_a:Recv, x_a:Exploit, x_a:api_c_in_Exec) are gone too.
    # Nor the Reach_* names of the chain predicate before it was renamed Pass (94ae7d22).
    for old in ("reuse_gate", "fs_region", "fixed_run", "x_a:Recv", "x_a:Exploit", "x_a:api_c_in_Exec",
                "x_a:Reach_eps", "x_h:Reach_H_c"):
        rejection.write(d, rejection.record("synth_rejected", old))
        with pytest.raises(OldVerdict, match=f"rejection cause '{old}'.*rebuild"):
            paper.seed_rejections(tmp_path / "s")


def test_an_infra_error_or_a_failed_model_call_is_not_a_failed_attempt():
    """Rule 3: the consistency check compares with D_rej, which holds neither."""
    attempts = [{"admitted": False}, {"admitted": False, "error": "poc: does not handle --benign"},
                {"admitted": False, "error": "verify: infrastructure: timeout"},
                {"admitted": False, "error": "app: ValueError: unusable"}, {"admitted": True}]
    assert [paper._in_d_rej(a) for a in attempts] == [True, True, False, False, False]


# ---- a part holding seeds of several kinds (`vexds dataset merge` output) ------------------

MIXED = {   # seed id -> (spec dir, its own kind)
    "numexpr-cve-2023-39631": (SPEC, "synthetic-direct"),
    "banks-cve-2026-44209-transitive": (REPO_ROOT / "datasets" / "paper10" / "spec" / "seeds",
                                        "synthetic-transitive"),
    "titiler-multidim-ghsa-27vj-qcqg-25rc": (REPO_ROOT / "datasets" / "realworld-direct" / "spec" / "seeds",
                                             "realworld-direct"),
    DOCSIFER: (RW_SPEC, "realworld-transitive"),
}


def _failed(ds, seed_id):
    d = ds / seed_id
    d.mkdir(parents=True)
    (d / "metrics.json").write_text(json.dumps({
        "seed_id": seed_id, "mutants": [],
        "synth": {"admitted": False, "attempts": [{"app_try": 0, "admitted": False}]},
        "counts": {"n_samples": 0, "disagreements": 0}}))


@pytest.fixture
def mixed_part(tmp_path):
    """One folder with a failed seed of each kind, each read from its spec."""
    if not all((spec / s).is_dir() for s, (spec, _) in MIXED.items()):
        pytest.skip("specs not in this checkout")
    for seed_id in MIXED:
        _failed(tmp_path / "all", seed_id)
    return tmp_path / "all"


def _specs():
    return paper.spec_seeds(sorted({spec for spec, _ in MIXED.values()}))


def test_seed_kind_reads_the_app_consumer_and_the_transitive_flag():
    for seed_id, (spec, kind) in MIXED.items():
        if (spec / seed_id).is_dir():
            assert paper.seed_kind(paper.load_seed(spec / seed_id)) == kind


def test_a_part_of_several_kinds_takes_each_seeds_own_kind(mixed_part):
    rows = paper.load_rows([("realworld-transitive", mixed_part, False)], _specs())
    assert {r["seed_id"]: (r["kind"], r["build"]) for r in rows} == \
        {s: (k, k.split("-")[1]) for s, (_, k) in MIXED.items()}
    assert all(r["kind_from_seed"] for r in rows)


def test_a_part_of_one_kind_keeps_the_kind_it_is_given(tmp_path):
    if not (SPEC / "numexpr-cve-2023-39631").is_dir():
        pytest.skip("numexpr spec not in this checkout")
    _failed(tmp_path / "ds", "numexpr-cve-2023-39631")
    [row] = paper.load_rows([("realworld-transitive", tmp_path / "ds", False)], _specs())
    assert (row["kind"], row["build"]) == ("realworld-transitive", "transitive")
    assert "kind_from_seed" not in row                 # numbers.json as before


def test_a_mixed_part_fills_each_table_with_its_own_seeds(mixed_part, tmp_path, monkeypatch):
    # Complexity: measure_parts gives every program its part's KIND; the report corrects it.
    monkeypatch.setattr(paper.realism, "measure_parts", lambda parts, only: [
        {"kind": parts[0][0], "seed": s, **{k: 1 for k, _, _ in paper.realism.METRICS}} for s in MIXED])
    out = tmp_path / "out"
    args = ["--part", f"synthetic-direct={mixed_part}", "--out", str(out)]
    for spec in sorted({spec for spec, _ in MIXED.values()}):
        args += ["--seeds", str(spec)]
    paper.main(args)
    real = (out / "per-cve-realworld.tex").read_text()
    assert "titiler-multidim" in real and "docsifer" in real and "numexpr" not in real
    assert "2 consumers" in real
    syn = (out / "per-cve-synthetic.tex").read_text()
    assert "numexpr" in syn and "titiler" not in syn
    numbers = json.loads((out / "numbers.json").read_text())
    assert {c["seed"]: c["kind"] for c in numbers["complexity"]} == {s: k for s, (_, k) in MIXED.items()}
    assert r"\textbf{Real-world} ($n=2$)" in (out / "complexity.tex").read_text()


def test_a_seed_in_a_mixed_part_and_a_one_kind_part_keeps_each_parts_kind(mixed_part, tmp_path, monkeypatch):
    # numexpr's own kind is synthetic-direct; in a one-kind part it takes that part's KIND.
    _failed(tmp_path / "one", "numexpr-cve-2023-39631")
    monkeypatch.setattr(paper.realism, "measure_parts", lambda parts, only: [
        {"kind": k, "seed": d.name, **{m: 1 for m, _, _ in paper.realism.METRICS}}
        for k, ds in parts for d in sorted(ds.iterdir())])
    out = tmp_path / "out"
    args = ["--part", f"synthetic-direct={mixed_part}",
            "--part", f"synthetic-transitive={tmp_path / 'one'}", "--out", str(out)]
    for spec in sorted({spec for spec, _ in MIXED.values()}):
        args += ["--seeds", str(spec)]
    paper.main(args)
    cx = json.loads((out / "numbers.json").read_text())["complexity"]
    assert sorted((c["seed"], c["kind"]) for c in cx if c["seed"] == "numexpr-cve-2023-39631") == \
        [("numexpr-cve-2023-39631", "synthetic-direct"), ("numexpr-cve-2023-39631", "synthetic-transitive")]
    assert {c["seed"]: c["kind"] for c in cx if c["seed"] != "numexpr-cve-2023-39631"} == \
        {s: k for s, (_, k) in MIXED.items() if s != "numexpr-cve-2023-39631"}


# ---- the fixed run (2026-12-10) -------------------------------------------------------

def test_fixed_run_facts_read_metrics_json():
    assert paper.fixed_run_facts({"fixed_run": "unavailable", "fixed_run_reason": "no fixed version"},
                                 None) == ("unavailable", "no fixed version", None)
    assert paper.fixed_run_facts({"fixed_run": "clean", "fixed_run_installed": "2.4.2"},
                                 {"evidence": {"v_dyn_runs": [{"runs": []}]}}) == ("clean", None, "2.4.2")


def test_a_parent_stored_before_the_chain_trace_is_refused():
    from vexds.verify.dyn import OldVerdict
    old_parent = {"sample_id": "s1", "evidence": {"v_dyn_runs": [{"probes": [], "location_reached": True}]}}
    with pytest.raises(OldVerdict, match="s1: .*rebuild"):
        paper.fixed_run_facts({"fixed_run": "clean"}, old_parent)


def test_fixed_runs_count_parents_with_none_per_kind():
    rows = [_row("a", fixed_run="clean"),
            # no reading: admitted all the same (#186)
            _row("b", fixed_run="unavailable", fixed_run_reason="no fixed version"),
            _row("c", kind="synthetic-transitive", fixed_run="unavailable",
                 fixed_run_reason="the fixed image did not build: CalledProcessError"),
            _row("d", admitted=False, rejected_by="fixed_run", fixed_run="fires"),
            _row("e", admitted=False)]                       # never reached the fixed run
    fr = paper.fixed_runs(rows)
    assert (fr["checked"], fr["clean"], fr["fires"], fr["no_fixed_run"]) == (4, 1, 1, 2)
    assert fr["by_reason"] == {"image did not build": 1, "no fixed version": 1}
    assert fr["by_kind"]["synthetic-direct"]["seeds"] == {"b": "no fixed version"}
    assert paper.fixed_run_line(fr) == ("2 of 4 parents that reached the fixed run had no fixed-version "
                                        "reading (image did not build: 1, no fixed version: 1); 1 with "
                                        "the effect")


def test_the_causes_table_has_a_row_for_each_predicate_of_the_affected_row():
    """The affected row's predicate names live in rows.TABLE2; the store's copy
    (rejection.SYNTH_CHECKS, BLAMED_BY_CAUSE) and this table must name the same causes, in
    `rows.affected_causes`' order (12-22: Reach by its failing step, Client first)."""
    from vexds.store import rejection
    from vexds.verify.chain import rows
    row = rows.TABLE2[rows.AFFECTED]
    order = rows.affected_causes()
    want = [f"{run}:{c}" for run in ("x_a", "x_h") for c in order[run]]
    every = {f"{run}:{c}" for run, cells in (("x_a", row.x_a), ("x_h", row.x_h))
             for p in cells for c in rows.causes_of(p)}
    assert set(want) == every and "x_a:Pass_eps_order" in want and "x_a:Client" in want
    names = [c for c, _, _ in paper.CAUSES]
    assert [n for n in names if n.startswith(("x_a:", "x_h:"))] == want
    assert [c for c in rejection.V_DYN_CHECKS if c.startswith(("x_a:", "x_h:"))] == want
    assert set(want) <= set(rejection.BLAMED_BY_CAUSE)
    blamed = {c: b.lower() for c, b, _ in paper.CAUSES}
    assert {c: blamed[c] for c in want} == {c: rejection.BLAMED_BY_CAUSE[c] for c in want}
    # a C function is in the library but cannot be located (Mohannad's #189 approving review)
    seeds = [text for c, b, text in paper.CAUSES if c.endswith("_unlocated") and b == "seed"]
    assert len(seeds) == 4 and all("cannot be located in the library (absent, or no Python code" in t
                                   for t in seeds)
