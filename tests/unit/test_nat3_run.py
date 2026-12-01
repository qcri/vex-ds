"""`vexds nat3 run` and the PR #218 (CISA vocabulary) blueprint entry: sample selection,
resume, the per-sample loop, config building from the CISA base config, the CISA verdict
mapping and the registry entry.

Pure Python: no image is built and no container runs (subprocess.run is faked).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.nat3 import recategorize as recat
from vexds.evaluate.generators.nat3 import run as nrun
from vexds.evaluate.generators.nat3 import runner as nat3
from vexds.evaluate.generators.nat3.remap import NAT3_VERSION_LIKE
from vexds.evaluate.generators.nat3.runner import (Nat3Runner, PreparedTarget, map_cisa,
                                                    nat3_config, vocabulary_of)
from vexds.evaluate.generators.registry import load_generator
from vexds.store import db as dbmod

CISA = "nat3-cisa-gemma4-26b-a4b"
GEMMA = "nat3-gemma4-26b-a4b"
V = "test-version"
K = ("nat", "test-model", V)        #: a run_key

# ── a small dataset DB ───────────────────────────────────────────────────────

#: (sample_id, seed_id, repo_path, held_out)
SAMPLES = [
    ("s-a-synth", "aaa-cve-1", "aaa-cve-1/synth", 0),
    ("s-a-synth-obf", "aaa-cve-1", "aaa-cve-1/synth.obf-rename_locals", 1),
    ("s-a-vcnp", "aaa-cve-1", "aaa-cve-1/mut-vcnp_dummy_function", 0),
    ("s-a-vcnp-obf", "aaa-cve-1", "aaa-cve-1/mut-vcnp_dummy_function.obf-alias_imports", 1),
    ("s-b-synth", "pyyaml-cve-2020-14343", "pyyaml-cve-2020-14343/synth", 0),
    ("s-b-vcca-obf", "pyyaml-cve-2020-14343",
     "pyyaml-cve-2020-14343/mut-vccnbca_constant_arg.obf-rename_locals", 1),
]


def _db(path: Path, done: dict[str, tuple] | None = None,
        truth: dict[str, str | None] | None = None):
    """A DB with SAMPLES; `done` maps sample_id -> the run_key of a stored row, `truth`
    sample_id -> its vex_status (default affected; None stores NULL)."""
    conn = dbmod.connect(path / "vexds.db")
    for sid, seed, repo, held in SAMPLES:
        conn.execute("INSERT OR IGNORE INTO seeds (seed_id, library_purl, library_version, cve_id)"
                     " VALUES (?, 'pkg:pypi/pyyaml@5.3.1', '5.3.1', 'CVE-2020-14343')", (seed,))
        conn.execute("INSERT OR IGNORE INTO runs (run_id, seed_id) VALUES (?, ?)",
                     (f"run-{seed}", seed))
        conn.execute("INSERT INTO programs (program_id, run_id, repo_path) VALUES (?, ?, ?)",
                     (f"p-{sid}", f"run-{seed}", repo))
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, held_out) "
                     "VALUES (?, ?, ?, ?)",
                     (sid, f"p-{sid}", (truth or {}).get(sid, "affected"), held))
    for sid, (gen, model, version) in (done or {}).items():
        conn.execute("INSERT INTO generator_verdicts (program_id, sample_id, generator, "
                     "generator_model, nat_version) VALUES (?, ?, ?, ?, ?)",
                     (f"p-{sid}", sid, gen, model, version))
    conn.commit()
    return conn


def _ids(todo):
    return [s["sample_id"] for s in todo]


@pytest.mark.parametrize("repo,form", [
    ("aaa/synth", "synth"),
    ("aaa/synth.obf-rename_locals", "synth"),
    ("aaa/mut-vcnp_dummy_function", "vcnp_dummy_function"),
    ("aaa/mut-vccnbca_constant_arg.obf-alias_imports", "vccnbca_constant_arg"),
])
def test_sample_form_is_read_from_the_repo_path(repo, form):
    assert nrun.sample_form(repo) == form


def test_canonical_twins_and_all(tmp_path):
    conn = _db(tmp_path)
    canonical, _ = nrun.select_todo(conn, K, "canonical")
    twins, _ = nrun.select_todo(conn, K, "twins")
    every, _ = nrun.select_todo(conn, K, "all")
    assert _ids(canonical) == ["s-a-synth", "s-a-vcnp", "s-b-synth"]       # seed, then sample order
    assert _ids(twins) == ["s-a-synth-obf", "s-a-vcnp-obf", "s-b-vcca-obf"]
    assert sorted(_ids(every)) == sorted(_ids(canonical) + _ids(twins))


def test_skip_seed_and_skip_form_cover_the_twins_too(tmp_path):
    conn = _db(tmp_path)
    todo, counts = nrun.select_todo(conn, K, "all", skip_seeds=["pyyaml-*"],
                                    skip_forms=["vcnp_dummy_function"])
    assert _ids(todo) == ["s-a-synth", "s-a-synth-obf"]
    assert counts == {"done": 0, "skipped": 4, "unadmitted": 0}


def test_resume_skips_rows_of_this_generator_version_only(tmp_path):
    conn = _db(tmp_path, done={"s-a-synth": K, "s-a-vcnp": ("nat", "test-model", "another")})
    todo, counts = nrun.select_todo(conn, K, "canonical")
    assert _ids(todo) == ["s-a-vcnp", "s-b-synth"]
    assert counts == {"done": 1, "skipped": 0, "unadmitted": 0}


def test_resume_skips_rows_of_this_model_only(tmp_path):
    # nat3-nemotron and nat3-claude-opus-4-6 share a generator_version: a row of one is not
    # a done sample for the other (score_one would not find it in its cache either).
    nemotron, claude = load_generator("nat3-nemotron"), load_generator("nat3-claude-opus-4-6")
    assert nemotron.generator_version == claude.generator_version
    conn = _db(tmp_path, done={"s-a-synth": nrun.run_key(claude)})
    todo, counts = nrun.select_todo(conn, nrun.run_key(nemotron), "canonical")
    assert _ids(todo) == ["s-a-synth", "s-a-vcnp", "s-b-synth"] and counts["done"] == 0
    todo, counts = nrun.select_todo(conn, nrun.run_key(claude), "canonical")
    assert _ids(todo) == ["s-a-vcnp", "s-b-synth"] and counts["done"] == 1


UNADMITTED = {"s-b-synth": "under_investigation", "s-a-vcnp": "not_affected"}


def test_unadmitted_samples_are_skipped_and_counted_by_default(tmp_path):
    conn = _db(tmp_path, done={"s-b-synth": K}, truth=UNADMITTED)
    todo, counts = nrun.select_todo(conn, K, "canonical")
    assert _ids(todo) == ["s-a-synth", "s-a-vcnp"]                        # not_affected stays
    assert counts == {"done": 0, "skipped": 0, "unadmitted": 1}            # counted before done
    todo, _ = nrun.select_todo(conn, K, "canonical", sample_ids=["s-b-synth"])
    assert todo == []


def test_include_unadmitted_keeps_them(tmp_path):
    conn = _db(tmp_path, truth=UNADMITTED)
    todo, counts = nrun.select_todo(conn, K, "canonical", include_unadmitted=True)
    assert _ids(todo) == ["s-a-synth", "s-a-vcnp", "s-b-synth"]
    assert counts["unadmitted"] == 0


def test_an_unadmitted_twin_is_skipped_with_samples_twins(tmp_path):
    conn = _db(tmp_path, truth={"s-a-vcnp-obf": "under_investigation"})
    todo, counts = nrun.select_todo(conn, K, "twins")
    assert _ids(todo) == ["s-a-synth-obf", "s-b-vcca-obf"]
    assert counts == {"done": 0, "skipped": 0, "unadmitted": 1}


def test_null_and_fixed_truth_are_unadmitted(tmp_path):
    conn = _db(tmp_path, truth={"s-a-synth": None, "s-b-synth": "fixed"})
    assert conn.execute("SELECT vex_status FROM samples WHERE sample_id = 's-a-synth'"
                        ).fetchone()[0] is None
    todo, counts = nrun.select_todo(conn, K, "canonical")
    assert _ids(todo) == ["s-a-vcnp"]
    assert counts == {"done": 0, "skipped": 0, "unadmitted": 2}
    todo, _ = nrun.select_todo(conn, K, "canonical", include_unadmitted=True)
    assert _ids(todo) == ["s-a-synth", "s-a-vcnp", "s-b-synth"]


def test_dry_run_and_summary_show_the_unadmitted_skip(tmp_path, monkeypatch, capsys):
    _db(tmp_path, truth=UNADMITTED).close()
    monkeypatch.setattr(nrun, "Nat3Runner", None)          # never constructed
    base = ["--dataset", str(tmp_path), "--generator", CISA, "--run-tag", "x", "--dry-run"]
    assert nrun.main(base) == 0
    out = capsys.readouterr().out
    assert f"TODO {tmp_path.name} 2 (already done 0, skipped 0, skipped unadmitted 1)" in out
    assert "skipped 0, skipped unadmitted 1" in out.split("SUMMARY ", 1)[1]
    assert "s-b-synth" not in out
    assert nrun.main(base + ["--include-unadmitted"]) == 0
    out = capsys.readouterr().out
    assert f"TODO {tmp_path.name} 3 " in out and "unadmitted included" in out and "s-b-synth" in out


def test_sample_id_wins_over_the_sample_set_and_limit_cuts(tmp_path):
    conn = _db(tmp_path)
    todo, _ = nrun.select_todo(conn, K, "canonical", sample_ids=["s-b-vcca-obf"])
    assert _ids(todo) == ["s-b-vcca-obf"]
    todo, _ = nrun.select_todo(conn, K, "all", limit=2)
    assert len(todo) == 2


# ── the loop ─────────────────────────────────────────────────────────────────


class FakeRunner:
    """Stands in for Nat3Runner: s-a-synth fails (rc 2), s-a-vcnp raises, the rest score."""

    def __init__(self, spec, dataset, run_id=None):
        self.spec, self.dataset, self.run_id = spec, Path(dataset), run_id
        self.run_dir = self.dataset / "nat3_runs" / run_id
        self.image = "vuln-analysis:test"
        self.scored = []

    def preflight(self):
        pass

    def setup(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)

    def teardown(self):
        pass

    def prepare(self, s):
        if s["sample_id"] == "s-a-vcnp":
            raise SystemExit("image leaks the label, refusing to run")
        return s["sample_id"]

    def score(self, s, prepared):
        self.scored.append(prepared)
        if prepared == "s-a-synth":
            return ScoreResult(None, None, None, None, 2, 1.0, {"log_tail": "boom\nlast line"})
        return ScoreResult("affected", "none", "affected", None, 0, 3.0, {})


def _args(datasets, **kw):
    a = dict(dataset=datasets, generator=CISA, run_tag="cisa1", samples="canonical",
             skip_seed=[], skip_form=[], sample_id=[], limit=None, include_unadmitted=False,
             dry_run=False)
    a.update(kw)
    a["argv"] = ["--run-tag", a["run_tag"]]
    return SimpleNamespace(**a)


def test_a_failure_records_nothing_and_the_loop_goes_on(tmp_path, monkeypatch, capsys):
    _db(tmp_path).close()
    monkeypatch.setattr(nrun, "Nat3Runner", FakeRunner)
    spec = load_generator(CISA)
    st = nrun.run_dataset(tmp_path, spec, _args([tmp_path]))
    assert st["new"] == 1 and st["failed"] == ["s-a-synth", "s-a-vcnp"]
    out = capsys.readouterr().out.splitlines()
    done = [ln for ln in out if ln.startswith("DONE ")]
    assert len(done) == 3 and len([ln for ln in out if ln.startswith("START ")]) == 3
    assert "rc=2" in done[0] and "FAILED boom last line" in done[0]
    assert "rc=1" in done[1] and "ERROR SystemExit: image leaks" in done[1]
    assert "rc=0" in done[2] and "mapped=(affected, -)" in done[2]
    conn = dbmod.connect(tmp_path / "vexds.db")
    rows = conn.execute("SELECT sample_id, nat_version FROM generator_verdicts").fetchall()
    assert [tuple(r) for r in rows] == [("s-b-synth", spec.generator_version)]
    run_txt = (tmp_path / "nat3_runs" / f"cisa1-{tmp_path.name}" / "RUN.txt").read_text()
    assert "vexds commit: " in run_txt and "start: " in run_txt and "\nend: " in run_txt
    assert spec.generator_version in run_txt and "failed 2 s-a-synth s-a-vcnp" in run_txt

    # a second run resumes: only the two failures are left
    todo, counts = nrun.select_todo(conn, nrun.run_key(spec), "canonical")
    assert _ids(todo) == ["s-a-synth", "s-a-vcnp"] and counts["done"] == 1


def test_the_loop_never_scores_an_unadmitted_sample_and_run_txt_counts_it(tmp_path,
                                                                          monkeypatch):
    _db(tmp_path, truth={"s-a-synth": "under_investigation", "s-a-vcnp": "fixed"}).close()
    runners = []

    class Recording(FakeRunner):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            runners.append(self)

    monkeypatch.setattr(nrun, "Nat3Runner", Recording)
    st = nrun.run_dataset(tmp_path, load_generator(CISA), _args([tmp_path]))
    assert runners[0].scored == ["s-b-synth"] and st["unadmitted"] == 2 and not st["failed"]
    run_txt = (tmp_path / "nat3_runs" / f"cisa1-{tmp_path.name}" / "RUN.txt").read_text()
    assert "1 to do (canonical), 0 already done, 0 skipped, skipped unadmitted 2" in run_txt


def test_main_refuses_a_generator_that_is_not_nat3(tmp_path):
    _db(tmp_path).close()
    with pytest.raises(SystemExit, match="not nat3"):
        nrun.main(["--dataset", str(tmp_path), "--generator", "nat-qwen", "--run-tag", "x"])


def test_dry_run_scores_nothing(tmp_path, monkeypatch, capsys):
    _db(tmp_path).close()
    monkeypatch.setattr(nrun, "Nat3Runner", None)          # never constructed
    assert nrun.main(["--dataset", str(tmp_path), "--generator", CISA, "--run-tag", "x",
                      "--samples", "twins", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "TODO " + tmp_path.name + " 3 " in out and "s-b-vcca-obf" in out


# ── the CISA base config (PR #218, config-cisa-vex.yml, trimmed) ─────────────

CISA_BASE = {
    "general": {"use_uvloop": True},
    "llms": {
        "cve_researcher_llm": {"_type": "nim", "model_name": "m", "temperature": 0.15,
                               "max_tokens": 16384},
        "nemotron_lightning_llm": {"_type": "nim", "model_name": "m", "temperature": 0.7,
                                   "top_p": 0.7, "max_tokens": 65536,
                                   "chat_template_kwargs": {"enable_thinking": True}},
        "vex_llm": {"_type": "nim", "model_name": "m", "temperature": 0.0, "max_tokens": 4096},
    },
    "functions": {"vex_categorizer": {"_type": "vex_categorizer", "llm_name": "vex_llm",
                                      "vocabulary": "cisa", "output_subdir": "vex_results"}},
    "workflow": {"_type": "cve_pipeline", "cache_namespace": "nemotron-3-ultra-550b-a55b-v1",
                 "cache_stage_namespaces": {"vex_categorizer": "cisa-vex-nemotron-3-ultra-550b-a55b-v1"},
                 "output_dir": ".tmp/outputs"},
}


def test_config_from_the_cisa_base_keeps_the_vocabulary_and_gemmas_settings():
    llm = load_generator(CISA).raw["llm"]
    cfg = nat3_config(CISA_BASE, llm, "cisa1-synthetic-direct")
    assert vocabulary_of(cfg) == "cisa" and vocabulary_of({"functions": {}}) == "cyclonedx"
    assert cfg["functions"]["vex_categorizer"] == CISA_BASE["functions"]["vex_categorizer"]
    roles = cfg["llms"]
    assert {r["model_name"] for r in roles.values()} == {"hosted_vllm/gemma-4-26b-a4b-it"}
    assert {r["api_key"] for r in roles.values()} == {"EMPTY"}
    assert roles["nemotron_lightning_llm"]["max_tokens"] == 16384          # capped
    assert roles["nemotron_lightning_llm"]["temperature"] == 0.7           # NAT's own sampling
    assert roles["vex_llm"]["temperature"] == 0.0 and roles["vex_llm"]["max_tokens"] == 4096
    wf = cfg["workflow"]
    assert wf["cache_namespace"] == "vexds-cisa1-synthetic-direct"
    assert wf["cache_stage_namespaces"] == {
        "vex_categorizer": "vexds-cisa1-synthetic-direct-vex_categorizer"}
    assert wf["output_dir"] == "/work/outputs"


def _fake_docker(calls, stdout=""):
    def run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")
    return run


def test_setup_reads_the_entrys_base_config_and_takes_its_vocabulary(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(nat3.subprocess, "run", _fake_docker(calls, yaml.safe_dump(CISA_BASE)))
    r = Nat3Runner(load_generator(CISA), tmp_path, run_id="cisa1-x")
    r.setup()
    r.teardown()
    assert calls[0][-2:] == ["vuln-analysis:pr218-501a448",
                             "/workspace/src/vuln_analysis/configs/config-cisa-vex.yml"]
    assert r.vocabulary == "cisa"
    written = yaml.safe_load((tmp_path / "nat3_runs" / "cisa1-x" / "nat-config.yml").read_text())
    assert written["functions"]["vex_categorizer"]["vocabulary"] == "cisa"


def test_the_3_0_0_entries_keep_config_yml(tmp_path):
    assert nat3.blueprint_config_path(load_generator(GEMMA).raw) == nat3.BLUEPRINT_CONFIG


@pytest.mark.parametrize("label_in_image,ok", [("501a448952525bceb01e36e71c162196b3261903", True),
                                               ("<no value>", False)])
def test_preflight_wants_the_image_built_from_the_pinned_commit(tmp_path, monkeypatch,
                                                                label_in_image, ok):
    (tmp_path / "vexds.db").touch()
    monkeypatch.setattr(nat3.subprocess, "run", _fake_docker([], label_in_image + "\n"))
    r = Nat3Runner(load_generator(CISA), tmp_path, run_id="x")
    if ok:
        r.preflight()
    else:
        with pytest.raises(SystemExit, match="rebuild it from"):
            r.preflight()


# ── the CISA verdict mapping ────────────────────────────────────────────────


@pytest.mark.parametrize("status,label,want", [
    ("affected", "none", ("affected", None)),
    ("not_affected", "vulnerable_code_not_in_execute_path",
     ("not_affected", "vulnerable_code_not_in_execute_path")),
    ("not_affected", "vulnerable_code_cannot_be_controlled_by_adversary",
     ("not_affected", "vulnerable_code_cannot_be_controlled_by_adversary")),
    ("fixed", "none", ("Off", "Off")),
    ("under_investigation", "none", ("Off", "Off")),
])
def test_cisa_vocabulary_run_is_mapped_by_map_cisa(tmp_path, monkeypatch, status, label, want):
    r = Nat3Runner(load_generator(CISA), tmp_path, run_id="cisa1-x")
    r.vocabulary = "cisa"                                   # as setup() finds it
    work = tmp_path / "w"
    (work / "outputs" / "vex_results").mkdir(parents=True)
    (work / "outputs" / "vex_results" / "CVE-1.json").write_text(
        json.dumps({"status": status, "justification": label}))
    monkeypatch.setattr(nat3.subprocess, "run", _fake_docker([]))
    t = PreparedTarget(sample_id="s", opaque="t0", image_tag="vexds-target/app:t0",
                       image_digest="sha256:0", work=work, host_input_path=work / "input.json")
    res = r.score({"sample_id": "s"}, t)
    assert res.rc == 0 and (res.mapped_status, res.mapped_justification) == want
    assert (res.status_raw, res.label_raw) == (status, label)
    assert res.raw_blob["mapping"] == recat.MAPPING_ID == nat3.CISA_MAPPING_ID
    assert res.raw_blob["vocabulary"] == "cisa"
    assert res.raw_blob["blueprint_source"]["commit"].startswith("501a448")


def test_recategorize_uses_the_same_cisa_mapping():
    assert recat.map_cisa is map_cisa and recat.CISA_JUSTIFICATIONS is nat3.CISA_JUSTIFICATIONS


# ── the registry entry ──────────────────────────────────────────────────────


def test_cisa_entry_is_gemma_on_the_pr218_blueprint():
    cisa, gemma = load_generator(CISA), load_generator(GEMMA)
    assert cisa.tool == "nat3" and cisa.enabled
    for k in ("llm", "docker_network", "secrets", "skip_web_research"):
        assert cisa.raw[k] == gemma.raw[k], k
    assert cisa.raw["llm"]["max_tokens_cap"] == 16384 and not cisa.raw["llm"]["drop_sampling"]
    for k in ("weights", "server", "synth_model"):
        assert cisa.provenance[k] == gemma.provenance[k], k
    assert "11,728" in cisa.provenance["max_tokens_cap"]
    assert cisa.generator_model == gemma.generator_model
    assert cisa.raw["image"] == "vuln-analysis:pr218-501a448"
    assert cisa.raw["blueprint_source"]["commit"] == "501a448952525bceb01e36e71c162196b3261903"
    assert cisa.raw["blueprint_source"]["repo"].endswith("NVIDIA-AI-Blueprints/vulnerability-analysis.git")
    assert cisa.raw["blueprint_config"] == "config-cisa-vex.yml"
    assert "blueprint_tag" not in cisa.raw


def test_cisa_entry_has_its_own_identity_and_is_never_remapped_as_3_0_0():
    cisa = load_generator(CISA)
    from vexds.evaluate.generators.registry import load_registry
    others = {s.generator_version for n, s in load_registry().items() if n != CISA}
    assert cisa.generator_version not in others
    assert "3.0.0" not in cisa.generator_version and "501a448" in cisa.generator_version
    assert "CISA" in cisa.generator_version and "gemma-4-26b-a4b-it-fp8" in cisa.generator_version
    import fnmatch
    assert not fnmatch.fnmatch(cisa.generator_version, NAT3_VERSION_LIKE.replace("%", "*"))
