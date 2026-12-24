"""`vexds seed transitive` and the wrapper named before the app (#37).

The transitive setting of a v2 direct seed is its four files with five edits (seed_id,
two header comments, `transitive: true` with `reach_via: []`, `v_stat.engine: codeql`).
The build has SYNTH name the wrapper M, checks the name against PyPI and passes refused
names back, all before any app is written; the gate refuses to verify while it is
unnamed (wiki/decisions/2026-11-11-seed-transitive-command.md). Pure Python: the model,
PyPI and Docker are stubbed.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.harvest.provenance import load as load_provenance
from vexds.spec.v2 import PROVENANCE_FILE
import yaml

from vexds.build import run as run_rq1
from vexds.build import synth as synthmod
from vexds.build.prompt import wrapper_name_messages
from vexds.cli.commands import COMMANDS
from vexds.harvest import cli as harvest_cli
from vexds.harvest import emit_v2
from vexds.harvest.transitive import SUFFIX, TransitiveError, _same_facts, main, make_transitive
from vexds.spec.models import is_transitive, load_seed
from vexds.spec.v2 import SeedBundle
from vexds.verify.gate import verify

REPO = Path(__file__).resolve().parents[2]
DIRECT_DIR = REPO / "datasets/paper10-direct/spec/seeds"
TRANSITIVE_DIR = REPO / "datasets/paper10/spec/seeds"
DIRECT = sorted(p for p in DIRECT_DIR.iterdir() if (p / "seed.yaml").is_file())
PYYAML = DIRECT_DIR / "pyyaml-cve-2020-14343"
PROVIDED = REPO / "datasets/realworld-direct/spec/seeds/titiler-multidim-ghsa-27vj-qcqg-25rc"
REFERENCE = REPO / "tests/fixtures/seeds_v2/ply-cve-2025-56005"


def _dump(b: SeedBundle, name: str, *exclude: str) -> dict:
    return getattr(b, name).model_dump(exclude={"seed_id", *exclude})


# --------------------------------------------------------------------------
# The folder: the direct seed's files with five edits
# --------------------------------------------------------------------------


@pytest.mark.parametrize("direct", DIRECT, ids=[p.name for p in DIRECT])
def test_a_direct_seed_gets_its_transitive_setting(direct, tmp_path):
    made = make_transitive(direct, tmp_path)
    assert made == tmp_path / f"{direct.name}-transitive"
    d, t = SeedBundle.load(direct), SeedBundle.load(made)
    assert {getattr(t, n).seed_id for n in ("seed", "synth", "verification", "mutation")} == {made.name}
    for name in ("seed", "mutation"):
        assert _dump(t, name) == _dump(d, name)
    assert _dump(t, "synth", "transitive", "reach_via") == _dump(d, "synth", "transitive", "reach_via")
    assert t.synth.transitive and t.synth.reach_via == []
    assert t.verification.v_stat.engine == "codeql"
    assert t.verification.v_dyn == d.verification.v_dyn
    assert t.verification.v_stat.mode == d.verification.v_stat.mode
    # The build reads it: transitive, no `app:` block, the wrapper left to the build.
    seed = load_seed(made)
    assert is_transitive(seed) and seed.app is None and seed.cve.location.reach_via == []


def test_only_the_edited_lines_change(tmp_path):
    """Text edits: comments and key order stay; the engine's own comment goes with it."""
    made = make_transitive(PYYAML, tmp_path)
    synth = (made / "synth.yaml").read_text()
    assert synth == (PYYAML / "synth.yaml").read_text().replace(
        "seed_id: pyyaml-cve-2020-14343\n", "seed_id: pyyaml-cve-2020-14343-transitive\n").replace(
        "transitive: false\nconsumer: synthesized\n",
        "transitive: true\nconsumer: synthesized\n"
        "# The wrapper M is SYNTH's: the build names it, checks the name is not on PyPI, and fills\n"
        "# reach_via before the app is generated (#37).\nreach_via: []\n")
    ver = (made / "verification.yaml").read_text()
    assert "engine: semgrep" not in ver and "Bandit's B506" not in ver
    assert "  # The transitive setting's: CodeQL and Pysa follow the app into the installed M (#103).\n" \
           "  engine: codeql\n  rule: B506\n" in ver
    seed = (made / "seed.yaml").read_text()
    assert seed.startswith("# The transitive setting of pyyaml-cve-2020-14343: ")
    assert "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343/ at " in seed
    assert seed.endswith((PYYAML / "seed.yaml").read_text().split("seed_id: pyyaml-cve-2020-14343\n")[1])
    assert (made / "mutation.yaml").read_text().startswith("# The direct seed's choices.\n")


def test_inline_comments_on_the_edited_lines_stay(tmp_path):
    """The reference seed comments its `seed_id` and `transitive: false` lines."""
    made = make_transitive(REFERENCE, tmp_path)
    assert SeedBundle.load(made).synth.transitive
    assert "seed_id: ply-cve-2025-56005-transitive           # <dist>-<advisory id>" \
        in (made / "seed.yaml").read_text()
    assert "\ntransitive: true              # true: the app reaches the library" \
        in (made / "synth.yaml").read_text()


@pytest.mark.parametrize("committed", sorted(p for p in TRANSITIVE_DIR.iterdir() if p.is_dir()),
                         ids=lambda p: p.name)
def test_the_hand_converted_seeds_keep_their_facts(committed, tmp_path):
    """The 7 converted by hand (#111) are what the command writes, but for their own
    port and path."""
    made = SeedBundle.load(make_transitive(DIRECT_DIR / committed.name.removesuffix("-transitive"),
                                           tmp_path))
    c = SeedBundle.load(committed)
    for name in ("seed", "mutation"):
        assert _dump(made, name, "provenance") == _dump(c, name, "provenance")
    assert made.verification.v_dyn == c.verification.v_dyn
    assert made.verification.v_stat.engine == c.verification.v_stat.engine == "codeql"


# --------------------------------------------------------------------------
# Every committed transitive seed stays equal to its direct seed (#127 review)
# --------------------------------------------------------------------------

SEED_ROOTS = sorted((REPO / "datasets").glob("*/spec/seeds"))
DIRECT_BY_ID = {p.name: p for root in SEED_ROOTS for p in root.iterdir()
                if (p / "seed.yaml").is_file() and not p.name.endswith(SUFFIX)}
COPIES = sorted((t, DIRECT_BY_ID[t.name.removesuffix(SUFFIX)]) for root in SEED_ROOTS
                for t in root.iterdir() if t.name.endswith(SUFFIX)
                and t.name.removesuffix(SUFFIX) in DIRECT_BY_ID)

#: The 7 converted by hand before the command (#111): their wrapper is named and their
#: interface chosen by hand. Only these fields may differ from the direct seed; `_same_facts`
#: checks the rest. (monai's and snorkel's V_stat mode, set to advisory after their runs, is hard
#: again since V_stat gates every synthesized program: 2026-11-25-full-runs-and-vstat-rule.)
_HAND = {"synth.app.launch.http", "synth.reach_via"}
HAND_SET = {
    "banks-cve-2026-44209-transitive": _HAND,
    "monai-cve-2025-58757-transitive": _HAND,
    "pyjwt-cve-2026-48522-transitive": _HAND,
    "pyyaml-cve-2020-14343-transitive": _HAND,
    "snorkel-cve-2026-31223-transitive": _HAND,
    "terminal-controller-cve-2025-61492-transitive": _HAND,
    "utcp-cli-cve-2026-45369-transitive": _HAND,
}


def _docs(folder: Path) -> dict:
    return {n: yaml.safe_load((folder / f"{n}.yaml").read_text()) or {}
            for n in ("seed", "synth", "verification", "mutation")}


def _take_direct(transitive: Path, direct: Path, fields: set[str]) -> SeedBundle:
    """`transitive` loaded with each of `fields` set back to the direct seed's value."""
    docs, theirs = _docs(transitive), _docs(direct)
    for field in fields:
        *parents, key = field.split(".")
        mine, src = docs, theirs
        for k in parents:
            mine, src = mine.setdefault(k, {}), (src or {}).get(k) or {}
        mine.pop(key, None)
        if key in src:
            mine[key] = src[key]
    return SeedBundle.from_docs(docs, split=(transitive / PROVENANCE_FILE).is_file(), seed_dir=transitive)


def _differing(a, b, at: str = "") -> list[str]:
    if isinstance(a, dict) and isinstance(b, dict):
        return [f for k in sorted(set(a) | set(b), key=str)
                for f in _differing(a.get(k), b.get(k), f"{at}.{k}" if at else k)]
    return [] if a == b else [at]


def _unexpected(direct: SeedBundle, made: SeedBundle) -> list[str]:
    """The fields that differ, but for the five edits when they hold the command's values."""
    edits = {"synth.transitive": made.synth.transitive is True,
             "synth.reach_via": made.synth.reach_via == [],
             "verification.v_stat.engine": made.verification.v_stat.engine == "codeql"}
    return [f for n in ("seed", "synth", "verification", "mutation")
            for f in _differing(getattr(direct, n).model_dump(exclude={"seed_id"}),
                                getattr(made, n).model_dump(exclude={"seed_id"}), n)
            if not edits.get(f)]


@pytest.mark.parametrize("transitive,direct", COPIES, ids=[t.name for t, _ in COPIES])
def test_a_transitive_seed_carries_its_direct_seeds_provenance(transitive, direct):
    """provenance.yaml (#190) is copied with the seed, its seed_id renamed."""
    mine, theirs = load_provenance(transitive), load_provenance(direct)
    assert (mine is None) == (theirs is None)
    if mine is not None:
        assert mine["seed_id"] == transitive.name
        # the values and how they were found; `notes` keeps each file's own comments
        assert (mine["moved"], mine["how"]) == (theirs["moved"], theirs["how"])


def test_every_transitive_copy_is_paired_with_its_direct_seed():
    names = {t.name for t, _ in COPIES}
    assert {p.name for p in TRANSITIVE_DIR.iterdir() if p.is_dir()} <= names
    assert set(HAND_SET) <= names


@pytest.mark.parametrize("transitive,direct", COPIES, ids=[t.name for t, _ in COPIES])
def test_a_transitive_seed_keeps_its_direct_seeds_facts(transitive, direct):
    """The facts are copied, so a fix to the direct seed fails here until the copy is
    written again (Mohannad on #127): remove the folder, run `vexds seed transitive`."""
    d = SeedBundle.load(direct)
    made = _take_direct(transitive, direct, HAND_SET.get(transitive.name, set()))
    try:
        _same_facts(d, made)
        return
    except TransitiveError as e:
        why = str(e)
    pytest.fail(f"{transitive.relative_to(REPO)} differs from {direct.relative_to(REPO)} in "
                f"{', '.join(_unexpected(d, made)) or '?'} ({why}); remove it and run `vexds seed "
                f"transitive {direct.relative_to(REPO)} --out {transitive.parent.relative_to(REPO)}`",
                pytrace=False)


def test_refusals(tmp_path):
    with pytest.raises(TransitiveError, match="provided app"):
        make_transitive(PROVIDED, tmp_path)
    with pytest.raises(TransitiveError, match="already transitive"):
        make_transitive(TRANSITIVE_DIR / "pyyaml-cve-2020-14343-transitive", tmp_path)
    with pytest.raises(TransitiveError, match="not a schema v2 seed folder"):
        make_transitive(tmp_path, tmp_path)
    make_transitive(PYYAML, tmp_path)
    with pytest.raises(TransitiveError, match="already exists"):
        make_transitive(PYYAML, tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["pyyaml-cve-2020-14343-transitive"]


def test_the_command_reports_each_seed(tmp_path, capsys):
    assert ("transitive", "vexds.harvest.transitive:main") in [c[:2] for c in COMMANDS["seed"]]
    assert main([str(PYYAML), "--out", str(tmp_path)]) == 0
    assert main([str(PYYAML), str(PROVIDED), "--out", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "already exists" in err and "provided app" in err


def test_harvest_writes_the_transitive_setting_too(tmp_path, monkeypatch):
    def fake_write(h, out_dir):
        shutil.copytree(PYYAML, out_dir / h.seed_id)
        return out_dir / h.seed_id, {"valid": True}
    monkeypatch.setattr(harvest_cli, "harvest", lambda vid, **kw: SimpleNamespace(
        seed_id="pyyaml-cve-2020-14343", disposition="eligible", gaps=[], top=None, disclosed=None,
        disclosed_by=None, pypi_name="pyyaml", category="deserialization"))
    monkeypatch.setattr(harvest_cli, "asdict", lambda h: {})
    monkeypatch.setattr(emit_v2, "write", fake_write)
    assert harvest_cli.harvest_main(["CVE-2020-14343", "--out", str(tmp_path), "--format", "v2",
                                     "--transitive"]) == 0
    row = json.loads((tmp_path / "harvest.json").read_text())[0]
    assert row["v2_transitive"]["path"].endswith("v2/pyyaml-cve-2020-14343-transitive")
    with pytest.raises(SystemExit):
        harvest_cli.harvest_main(["CVE-2020-14343", "--out", str(tmp_path), "--format", "legacy",
                                  "--transitive"])


# --------------------------------------------------------------------------
# The wrapper's name, before the app
# --------------------------------------------------------------------------


@pytest.fixture
def unnamed(tmp_path):
    return load_seed(make_transitive(PYYAML, tmp_path / "seeds"))


@pytest.mark.parametrize("package,function,why", [
    ("Config", "parse", "snake_case"),
    ("config_ingest", "class", "snake_case"),
    ("config_ingest", "class\n", "snake_case"),
    ("yaml", "load", "the vulnerable library itself"),
    ("pyyaml", "load", "the vulnerable library itself"),
    ("app", "run", "shadow app.py"),
    ("json", "parse", "standard-library"),
    ("requests", "get", "on PyPI"),
])
def test_a_wrapper_name_is_refused(unnamed, package, function, why):
    problem = synthmod.wrapper_name_problem(unnamed, package, function,
                                            on_pypi=lambda dist: dist == "requests")
    assert problem is not None and why in problem


def test_the_model_is_told_the_names_refused_so_far(unnamed, monkeypatch):
    answers = iter(['{"package": "yaml_loader", "function": "load"}',
                    "I cannot name it",
                    '{"package": "config_ingest", "function": "parse_config"}'])
    prompts = []

    def fake_chat(messages, model, max_tokens):
        prompts.append(messages[1]["content"])
        return next(answers), "fake", "fake-model", 10, 5
    monkeypatch.setattr(synthmod, "_chat", fake_chat)
    rec = synthmod.choose_wrapper_name(unnamed, on_pypi=lambda dist: dist == "yaml-loader")
    assert rec["reach_via"] == "config_ingest.parse_config"
    assert [t["refused"] for t in rec["tries"]][0] == "a project on PyPI"
    assert rec["tries"][1]["refused"].startswith("no usable answer")
    assert rec["prompt_tokens"] == 30 and rec["completion_tokens"] == 15
    assert "NAMES ALREADY REFUSED" not in prompts[0]
    assert "yaml_loader.load: a project on PyPI" in prompts[1] and "yaml.full_load" in prompts[0]


def test_a_seed_is_refused_after_five_names(unnamed, monkeypatch):
    monkeypatch.setattr(synthmod, "_chat", lambda messages, model, max_tokens: (
        '{"package": "yaml_tools", "function": "load"}', "fake", "fake-model", 1, 1))
    with pytest.raises(ValueError, match="no usable wrapper name after 5 tries: yaml_tools.load"):
        synthmod.choose_wrapper_name(unnamed, on_pypi=lambda dist: True)


def test_the_name_prompt_names_the_interface_and_the_rules(unnamed):
    text = wrapper_name_messages(unnamed, [("yaml_tools.load", "a project on PyPI")])[1]["content"]
    assert "HTTP server on 127.0.0.1:" in text and "not `pyyaml`" in text
    assert "  - yaml_tools.load: a project on PyPI" in text


def _stop_after(captured: dict):
    def stop(seed, out_dir, *args):
        captured["seed"] = seed
        return {"synth": None, "attempts": [], "seed": seed}
    return stop


def test_run_seed_names_the_wrapper_before_the_app(unnamed, tmp_path, monkeypatch):
    path = tmp_path / "seeds" / "pyyaml-cve-2020-14343-transitive"
    captured: dict = {}
    monkeypatch.setattr(run_rq1, "choose_wrapper_name", lambda seed: {
        "reach_via": "config_ingest.parse_config", "model": "fake", "backend": "fake",
        "tries": [{"name": "yaml_tools.load", "refused": "a project on PyPI"},
                  {"name": "config_ingest.parse_config", "refused": None}],
        "prompt_tokens": 1_000_000, "completion_tokens": 0})
    monkeypatch.setattr(run_rq1, "_freeze_dependencies", lambda seed, d: d / "requirements.lock")
    monkeypatch.setattr(run_rq1, "_synthetic_app", lambda seed, lock: seed)
    monkeypatch.setattr(run_rq1, "_generate_transitive_closure", _stop_after(captured))
    m = run_rq1.run_seed(str(path), tmp_path / "out", retry_app=1, retry_poc=1, cost_in=5,
                         cost_out=25, synthesize=True)
    assert captured["seed"].cve.location.reach_via == ["config_ingest.parse_config"]
    assert m["wrapper_name"]["cost_usd"] == 5.0
    saved = json.loads((tmp_path / "out" / path.name / "metrics.json").read_text())
    assert saved["wrapper_name"]["tries"][0]["refused"] == "a project on PyPI"
    assert load_seed(path).cve.location.reach_via == []          # the seed file is unchanged


def test_reuse_app_takes_the_name_the_reused_build_chose(unnamed, tmp_path, monkeypatch):
    path = tmp_path / "seeds" / "pyyaml-cve-2020-14343-transitive"
    reused = tmp_path / "reused" / path.name
    reused.mkdir(parents=True)
    (reused / "seed.json").write_text(json.dumps(
        {"cve": {"location": {"reach_via": ["config_ingest.parse_config"]}}}))
    captured: dict = {}
    monkeypatch.setattr(run_rq1, "choose_wrapper_name", lambda seed: pytest.fail("no model call"))
    monkeypatch.setattr(run_rq1, "_synthetic_app", lambda seed, lock: seed)
    monkeypatch.setattr(run_rq1, "_stage_frozen_closure", _stop_after(captured))
    run_rq1.run_seed(str(path), tmp_path / "out", retry_app=1, retry_poc=1, cost_in=0, cost_out=0,
                     reuse_from=tmp_path / "reused")
    assert captured["seed"].cve.location.reach_via == ["config_ingest.parse_config"]


def test_the_gate_refuses_an_unnamed_wrapper(unnamed):
    with pytest.raises(ValueError, match="verified only once its wrapper is named"):
        verify(SimpleNamespace(backend="docker"), unnamed, "", expect_affected=True)
