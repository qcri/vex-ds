"""P12: a synthetic parent loses SYNTH's comments once admitted (Jawed, 2026-11-17).

The helper (build/strip_comments.py) keeps line numbers, the shebang and the
encoding line, strings and docstrings, and refuses a strip that changes the syntax
tree. The build (build/run.py) archives the stripped parent and mutates and
obfuscates it; a staged app keeps its comments, the PoC is never stripped.
Pure Python: Docker, SYNTH and the verifiers are stubbed, so the build is run
through run_seed with a fake `verify` (the real mutations and obfuscators run).
"""

from __future__ import annotations

import io
import json
import tokenize
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build import run
from vexds.build import strip_comments as sc
from vexds.build.strip_comments import CommentStripRefused, same_tree, strip_comments
from vexds.build.synth import SynthResult
from vexds.build.writer import _sha
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import load_seed
from vexds.verify.gate import VDynResult, VerdictBreakdown, VSpecResult, VStatResult

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "tests" / "fixtures" / "seeds"
DIRECT_SEED = SEEDS / "pyyaml_cve_2020_14343.yaml"
TRANSITIVE_SEED = SEEDS / "pyyaml_cve_2020_14343_transitive.yaml"


def _comments(source: str) -> list[str]:
    return [t.string for t in tokenize.generate_tokens(io.StringIO(source).readline)
            if t.type == tokenize.COMMENT]


# ---- the helper ----

APP = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Config service. Lines starting with # are skipped."""
import sys
import yaml


def handle(body):
    # Pass attacker-controlled input directly to yaml.load (unsafe)
    data = yaml.load(body, Loader=yaml.Loader)  # RCE here
    tag = "#not-a-comment"
    return str(data) + tag


if __name__ == "__main__":
    print(handle(sys.stdin.read()))
'''


def test_a_full_line_comment_becomes_an_empty_line_and_a_trailing_one_goes():
    out = strip_comments(APP)
    lines, before = out.source.splitlines(), APP.splitlines()
    assert len(lines) == len(before)
    assert lines[8] == ""                                   # the full-line comment
    assert lines[9] == "    data = yaml.load(body, Loader=yaml.Loader)"   # trailing, and its spaces
    assert out.removed == 2
    # Every other line is unchanged.
    assert [a for i, a in enumerate(lines) if i not in (8, 9)] == \
           [b for i, b in enumerate(before) if i not in (8, 9)]


def test_the_shebang_and_the_encoding_line_stay():
    out = strip_comments(APP)
    assert _comments(out.source) == ["#!/usr/bin/env python3", "# -*- coding: utf-8 -*-"]


@pytest.mark.parametrize("line", ["# coding=latin-1", "# vim: set fileencoding=utf-8 :"])
def test_an_encoding_line_on_line_two_stays(line):
    src = f"#!/usr/bin/env python3\n{line}\nx = 1  # one\n"
    assert strip_comments(src).source == f"#!/usr/bin/env python3\n{line}\nx = 1\n"


def test_a_shebang_or_encoding_further_down_is_a_comment():
    src = "x = 1\ny = 2\n# coding: utf-8\n#!/bin/sh\n"
    out = strip_comments(src)
    assert out.source == "x = 1\ny = 2\n\n\n" and out.removed == 2


COPILOT = "import yaml  # unsafe decoding: yaml.load on attacker input"


def test_a_trailing_comment_that_looks_like_an_encoding_line_goes():
    """PEP 263: the declaration is a comment-only line. A trailing comment on line
    1 or 2 that matches `coding[:=]` ("decoding:") is an ordinary comment."""
    src = f"{COPILOT}\nx = 1  # attacker\n"
    out = strip_comments(src)
    assert out.source == "import yaml\nx = 1\n" and out.removed == 2
    src = f"import sys\n{COPILOT}\n"
    out = strip_comments(src)
    assert out.source == "import sys\nimport yaml\n" and out.removed == 1


@pytest.mark.parametrize("src", [
    "# -*- coding: utf-8 -*-\nx = 1  # one\n",
    "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nx = 1  # one\n",
    "\n# -*- coding: utf-8 -*-\nx = 1  # one\n",
])
def test_a_real_encoding_line_on_line_one_or_after_a_shebang_stays(src):
    out = strip_comments(src)
    assert out.source == src.replace("  # one", "") and out.removed == 1


def test_an_encoding_line_two_after_a_code_line_one_is_a_comment():
    src = "import os\n# -*- coding: utf-8 -*-\n"
    out = strip_comments(src)
    assert out.source == "import os\n\n" and out.removed == 1


def test_hashes_in_strings_and_docstrings_are_not_comments():
    src = ('def f():\n    """Doc # with a hash\n    # and a line like a comment\n    """\n'
           '    s = "a # b"  # real\n    return f"{s} #x", \'#\'\n')
    out = strip_comments(src)
    assert out.removed == 1
    assert out.source == src.replace('  # real', '')


def test_a_comment_inside_brackets_and_crlf_endings():
    src = "x = (1,  # one\r\n     2)\r\n# end\r\n"
    assert strip_comments(src).source == "x = (1,\r\n     2)\r\n\r\n"


def test_a_source_without_comments_is_unchanged():
    src = "import os\n\nprint(os.sep)\n"
    out = strip_comments(src)
    assert out.source == src and out.removed == 0


def test_the_tree_check():
    assert same_tree(APP, strip_comments(APP).source)
    assert not same_tree("x = 1\n", "x = 2\n")                 # another program
    assert not same_tree("x = 1\ny = 2\n", "x = 1; y = 2\n")   # same tree, a line lost
    assert not same_tree("x = 1\n", "x = (\n")                  # does not parse


def test_a_strip_that_changes_the_program_is_refused(monkeypatch):
    """The tree check guards the strip itself: a stripper that broke the program
    (here one that also drops the sink's line) is refused, never returned."""
    real = sc._drop_comments

    def broken(source):
        out, n = real(source)
        return out.replace("    data = yaml.load(body, Loader=yaml.Loader)", "    data = body"), n
    monkeypatch.setattr(sc, "_drop_comments", broken)
    with pytest.raises(CommentStripRefused, match="tree check"):
        strip_comments(APP)


def test_a_source_that_does_not_tokenize_is_refused():
    with pytest.raises(CommentStripRefused):
        strip_comments('x = """never closed\n')


# ---- the build: run_seed over a direct synthetic parent ----

POC = "# send the payload\nprint('poc')\n"
CALLS = [{"qualname": "load", "args": [
    {"name": "stream", "repr": "'a: 1'", "literal": True},
    {"name": "Loader", "repr": "<class 'yaml.loader.Loader'>", "literal": False}]}]


def _admitted():
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=True, side_effect_observed=True, runnable=True,
                         server_exit_code=0, duration_s=0.1, detail="dyn", probes=[]))


def _stub_build(monkeypatch, tmp_path):
    """A direct seed's whole build, stubbed below the pipeline: SYNTH admits APP
    (written to the workdir, as the real loop does), the fixed run is clean, every
    verdict admits. Returns the sources `verify` was given after the parent."""
    workdir = tmp_path / "workdir"
    verified: list[str] = []

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        workdir.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=workdir, backend="host")

    def fake_synth(seed, sandbox, *a, **kw):
        (sandbox.workdir / "app.py").write_text(APP)
        synth = SynthResult(app_files={"app.py": APP}, poc_py=POC)
        return {"synth": synth, "aff_verdict": _admitted(), "attempts": [
            {"attempt": 0, "admitted": True, "synth_s": 0.0, "prompt_tokens": 0,
             "completion_tokens": 0}]}

    def fake_verify(sandbox, seed, source, **kw):
        verified.append(source)
        return _admitted()

    monkeypatch.setattr(run, "SEEDS_DIR", DIRECT_SEED.parent)
    monkeypatch.setattr(run, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run, "synth_with_retry", fake_synth)
    monkeypatch.setattr(run, "fixed_run", lambda sb, seed: None)
    monkeypatch.setattr(run, "fixed_state", lambda reading: "clean")
    monkeypatch.setattr(run, "apply_fixed_reading", lambda aff, reading: True)
    monkeypatch.setattr(run, "parent_sink_calls", lambda v: CALLS)
    monkeypatch.setattr(run, "verify", fake_verify)
    monkeypatch.setattr(dockersandbox, "freeze_cve_image", lambda *a, **kw: "PyYAML==5.3.1\n")
    monkeypatch.setattr(dockersandbox, "ensure_app_image",            # a direct seed has no M
                        lambda *a, **kw: pytest.fail("no app image for a direct seed"))
    return workdir, verified


def test_the_build_archives_mutates_and_obfuscates_the_stripped_parent(tmp_path, monkeypatch):
    workdir, verified = _stub_build(monkeypatch, tmp_path)
    seed = load_seed(DIRECT_SEED)
    m = run.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                     cost_in=0, cost_out=0)
    out = tmp_path / "out" / seed.seed_id
    stripped = strip_comments(APP).source
    assert m["comments_stripped"] == {"app.py": 2}

    # The parent: its code, its sample and the workdir the mutants are verified in.
    assert (out / "synth" / "code" / "app.py").read_text() == stripped
    sample = json.loads((out / "synth" / "sample.json").read_text())
    assert sample["program"]["source_archive_uri"] == _sha(stripped) != _sha(APP)
    assert (workdir / "app.py").read_text() == stripped

    # The mutants and every twin: no comment but the shebang and encoding line.
    progs = {p.parent.parent.name: p.read_text() for p in out.glob("*/code/app.py")}
    assert {"mut-vcniep_dead_guard", "mut-vccnbca_constant_arg"} <= set(progs)
    assert "if False:" in progs["mut-vcniep_dead_guard"]
    assert "yaml.load('a: 1'" in progs["mut-vccnbca_constant_arg"]
    obfs = [n for n in progs if ".obf-" in n]
    assert any(n.startswith("synth.obf-") for n in obfs)
    assert any(n.startswith("mut-vcniep_dead_guard.obf-") for n in obfs)
    assert any(n.startswith("mut-vccnbca_constant_arg.obf-") for n in obfs)
    for name, src in progs.items():
        assert not [c for c in _comments(src) if not c.startswith(("#!", "# -*-"))], name
        assert "attacker-controlled" not in src and "RCE here" not in src, name
    assert verified and all("attacker-controlled" not in s for s in verified)

    # The PoC is not stripped.
    assert (out / "shared" / "poc.py").read_text() == POC


def test_a_refused_strip_makes_no_samples(tmp_path, monkeypatch):
    _stub_build(monkeypatch, tmp_path)

    def refuse(source):
        raise CommentStripRefused("stripping the comments changed the program (tree check, P12)")
    monkeypatch.setattr(run, "strip_comments", refuse)
    seed = load_seed(DIRECT_SEED)
    m = run.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                     cost_in=0, cost_out=0)
    out = tmp_path / "out" / seed.seed_id
    assert m["synth"]["admitted"] is False and m["synth"]["rejected_by"] == "comment_strip"
    assert "app.py" in m["synth"]["error"] and "tree check" in m["synth"]["error"]
    assert m["counts"]["n_samples"] == 0
    assert not (out / "synth").exists() and not list(out.glob("mut-*"))
    rejected = list(out.glob("rejected/*/code/app.py"))
    assert rejected and rejected[0].read_text() == APP          # kept as SYNTH wrote it
    assert json.loads((out / "metrics.json").read_text())["synth"]["rejected_by"] == "comment_strip"


# ---- what is stripped: a closure's app files and its M, not the PoC ----

M_SRC = ('"""Config loader: yaml.load with the full Loader (the RCE)."""\n'
         "import yaml  # L\n\n\ndef parse_config(t):\n"
         "    # unsafe on purpose\n    return yaml.load(t, Loader=yaml.Loader)\n")
M_REL = "config-ingest/config_ingest/__init__.py"


def _closure(tmp_path):
    """A promoted transitive closure: synth/code/ (app.py, a helper, a poc.py),
    shared/deps/config-ingest/ (M, with comments and a docstring), the workdir as
    the sandbox stages it (the code dir's files, no M) and SYNTH's result."""
    code = tmp_path / "synth" / "code"
    (code / "helpers").mkdir(parents=True)
    (code / "app.py").write_text("import config_ingest  # the wrapper\n")
    (code / "helpers" / "util.py").write_text("# util\nX = 1\n")
    (code / "poc.py").write_text("# poc\nprint(1)\n")
    deps = tmp_path / "shared" / "deps"
    (deps / M_REL).parent.mkdir(parents=True)
    (deps / M_REL).write_text(M_SRC)
    (deps / "config-ingest" / "pyproject.toml").write_text("[project]\nname = 'config-ingest'\n")
    lock = tmp_path / "requirements.lock"
    lock.write_text("PyYAML==5.3.1\n")
    seed = run._retarget(load_seed(TRANSITIVE_SEED), code, lock, deps)
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    (workdir / "app.py").write_text((code / "app.py").read_text())
    synth = SynthResult(app_files={"app.py": (code / "app.py").read_text(),
                                   "config_ingest/__init__.py": M_SRC}, poc_py="print(1)\n")
    return seed, synth, code, deps, workdir


def test_a_closure_strips_its_app_files_and_m_and_leaves_the_poc(tmp_path):
    """A transitive closure: the promoted code dir's own Python files are stripped
    on disk and in the workdir, the wrapper M in shared/deps/ (which NAT's image
    installs; #140 review) and in SYNTH's app_files, its docstring kept; a poc.py
    stays as it is."""
    seed, synth, code, deps, workdir = _closure(tmp_path)

    out, removed = run.strip_synthetic_parent(seed, synth, workdir)

    m_stripped = strip_comments(M_SRC).source
    assert removed == {"app.py": 1, "helpers/util.py": 1, f"shared/deps/{M_REL}": 2}
    assert (code / "app.py").read_text() == "import config_ingest\n"
    assert (code / "helpers" / "util.py").read_text() == "\nX = 1\n"
    assert (workdir / "app.py").read_text() == "import config_ingest\n"
    assert not (workdir / "helpers").exists()                  # only files already there
    assert (code / "poc.py").read_text() == "# poc\nprint(1)\n"
    assert (deps / M_REL).read_text() == m_stripped
    assert _comments(m_stripped) == [] and m_stripped.startswith('"""Config loader')
    assert not (workdir / "config_ingest").exists()            # M is not in the workdir
    assert out.app_py == "import config_ingest\n"
    assert out.app_files["config_ingest/__init__.py"] == m_stripped
    assert out.poc_py == synth.poc_py


def test_a_refused_m_strip_writes_nothing(tmp_path, monkeypatch):
    """A strip of M that would change the program refuses the parent, named by M's
    path, before any file (the app's or M's) is rewritten."""
    seed, synth, code, deps, workdir = _closure(tmp_path)
    real = run.strip_comments

    def refuse_m(source):
        if source == M_SRC:
            raise CommentStripRefused("stripping the comments changed the program (tree check, P12)")
        return real(source)
    monkeypatch.setattr(run, "strip_comments", refuse_m)

    with pytest.raises(CommentStripRefused, match=f"^shared/deps/{M_REL}: .*tree check"):
        run.strip_synthetic_parent(seed, synth, workdir)
    assert (code / "app.py").read_text() == "import config_ingest  # the wrapper\n"
    assert (workdir / "app.py").read_text() == "import config_ingest  # the wrapper\n"
    assert (deps / M_REL).read_text() == M_SRC


def test_a_direct_seed_strips_only_its_app_files(tmp_path):
    """A direct seed has no closure and no M: only SYNTH's app files are stripped."""
    workdir = tmp_path / "workdir"
    workdir.mkdir()
    (workdir / "app.py").write_text(APP)
    synth = SynthResult(app_files={"app.py": APP}, poc_py=POC)

    out, removed = run.strip_synthetic_parent(load_seed(DIRECT_SEED), synth, workdir)

    assert removed == {"app.py": 2}
    assert (workdir / "app.py").read_text() == out.app_py == strip_comments(APP).source
    assert sorted(p.name for p in tmp_path.iterdir()) == ["workdir"]
    assert out.poc_py == synth.poc_py


def test_a_stripped_m_moves_the_sandbox_to_the_image_over_it(tmp_path, monkeypatch):
    """The parent was verified in an image with M as SYNTH wrote it: once M's
    comments are stripped, the mutants and twins run in the image over the stripped
    M (the archived bytes). An M without comments, or a direct seed, makes no image
    call."""
    built = []

    def fake_image(app_spec, python_version=None):
        built.append((app_spec.deps, app_spec.source))
        return "app-image-stripped-m"
    monkeypatch.setattr(dockersandbox, "ensure_app_image", fake_image)

    seed, synth, _code, _deps, workdir = _closure(tmp_path)
    sandbox = SimpleNamespace(workdir=workdir, docker_image="app-image-synth-m")
    _, removed = run.strip_synthetic_parent(seed, synth, workdir)
    run.install_stripped_m(sandbox, seed, removed)
    assert sandbox.docker_image == "app-image-stripped-m"
    assert built == [(seed.app.deps, seed.app.source)]

    built.clear()
    run.install_stripped_m(sandbox, seed, {"app.py": 1})                  # M had no comments
    run.install_stripped_m(sandbox, load_seed(DIRECT_SEED), {"app.py": 2})
    assert built == []


def test_a_staged_app_keeps_its_comments(tmp_path, monkeypatch):
    """A staged app (a hand-written fixture here; a real project the same way) is
    not SYNTH's: the build never strips it."""
    class _Stop(Exception):
        pass

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "workdir"
        wd.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=wd, backend="host")

    calls = []
    seed = load_seed(TRANSITIVE_SEED)
    monkeypatch.setattr(run, "SEEDS_DIR", TRANSITIVE_SEED.parent)
    monkeypatch.setattr(run, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run, "stage_affected", lambda *a, **kw: {
        "synth": SynthResult(app_files={"app.py": APP}, poc_py=POC),
        "aff_verdict": _admitted(), "attempts": []})
    monkeypatch.setattr(run, "fixed_run", lambda sb, seed: None)
    monkeypatch.setattr(run, "fixed_state", lambda reading: "clean")
    monkeypatch.setattr(run, "apply_fixed_reading", lambda aff, reading: True)
    monkeypatch.setattr(run, "strip_synthetic_parent", lambda *a: calls.append(a))

    def stop(*a, source, **kw):
        assert source == APP
        raise _Stop
    monkeypatch.setattr(run, "_archive_program", stop)
    with pytest.raises(_Stop):
        run.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                     cost_in=0, cost_out=0)
    assert calls == []
