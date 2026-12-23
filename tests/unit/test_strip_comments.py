"""P12: a synthetic parent loses SYNTH's comments once admitted (Jawed, 2026-11-17),
and its docstrings (Mohannad's #140 review, 2026-11-19).

The helper (build/strip_comments.py) keeps line numbers, the shebang and the
encoding line and strings, removes docstrings (`pass` for a body that was one),
and refuses a strip that changes the syntax tree otherwise. A parent that lost a
docstring is re-verified. The build (build/run.py) archives the stripped parent and mutates and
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
    assert lines[2] == ""                                   # the module docstring
    assert out.removed == 2 and out.docstrings == 1
    # Every other line is unchanged.
    assert [a for i, a in enumerate(lines) if i not in (2, 8, 9)] == \
           [b for i, b in enumerate(before) if i not in (2, 8, 9)]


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
    """A `#` in a string is not a comment; a docstring holding one is removed whole
    (as a docstring), its lines left empty."""
    src = ('def f():\n    """Doc # with a hash\n    # and a line like a comment\n    """\n'
           '    s = "a # b"  # real\n    return f"{s} #x", \'#\'\n')
    out = strip_comments(src)
    assert out.removed == 1 and out.docstrings == 1
    assert out.source == ('def f():\n\n\n\n'
                          '    s = "a # b"\n    return f"{s} #x", \'#\'\n')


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


def _stub_build(monkeypatch, tmp_path, app=APP, parent_verdict=None, fixed=True):
    """A direct seed's whole build, stubbed below the pipeline: SYNTH admits `app`
    (written to the workdir, as the real loop does), the fixed run, when the build turns
    it on, is clean (`fixed`=False: it fires; recorded only, #186), every verdict admits; `parent_verdict(source)`, when
    given, answers the parent's re-verification (expect_affected with the
    baseline). Returns the workdir and the sources `verify` was given after the
    parent; `verified.parent` lists the parent re-verifications' sources."""
    workdir = tmp_path / "workdir"

    class _Verified(list):
        parent: list

    verified = _Verified()
    verified.parent = []
    first = [None]          # SYNTH's verdict: the first fixed run is always clean
    recorded = []

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        workdir.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=workdir, backend="host")

    def fake_synth(seed, sandbox, *a, **kw):
        (sandbox.workdir / "app.py").write_text(app)
        synth = SynthResult(app_files={"app.py": app}, poc_py=POC)
        first[0] = _admitted()
        return {"synth": synth, "aff_verdict": first[0], "attempts": [
            {"attempt": 0, "admitted": True, "synth_s": 0.0, "prompt_tokens": 0,
             "completion_tokens": 0}]}

    def fake_verify(sandbox, seed, source, **kw):
        # An affected obfuscation also gets the baseline (2026-11-25), with the
        # parent's benign answer; the parent's own re-verification has none.
        if kw.get("expect_affected") and kw.get("baseline") and "parent_output" not in kw:
            verified.parent.append(source)
            return parent_verdict(source) if parent_verdict is not None else _admitted()
        verified.append(source)
        return _admitted()

    monkeypatch.setattr(run, "SEEDS_DIR", DIRECT_SEED.parent)
    monkeypatch.setattr(run, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run, "synth_with_retry", fake_synth)
    monkeypatch.setattr(run, "fixed_run", lambda sb, seed: None)
    monkeypatch.setattr(run, "fixed_state",
                        lambda reading: "clean" if fixed or not recorded else "fires")
    monkeypatch.setattr(run, "record_fixed_reading", lambda aff, reading: recorded.append(aff))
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
    assert (out / "D" / "synth" / "code" / "app.py").read_text() == stripped
    sample = json.loads((out / "D" / "synth" / "sample.json").read_text())
    assert sample["program"]["source_archive_uri"] == _sha(stripped) != _sha(APP)
    assert (workdir / "app.py").read_text() == stripped

    # The mutants and every twin: no comment but the shebang and encoding line.
    progs = {p.parent.parent.name: p.read_text() for p in out.glob("*/*/code/app.py")}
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
    assert not (out / "D" / "synth").exists() and not list(out.glob("*/mut-*"))
    rejected = list(out.glob("D_rej/synth.attempt-*/code/app.py"))
    assert rejected and rejected[0].read_text() == APP          # kept as SYNTH wrote it
    assert json.loads((out / "metrics.json").read_text())["synth"]["rejected_by"] == "comment_strip"


def test_a_fresh_parent_rejected_after_v_is_blamed_and_not_reused(tmp_path, monkeypatch):
    """#169 review: a parent SYNTH made in this run that the comment strip (the consumer's
    code does not survive it) rejects has that blame and rej_reused 0, in its row and its
    rejection.json alike. (The fixed run rejected too, blamed on the seed, until #186.)"""
    from vexds.store import db as dbmod
    from vexds.store import rejection
    by, blamed = "comment_strip", "consumer"
    _stub_build(monkeypatch, tmp_path)

    def refuse(source):
        raise CommentStripRefused("tree check")
    monkeypatch.setattr(run, "strip_comments", refuse)
    seed = load_seed(DIRECT_SEED)
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "out" / "vexds.db"), tmp_path / "out")
    m = run.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                     cost_in=0, cost_out=0, recorder=rec)
    assert m["synth"].get("rejected_by") == by
    (row,) = rec.conn.execute("SELECT rej_kind, rej_cause, rej_blamed, rej_reused FROM programs "
                              "WHERE store = 'D_rej'").fetchall()
    found = rejection.read(tmp_path / "out" / seed.seed_id / "D_rej" / "synth.attempt-0")
    assert found == {"rej_kind": "synth_rejected", "rej_cause": by, "rej_blamed": blamed,
                     "rej_reused": False}
    assert tuple(row) == ("synth_rejected", by, blamed, 0)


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
    installs; #140 review) and in SYNTH's app_files, its docstring too; a poc.py
    stays as it is."""
    seed, synth, code, deps, workdir = _closure(tmp_path)

    strip = run.strip_synthetic_parent(seed, synth, workdir)
    out = strip.synth

    m_stripped = strip_comments(M_SRC).source
    assert strip.comments == {"app.py": 1, "helpers/util.py": 1, f"shared/deps/{M_REL}": 2}
    assert strip.docstrings == {f"shared/deps/{M_REL}": 1}
    assert (code / "app.py").read_text() == "import config_ingest\n"
    assert (code / "helpers" / "util.py").read_text() == "\nX = 1\n"
    assert (workdir / "app.py").read_text() == "import config_ingest\n"
    assert not (workdir / "helpers").exists()                  # only files already there
    assert (code / "poc.py").read_text() == "# poc\nprint(1)\n"
    assert (deps / M_REL).read_text() == m_stripped
    assert _comments(m_stripped) == [] and m_stripped.startswith("\nimport yaml\n")
    assert "RCE" not in m_stripped and m_stripped.count("\n") == M_SRC.count("\n")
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

    strip = run.strip_synthetic_parent(load_seed(DIRECT_SEED), synth, workdir)
    out = strip.synth

    assert strip.comments == {"app.py": 2} and strip.docstrings == {"app.py": 1}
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
    strip = run.strip_synthetic_parent(seed, synth, workdir)
    run.install_stripped_m(sandbox, seed, strip.changed)
    assert sandbox.docker_image == "app-image-stripped-m"
    assert built == [(seed.app.deps, seed.app.source)]

    built.clear()
    run.install_stripped_m(sandbox, seed, {"app.py"})                     # M unchanged
    run.install_stripped_m(sandbox, load_seed(DIRECT_SEED), {"app.py"})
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
    monkeypatch.setattr(run, "record_fixed_reading", lambda aff, reading: None)
    monkeypatch.setattr(run, "strip_synthetic_parent", lambda *a: calls.append(a))

    def stop(*a, source, **kw):
        assert source == APP
        raise _Stop
    monkeypatch.setattr(run, "_archive_program", stop)
    with pytest.raises(_Stop):
        run.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                     cost_in=0, cost_out=0)
    assert calls == []


# ---- docstrings (Mohannad's #140 review, 2026-11-19) ----

DOCS = '''"""Module: the SSRF sink is attacker-controlled."""
import os


class Fetcher:
    """Fetch a URL.

    With no sanitization.
    """

    def get(self, url):
        r\'\'\'Only statement: becomes pass.\'\'\'


async def handle(x):
    """Multi-line,
    then code."""; y = x
    return y


def one(): "header-line docstring"


def two(): """header-line
docstring"""; return 2


def not_a_docstring():
    x = "a string, not first"
    "a string statement, not first"
    return x


def fstring():
    f"an f-string is no docstring {os.sep}"
'''


def test_docstrings_are_removed_and_line_numbers_kept():
    """Module, class, function and async function docstrings, single- and
    multi-line, `'''` and `\"\"\"`, an `r` prefix: their lines become empty lines;
    a body that was its docstring alone gets `pass`, on the docstring's first line
    (the header's line for a one-line body); code after `;` takes that line."""
    out = strip_comments(DOCS)
    assert out.docstrings == 6 and out.removed == 0
    assert out.source.count("\n") == DOCS.count("\n")
    lines, before = out.source.splitlines(), DOCS.splitlines()
    assert lines[0] == ""                                           # module
    assert lines[5:9] == ["", "", "", ""]                           # class, 4 lines
    assert lines[11] == "        pass"                              # the method's only statement
    assert lines[15:18] == ["    y = x", "", "    return y"]         # `; y = x` moved up
    assert lines[20] == "def one(): pass"
    assert lines[23:25] == ["def two(): return 2", ""]
    for word in ("attacker-controlled", "sanitization", "Only statement", "header-line"):
        assert word not in out.source, word
    # Not docstrings: a string that is not the body's first statement, an f-string.
    assert '"a string statement, not first"' in out.source and 'f"an f-string' in out.source
    changed = {0, 5, 6, 7, 8, 11, 15, 16, 20, 23, 24}
    assert [a for i, a in enumerate(lines) if i not in changed] == \
           [b for i, b in enumerate(before) if i not in changed]
    assert same_tree(DOCS, out.source)
    compile(out.source, "app.py", "exec")


def test_a_module_that_is_only_a_docstring_becomes_empty():
    out = strip_comments('"""Config package."""\n')
    assert out.source == "\n" and out.docstrings == 1


def test_a_parenthesized_docstring_and_crlf_endings():
    src = 'x = 1\r\ndef f():\r\n    ("""a\r\n    b""")  # why\r\n    return x\r\n'
    out = strip_comments(src)
    assert out.source == "x = 1\r\ndef f():\r\n\r\n\r\n    return x\r\n"
    assert (out.removed, out.docstrings) == (1, 1)


def test_comments_and_docstrings_are_counted_apart():
    out = strip_comments(APP)
    assert (out.removed, out.docstrings) == (2, 1)
    assert "Config service" not in out.source


def test_a_docstring_the_strip_cannot_remove_in_place_is_refused():
    """A docstring followed by a backslash continuation (`"doc" \\` then `; x = 1`)
    cannot be removed by line: refused, never guessed."""
    with pytest.raises(CommentStripRefused, match="code after the docstring"):
        strip_comments('def f():\n    "doc" \\\n    ; x = 1\n')


def test_the_tree_check_is_exact_about_docstrings():
    """The stripped tree must be the original's minus its docstrings: a docstring
    left in place fails it, so does any other change; `pass` is accepted only
    where a body was its docstring alone."""
    src = 'def f():\n    "doc"\n    return 1\n'
    assert same_tree(src, 'def f():\n\n    return 1\n')
    assert not same_tree(src, src)                                       # docstring kept
    assert not same_tree(src, 'def f():\n\n    return 2\n')              # another program
    assert not same_tree(src, 'def f():\n    pass\n    return 1\n')      # a pass too many
    only = 'def f():\n    "doc"\n'
    assert same_tree(only, 'def f():\n    pass\n')
    assert not same_tree(only, 'def f():\n    return None\n')


def test_a_docstring_strip_that_changes_the_program_is_refused(monkeypatch):
    real = sc._drop_docstrings

    def broken(source):
        out, n = real(source)
        return out.replace("        pass", "        return 1"), n
    monkeypatch.setattr(sc, "_drop_docstrings", broken)
    with pytest.raises(CommentStripRefused, match="tree check"):
        strip_comments(DOCS)


def test_an_m_with_only_a_docstring_is_stripped_and_moves_the_image(tmp_path, monkeypatch):
    """M without comments but with a docstring is rewritten in shared/deps/ (and in
    SYNTH's app_files), and the sandbox moves to the image over it; `restore` puts
    back every rewritten file byte for byte."""
    monkeypatch.setattr(dockersandbox, "ensure_app_image", lambda *a, **kw: "app-image-stripped-m")
    seed, synth, code, deps, workdir = _closure(tmp_path)
    m_src = '"""Fetch the URL: attacker-controlled, enabling SSRF (CWE-918)."""\nimport yaml\n'
    (deps / M_REL).write_text(m_src)
    (code / "app.py").write_bytes(b"import config_ingest  # the wrapper\r\n")
    synth = SynthResult(app_files={"app.py": "import config_ingest  # the wrapper\n",
                                   "config_ingest/__init__.py": m_src}, poc_py="print(1)\n")

    strip = run.strip_synthetic_parent(seed, synth, workdir)
    assert strip.docstrings == {f"shared/deps/{M_REL}": 1}
    assert f"shared/deps/{M_REL}" not in strip.comments
    assert (deps / M_REL).read_text() == "\nimport yaml\n"
    assert strip.synth.app_files["config_ingest/__init__.py"] == "\nimport yaml\n"
    sandbox = SimpleNamespace(workdir=workdir, docker_image="app-image-synth-m")
    run.install_stripped_m(sandbox, seed, strip.changed)
    assert sandbox.docker_image == "app-image-stripped-m"

    strip.restore()
    assert (deps / M_REL).read_text() == m_src
    assert (code / "app.py").read_bytes() == b"import config_ingest  # the wrapper\r\n"
    assert (workdir / "app.py").read_text() == "import config_ingest  # the wrapper\n"


# ---- the parent is re-verified when it lost a docstring ----

NO_DOCS = APP.replace('"""Config service. Lines starting with # are skipped."""\n', "\n")


def _not_admitted(source):
    v = _admitted()
    v.v_dyn.ok = v.v_dyn.side_effect_observed = False
    return v


def _build(tmp_path, fixed_run_on=False):
    seed = load_seed(DIRECT_SEED)
    m = run.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                     cost_in=0, cost_out=0, fixed_run_on=fixed_run_on)
    return m, tmp_path / "out" / seed.seed_id


def test_comments_alone_are_not_re_verified(tmp_path, monkeypatch):
    """The tree is identical: no re-verification, and the verdict stays SYNTH's."""
    _, verified = _stub_build(monkeypatch, tmp_path, app=NO_DOCS)
    m, _ = _build(tmp_path)
    assert m["comments_stripped"] == {"app.py": 2} and m["docstrings_stripped"] == {}
    assert verified.parent == [] and "parent_reverify" not in m
    assert m["counts"]["n_samples"] > 0


def test_a_removed_docstring_re_verifies_the_parent_over_the_stripped_program(tmp_path, monkeypatch):
    workdir, verified = _stub_build(monkeypatch, tmp_path)
    m, out = _build(tmp_path)
    stripped = strip_comments(APP).source
    assert m["docstrings_stripped"] == {"app.py": 1}
    assert verified.parent == [stripped]                     # once, the stripped app
    assert m["parent_reverify"] == {"v_spec_ok": True, "v_stat_ok": True, "v_dyn_ok": True,
                                    "admitted": True}              # no fixed run by default (#186)
    assert (out / "D" / "synth" / "code" / "app.py").read_text() == stripped
    assert m["counts"]["n_samples"] > 0


def test_a_re_verification_whose_fixed_run_fires_keeps_the_parent(tmp_path, monkeypatch):
    """#186: with --fixed-run, the re-verification's fixed run is recorded only; an effect
    on the fixed version no longer refuses the seed."""
    _stub_build(monkeypatch, tmp_path, fixed=False)
    m, out = _build(tmp_path, fixed_run_on=True)
    assert m["parent_reverify"]["admitted"] is True and m["parent_reverify"]["fixed_run"] == "fires"
    assert not m["synth"].get("rejected_by") and m["counts"]["n_samples"] > 0
    assert (out / "D" / "synth" / "code" / "app.py").is_file()


@pytest.mark.parametrize("why", ["affected", "error"])
def test_a_failed_re_verification_restores_the_parent_and_refuses_the_seed(tmp_path, monkeypatch, why):
    """Without its docstrings the parent is no longer admitted (V_dyn sees no
    effect, or the re-verification errors): the unstripped files are put back and the
    seed is refused like a strip the tree check refuses; nothing is mutated."""
    def errors(source):
        raise RuntimeError("docker went away")
    workdir, verified = _stub_build(
        monkeypatch, tmp_path,
        parent_verdict={"affected": _not_admitted, "error": errors}.get(why))
    m, out = _build(tmp_path)
    assert m["synth"]["admitted"] is False and m["synth"]["rejected_by"] == "comment_strip"
    assert {"affected": "v_dyn_ok failed",
            "error": "errored: docker went away"}[why] in m["synth"]["error"]
    assert m["parent_reverify"]["admitted"] is False
    assert m["counts"]["n_samples"] == 0 and verified == []      # no mutant, no twin verified
    assert (workdir / "app.py").read_text() == APP                 # restored
    assert not (out / "D" / "synth").exists() and not list(out.glob("*/mut-*"))
    rejected = list(out.glob("D_rej/synth.attempt-*/code/app.py"))
    assert rejected and rejected[0].read_text() == APP


def test_a_transitive_parent_is_re_verified_in_the_image_over_the_stripped_m(tmp_path, monkeypatch):
    """--reuse-app over a closure whose M has a docstring: the re-verification runs
    after `install_stripped_m`, with M stripped on disk and the sandbox on its image."""
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from test_fixed_run import M_INIT, _frozen_closure
    from vexds.store import progstore

    class _Stop(Exception):
        pass

    seed = load_seed(TRANSITIVE_SEED)
    _frozen_closure(tmp_path / "frozen", seed.seed_id)
    frozen_m = (tmp_path / "frozen" / seed.seed_id / progstore.SHARED_DIR / progstore.DEPS_DIR
                / "config-ingest" / "config_ingest" / "__init__.py")
    frozen_m.write_text('"""Load YAML with no sanitization."""\n' + M_INIT)

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "workdir"
        wd.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=wd, backend="host", docker_image="app-image-synth-m")

    seen = []

    def fake_verify(sandbox, seed, source, **kw):
        m_file = (Path(seed.app.deps) if Path(seed.app.deps).is_absolute()
                  else REPO / seed.app.deps) / "config-ingest" / "config_ingest" / "__init__.py"
        seen.append((getattr(sandbox, "docker_image", None), m_file.read_text()))
        return _admitted()

    def stop(*a, **kw):
        raise _Stop
    monkeypatch.setattr(run, "SEEDS_DIR", TRANSITIVE_SEED.parent)
    monkeypatch.setattr(run, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run, "verify", fake_verify)
    monkeypatch.setattr(run, "fixed_run", lambda sb, seed: None)
    monkeypatch.setattr(run, "fixed_state", lambda reading: "clean")
    monkeypatch.setattr(run, "record_fixed_reading", lambda aff, reading: None)
    monkeypatch.setattr(dockersandbox, "ensure_app_image", lambda *a, **kw: "app-image-stripped-m")
    monkeypatch.setattr(progstore, "write_shared", stop)        # the first step after the strip
    with pytest.raises(_Stop):
        run.run_seed(seed.seed_id, tmp_path / "out", retry_app=0, retry_poc=0, cost_in=0,
                     cost_out=0, reuse_from=tmp_path / "frozen")
    # [0]: the admission of the frozen closure (its own sandbox), [1]: the re-verification.
    assert seen[0][1].startswith('"""Load YAML')
    assert seen[1:] == [("app-image-stripped-m", "\n" + M_INIT)]
