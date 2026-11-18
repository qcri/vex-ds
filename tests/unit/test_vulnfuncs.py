"""`vexds seed vulnerable-functions` (#146): candidates from the fix diff, offline."""

from __future__ import annotations

import textwrap
from types import SimpleNamespace

import pytest

from vexds.harvest import vulnfuncs as vf


def _src(s: str) -> str:
    return textwrap.dedent(s).lstrip()


OLD = _src('''
    import yaml

    def load_yaml(s):
        """Load."""
        return yaml.load(s)

    def untouched(x):
        return x

    def gone():
        pass

    class Worker:
        def _render_template(self, paths):
            for p in paths:
                dst = self._dst(p)
                self._render_file(dst)

        def _dst(self, p):
            return p

        def _render_file(self, dst):
            open(dst, "w").write("x")

        def outer(self):
            def inner():
                return 1
            return inner()
''')

NEW = _src('''
    import yaml

    def load_yaml(s):
        """Load, safely now."""
        return yaml.safe_load(s)

    def untouched(x):
        """A new docstring is not a change."""
        return x

    def added():
        pass

    class Worker:
        def _render_template(self, paths):
            for p in paths:
                dst = self._dst(p)
                if dst.startswith(".."):
                    raise ValueError(dst)
                self._render_file(dst)

        def _dst(self, p):
            return p

        def _render_file(self, dst):
            open(dst, "w").write("x")

        def outer(self):
            def inner():
                return 2
            return inner() + 1
''')


def _by_name(changes):
    return {c.qualname: c for c in changes}


def test_diff_functions_kinds_and_docstrings():
    ch = _by_name(vf.diff_functions({"pkg/m.py": OLD}, {"pkg/m.py": NEW}))
    assert ch["load_yaml"].kind == "changed"
    assert ch["gone"].kind == "removed"
    assert ch["added"].kind == "added"
    assert "untouched" not in ch                      # docstring-only edit
    assert "Worker._dst" not in ch
    assert ch["load_yaml"].path == "pkg/m.py"


def test_nested_def_is_covered_by_its_enclosing_def():
    ch = _by_name(vf.diff_functions({"pkg/m.py": OLD}, {"pkg/m.py": NEW}))
    assert "Worker.outer" in ch
    assert "Worker.outer.inner" not in ch


def test_check_only_fix_maps_to_what_the_check_guards():
    """Rule 4: copier 9.9.1's shape. The guard protects the call after it in the
    loop, not the call before it."""
    c = _by_name(vf.diff_functions({"pkg/m.py": OLD}, {"pkg/m.py": NEW}))["Worker._render_template"]
    assert c.check_only
    assert c.protects == ["Worker._render_file"]


def test_a_change_that_also_removes_code_is_not_check_only():
    assert not _by_name(vf.diff_functions({"pkg/m.py": OLD}, {"pkg/m.py": NEW}))["load_yaml"].check_only


def test_removed_registration_names_the_registered_functions():
    """PyYAML 5.4's fix for CVE-2020-14343 changes no function body: it removes
    FullConstructor's registrations of the python/object constructors."""
    old = _src('''
        class FullConstructor:
            def construct_python_object(self, suffix, node):
                return make(suffix)
            def construct_undefined(self, node):
                raise Error
        FullConstructor.add_multi_constructor("tag:python/object:", FullConstructor.construct_python_object)
        FullConstructor.add_constructor(None, FullConstructor.construct_undefined)
    ''')
    new = _src('''
        class FullConstructor:
            def construct_python_object(self, suffix, node):
                return make(suffix)
            def construct_undefined(self, node):
                raise Error
        FullConstructor.add_constructor(None, FullConstructor.construct_undefined)
    ''')
    ch = vf.diff_functions({"yaml/constructor.py": old}, {"yaml/constructor.py": new})
    assert [(c.qualname, c.kind) for c in ch] == [("FullConstructor.construct_python_object", "referenced")]


def test_test_files_and_unparsable_files_are_skipped():
    assert vf.diff_functions({"pkg/tests/test_m.py": OLD}, {"pkg/tests/test_m.py": NEW}) == []
    assert vf.diff_functions({"pkg/m.py": "def f(:"}, {"pkg/m.py": "def f(: x"}) == []


def test_map_paths_onto_the_installed_layout():
    out = vf.map_paths({"src/copier/_main.py": "a", "setup.py": "b"}, ["copier/_main.py", "copier/x.py"])
    assert out == {"copier/_main.py": "a", "setup.py": "b"}


@pytest.mark.parametrize("text,name,hit", [
    ("passed to `shell_exec`, an attacker", "shell_exec", True),
    ("an ssh destination or a ping target", "ssh.target", False),      # plain word in prose
    ("calls `target` with", "ssh.target", True),
    ("uses yaml.load where", "YamlSerializer.load", True),
    ("Load YAML strings", "util.load", False),
    ("the __init__ method", "C.__init__", False),
])
def test_named_in_advisory(text, name, hit):
    assert vf._named(text, name) is hit


def _c(q, **kw):
    return vf.Change("pkg/m.py", q, kw.pop("kind", "changed"), **kw)


def test_pick_prefers_the_fix_commit_then_the_advisory():
    picked, why, flag = vf._pick([_c("a", named_in_advisory=True), _c("b", in_fix_commit=True), _c("c")])
    assert [c.qualname for c in picked] == ["b"] and why.startswith("changed by a fix commit") and flag is None
    picked, why, _ = vf._pick([_c("a", named_in_advisory=True), _c("b")])
    assert [c.qualname for c in picked] == ["a"] and why == "named in the advisory"


def test_pick_class_keywords_break_a_tie():
    picked, why, flag = vf._pick([_c("a", in_fix_commit=True, touches_class=True), _c("b", in_fix_commit=True)])
    assert [c.qualname for c in picked] == ["a"] and "match the CVE class" in why and flag is None


def test_pick_flags_what_a_human_must_check():
    _, _, flag = vf._pick([_c("a"), _c("b")])
    assert "nothing links" in flag
    _, _, flag = vf._pick([_c("a")])
    assert "nothing links" in flag                       # one unlinked function is still unlinked
    _, _, flag = vf._pick([_c(q, in_fix_commit=True) for q in "abcd"])
    assert "4 functions" in flag
    picked, _, flag = vf._pick([_c("g", in_fix_commit=True, check_only=True, protects=["w"])])
    assert [(c.qualname, c.kind) for c in picked] == [("w", "protected")] and "check-only" in flag
    _, _, flag = vf._pick([_c("x", kind="added")])
    assert "no candidate" in flag


SEED = {"seed_id": "demo-cve-1", "library": {"purl": "pkg:pypi/demo", "affected_version": "1.0"},
        "advisory": {"id": "CVE-1", "description": "load_yaml uses yaml.load", "cwe": ["CWE-502"]},
        "sink": {"vulnerable_functions": [{"pkg/m.py": "load_yaml"}]}}


def _adv(**kw):
    return SimpleNamespace(**{"merged_text": "", "fix_commits": [], "fixed": "1.1", "cwe_ids": [], **kw})


@pytest.fixture
def releases(monkeypatch):
    trees = {"1.0": {"pkg/m.py": OLD}, "1.1": {"pkg/m.py": NEW}}
    monkeypatch.setattr(vf, "release_files", lambda name, v: dict(trees.get(v, {})))
    monkeypatch.setattr(vf, "commit_files", lambda *a: None)
    return trees


def test_propose_from_the_release_diff(releases):
    p = vf.propose(SEED, advisory=_adv())
    assert p.upstream_fix == "1.1" and "advisories" in p.upstream_fix_from
    assert p.vulnerable_functions == [{"pkg/m.py": "load_yaml"}]
    assert p.needs_human is None
    row = vf.check(SEED, p)
    assert row["same_list"] and not row["hand_missed"]


def test_propose_keeps_the_seeds_own_upstream_fix(releases):
    releases["1.0.9"] = {"pkg/m.py": NEW}
    seed = {**SEED, "library": {**SEED["library"], "upstream_fix": "1.0.9"}}
    p = vf.propose(seed, advisory=_adv())
    assert p.upstream_fix == "1.0.9" and p.upstream_fix_from == "the seed's library.upstream_fix"


def test_no_upstream_fix_proposes_nothing_and_says_why(releases):
    seed = {**SEED, "library": {**SEED["library"], "upstream_fix": "none"}}
    p = vf.propose(seed, advisory=_adv())
    assert p.vulnerable_functions == [] and "no upstream fix" in p.needs_human
    p = vf.propose({**SEED, "library": {"purl": "pkg:pypi/demo", "affected_version": "1.0"}},
                   advisory=_adv(fixed=None))
    assert p.upstream_fix == "none"


def test_unread_fix_commit_is_flagged_not_ignored(releases):
    adv = _adv(fix_commits=["https://github.com/o/r/commit/0123456789abcdef0123456789abcdef01234567"])
    p = vf.propose(SEED, advisory=adv)
    assert "could not be read from GitHub" in p.needs_human


def test_unreadable_release_is_reported(releases):
    p = vf.propose(SEED, advisory=_adv(fixed="9.9"))
    assert p.vulnerable_functions == [] and "could not read a wheel" in p.needs_human


def test_release_missing_from_pypi_falls_back_to_the_fix_commit(monkeypatch):
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": OLD} if v == "1.0" else {})
    monkeypatch.setattr(vf, "commit_files", lambda o, r, s: ({"src/pkg/m.py": OLD}, {"src/pkg/m.py": NEW}))
    adv = _adv(fix_commits=["https://github.com/o/r/commit/abcdef0123456789abcdef0123456789abcdef01"])
    p = vf.propose(SEED, advisory=adv)
    assert p.upstream_fix == "commit abcdef0123" and "not on PyPI" in p.upstream_fix_from
    assert {"pkg/m.py": "load_yaml"} in p.vulnerable_functions


def test_main_check_prints_agreement(releases, monkeypatch, tmp_path, capsys):
    import yaml
    (tmp_path / "seed.yaml").write_text(yaml.safe_dump({**SEED, "library": {**SEED["library"], "upstream_fix": "1.1"}}))
    monkeypatch.setattr("vexds.harvest.sources.aggregate", lambda *a, **k: _adv())
    assert vf.main(["--check", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "same   demo-cve-1" in out and "1 seeds: same list 1" in out
