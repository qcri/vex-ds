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
    ("uses PyJWKClient with a jku URL", "PyJWKClient.__init__", True),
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


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """No test reaches GitHub: a commit's metadata is empty unless a test says otherwise."""
    monkeypatch.setattr(vf, "compiled_sources", lambda *a: [], raising=False)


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
    assert "same   demo-cve-1" in out and "1 seeds with a hand list: same list 1" in out


# ---- Copilot's review on #149

def test_every_def_under_a_name_is_compared():
    old = _src('''
        from typing import overload

        @overload
        def load(s: str) -> dict: ...
        def load(s):
            return yaml.load(s)

        class C:
            @property
            def x(self):
                return self._x
            @x.setter
            def x(self, v):
                self._x = v
    ''')
    new = (old.replace("return yaml.load(s)", "return yaml.safe_load(s)")
              .replace("self._x = v", "self._x = check(v)"))
    ch = _by_name(vf.diff_functions({"pkg/m.py": old}, {"pkg/m.py": new}))
    assert ch["load"].kind == "changed" and "return yaml.safe_load(s)" in ch["load"].lines
    assert ch["C.x"].kind == "changed" and "self._x = check(v)" in ch["C.x"].lines


def test_a_file_that_does_not_parse_is_skipped_and_flagged(monkeypatch):
    unparsed = []
    assert vf.diff_functions({"pkg/m.py": OLD}, {"pkg/m.py": "def f(:"}, unparsed) == []
    assert unparsed == ["pkg/m.py"]
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": OLD} if v == "1.0"
                        else {"pkg/m.py": NEW, "pkg/n.py": "def g(:"})
    monkeypatch.setattr(vf, "commit_files", lambda *a: None)
    p = vf.propose(SEED, advisory=_adv())
    assert p.vulnerable_functions == [{"pkg/m.py": "load_yaml"}]
    assert "pkg/n.py did not parse" in p.needs_human


def _github(monkeypatch, tmp_path, files, raw):
    monkeypatch.setattr(vf, "_SRC_CACHE", tmp_path)
    monkeypatch.setattr(vf, "_get_json", lambda url: {"sha": "c" * 40, "parents": [{"sha": "p" * 40}],
                                                       "files": files})
    calls = []

    def get(url):
        calls.append(url)
        return raw.get(url.split("/r/", 1)[1], (404, None))
    monkeypatch.setattr(vf, "_get", get)
    return calls


def test_commit_files_keeps_expected_absence_and_renames(monkeypatch, tmp_path):
    files = [{"filename": "pkg/new.py", "status": "added"},
             {"filename": "pkg/m.py", "status": "renamed", "previous_filename": "pkg/old.py"}]
    raw = {f"{'c' * 40}/pkg/new.py": (200, b"def a(): pass\n"),
           f"{'p' * 40}/pkg/old.py": (200, OLD.encode()), f"{'c' * 40}/pkg/m.py": (200, NEW.encode())}
    _github(monkeypatch, tmp_path, files, raw)
    before, after = vf.commit_files("o", "r", "c" * 40)
    # keyed by the affected version's path, the one installed
    assert before == {"pkg/old.py": OLD} and after["pkg/old.py"] == NEW and "pkg/new.py" in after


def test_commit_files_with_a_failed_download_is_unread_and_not_cached(monkeypatch, tmp_path):
    files = [{"filename": "pkg/m.py", "status": "modified"}, {"filename": "pkg/n.py", "status": "modified"}]
    raw = {f"{'p' * 40}/pkg/m.py": (200, OLD.encode()), f"{'c' * 40}/pkg/m.py": (200, NEW.encode()),
           f"{'p' * 40}/pkg/n.py": (200, b"x = 1\n"), f"{'c' * 40}/pkg/n.py": (500, None)}
    calls = _github(monkeypatch, tmp_path, files, raw)
    assert vf.commit_files("o", "r", "c" * 40) is None
    raw[f"{'c' * 40}/pkg/n.py"] = (200, b"x = 2\n")
    n = len(calls)
    assert vf.commit_files("o", "r", "c" * 40) is not None and len(calls) > n   # refetched


def test_commit_fix_without_the_affected_wheel_stops(monkeypatch):
    monkeypatch.setattr(vf, "release_files", lambda name, v: {})
    monkeypatch.setattr(vf, "commit_files", lambda o, r, s: ({"src/pkg/m.py": OLD}, {"src/pkg/m.py": NEW}))
    sha = "abcdef0123456789abcdef0123456789abcdef01"
    seed = {**SEED, "library": {**SEED["library"], "upstream_fix": f"commit {sha[:10]}"}}
    p = vf.propose(seed, advisory=_adv(fix_commits=[f"https://github.com/o/r/commit/{sha}"]))
    assert p.vulnerable_functions == [] and "cannot be mapped to installed paths" in p.needs_human


def test_check_reads_both_entry_spellings(releases):
    seed = {**SEED, "sink": {"vulnerable_functions": [{"file": "pkg/m.py", "function": "load_yaml"}]}}
    row = vf.check(seed, vf.propose(seed, advisory=_adv()))
    assert row["same_list"] and row["hand"] == ["pkg/m.py: load_yaml"] and not row["hand_missed"]


# ---- Mohannad's review and Copilot's second pass on #149

def test_a_deleted_function_keeps_its_lines_for_the_class_keywords():
    old = _src('''
        import pickle

        def pickle_operations(b):
            return pickle.loads(b)

        def helper(x):
            return x
    ''')
    new = "def helper(x):\n    return x + 1\n"
    ch = _by_name(vf.diff_functions({"pkg/m.py": old}, {"pkg/m.py": new}))
    assert ch["pickle_operations"].kind == "removed" and "return pickle.loads(b)" in ch["pickle_operations"].lines
    for c in ch.values():
        c.in_fix_commit = True
        c.touches_class = any("pickle" in ln for ln in c.lines)
    picked, _, _ = vf._pick(list(ch.values()))
    assert [c.qualname for c in picked] == ["pickle_operations"]


JWKS_OLD = _src('''
    class Client:
        def __init__(self, uri, headers=None):
            """Make one."""
            if headers is None:
                headers = {}
            if not isinstance(uri, str):
                raise ClientError("bad uri")
            self.uri = uri
            self.headers = headers

        def fetch_data(self):
            return urlopen(Request(url=self.uri, headers=self.headers))

        def get_headers(self):
            return self.headers
''')


def test_an_added_check_is_found_by_position_and_follows_the_checked_attribute():
    new = JWKS_OLD.replace('        """Make one."""\n', '        """Make one client."""\n').replace(
        "        self.uri = uri\n",
        "        scheme = urlparse(uri).scheme.lower()\n"
        "        if scheme not in (\"http\", \"https\"):\n"
        "            raise ClientError(\"bad uri\")\n"         # repeats an existing raise
        "        self.uri = uri\n")
    assert new.count('raise ClientError("bad uri")') == 2
    c = _by_name(vf.diff_functions({"pkg/c.py": JWKS_OLD}, {"pkg/c.py": new}))["Client.__init__"]
    assert c.check_only and c.via == ["uri"] and c.protects == ["Client.fetch_data"]
    c.in_fix_commit = True
    picked, _, flag = vf._pick([c])
    assert [(p.qualname, p.kind) for p in picked] == [("Client.fetch_data", "protected")]
    assert "guards self.uri" in flag


def test_a_check_next_to_a_reformat_is_still_check_only():
    old = _src('''
        def render(path, data):
            """Render."""
            out = transform(data,
                            strict=True)
            write_file(path, out)

        def write_file(path, out):
            open(path, "w").write(out)
    ''')
    new = (old.replace('"""Render."""', '"""Render, safely."""')
              .replace("transform(data,\n                    strict=True)", "transform(data, strict=True)")
              .replace("    write_file(path, out)\n",
                       "    if \"..\" in path:\n        raise ValueError(path)\n    write_file(path, out)\n", 1))
    c = _by_name(vf.diff_functions({"pkg/r.py": old}, {"pkg/r.py": new}))["render"]
    assert c.check_only and c.protects == ["write_file"]


def test_a_nested_docstring_edit_is_not_a_change():
    old = "def outer():\n    def inner():\n        \"\"\"Old.\"\"\"\n        return 1\n    return inner\n"
    assert vf.diff_functions({"pkg/m.py": old}, {"pkg/m.py": old.replace("Old.", "New text.")}) == []


def test_a_fix_in_compiled_code_is_flagged(monkeypatch):
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": OLD} if v == "1.0" else {"pkg/m.py": NEW})
    monkeypatch.setattr(vf, "commit_files", lambda o, r, s: ({}, {}))
    monkeypatch.setattr(vf, "compiled_sources", lambda o, r, s: ["python/pkg/types.pxi"])
    adv = _adv(fix_commits=["https://github.com/o/r/commit/abcdef0123456789abcdef0123456789abcdef01"])
    p = vf.propose(SEED, advisory=adv)
    assert "changes compiled sources (python/pkg/types.pxi)" in p.needs_human
    assert "VCNP cannot stub compiled code" in p.needs_human


def test_commit_paths_the_wheel_does_not_install_are_not_proposed(monkeypatch):
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": OLD} if v == "1.0" else {})
    helper_old, helper_new = "def build():\n    return 1\n", "def build():\n    return 2\n"
    monkeypatch.setattr(vf, "commit_files", lambda o, r, s: ({"src/pkg/m.py": OLD, "scripts/build.py": helper_old},
                                                             {"src/pkg/m.py": NEW, "scripts/build.py": helper_new}))
    sha = "abcdef0123456789abcdef0123456789abcdef01"
    seed = {**SEED, "library": {**SEED["library"], "upstream_fix": f"commit {sha[:10]}"}}
    p = vf.propose(seed, advisory=_adv(fix_commits=[f"https://github.com/o/r/commit/{sha}"]))
    assert all(c.path == "pkg/m.py" for c in p.candidates)
    assert {"pkg/m.py": "load_yaml"} in p.vulnerable_functions


def test_main_check_counts_cves_as_well_as_seeds(releases, monkeypatch, tmp_path, capsys):
    import yaml
    for d in ("a", "b"):          # two apps on one CVE
        (tmp_path / d).mkdir()
        (tmp_path / d / "seed.yaml").write_text(yaml.safe_dump({**SEED, "seed_id": f"demo-{d}"}))
    monkeypatch.setattr("vexds.harvest.sources.aggregate", lambda *a, **k: _adv())
    assert vf.main(["--check", str(tmp_path / "a"), str(tmp_path / "b")]) == 0
    out = capsys.readouterr().out
    assert "2 seeds with a hand list: same list 2" in out and "1 CVEs with a hand list: same list 1" in out


def test_a_new_statement_next_to_a_block_that_gains_a_check():
    # copier 9.9.1: `cwd = Path.cwd()` added before the loop, the check added inside it
    old = _src('''
        class W:
            def render(self, paths):
                for p in paths:
                    self.write(p)

            def write(self, p):
                open(p, "w")
    ''')
    new = old.replace("        for p in paths:\n            self.write(p)\n",
                      "        cwd = Path.cwd()\n        for p in paths:\n"
                      "            if not cwd.joinpath(p).resolve().is_relative_to(cwd):\n"
                      "                raise ForbiddenPathError(path=p)\n"
                      "            self.write(p)\n")
    assert new != old
    c = _by_name(vf.diff_functions({"pkg/w.py": old}, {"pkg/w.py": new}))["W.render"]
    assert c.check_only and c.protects == ["W.write"]


# ---- Copilot's third pass on #149

@pytest.mark.parametrize("path,skip", [
    ("jinja2/tests.py", False), ("pkg/attestation.py", False), ("pkg/m.py", False),
    ("tests/test_m.py", True), ("pkg/tests/helpers.py", True), ("pkg/test_m.py", True),
    ("pkg/m_test.py", True), ("conftest.py", True), ("docs/conf.py", True), ("examples/run.py", True),
])
def test_test_paths_by_directory_and_file_name(path, skip):
    assert vf.is_test_path(path) is skip


def test_wheel_data_purelib_is_read_as_installed(monkeypatch, tmp_path):
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("pkg/__init__.py", "")
        z.writestr("demo-1.0.data/purelib/extra/m.py", "def f():\n    pass\n")
        z.writestr("demo-1.0.data/scripts/tool.py", "print(1)\n")
        z.writestr("demo-1.0.dist-info/METADATA", "")
    monkeypatch.setattr(vf, "_SRC_CACHE", tmp_path)
    monkeypatch.setattr(vf, "_get_json", lambda url: {"urls": [{"filename": "demo-1.0-py3-none-any.whl",
                                                                "url": "https://x/w.whl"}]})
    monkeypatch.setattr(vf, "_get", lambda url: (200, buf.getvalue()))
    assert set(vf.release_files("demo", "1.0")) == {"pkg/__init__.py", "extra/m.py"}


def test_commit_file_list_is_read_across_pages(monkeypatch, tmp_path):
    monkeypatch.setattr(vf, "_SRC_CACHE", tmp_path)
    pages = {1: 100, 2: 5}

    def meta(url):
        n = pages.get(int(url.rsplit("page=", 1)[1]), 0)
        return {"sha": "c" * 40, "parents": [{"sha": "p" * 40}],
                "files": [{"filename": f"pkg/m{url[-1]}_{i}.py"} for i in range(n)]}
    monkeypatch.setattr(vf, "_get_json", meta)
    assert len(vf._commit_meta("o", "r", "c" * 40)["files"]) == 105
    pages = {i: 100 for i in range(1, 40)}                 # longer than GitHub serves: incomplete
    assert vf._commit_meta("o", "r", "d" * 40) == {}


def test_a_rename_snapshot_is_not_reused_by_the_next_commit(monkeypatch, tmp_path):
    a, b, p = "a" * 40, "b" * 40, "p" * 40
    metas = {a: {"sha": a, "parents": [{"sha": p}],
                 "files": [{"filename": "pkg/new.py", "status": "renamed", "previous_filename": "pkg/old.py"}]},
             b: {"sha": b, "parents": [{"sha": a}], "files": [{"filename": "pkg/new.py", "status": "modified"}]}}
    raw = {f"{p}/pkg/old.py": OLD, f"{a}/pkg/new.py": OLD, f"{b}/pkg/new.py": NEW}
    monkeypatch.setattr(vf, "_SRC_CACHE", tmp_path)
    monkeypatch.setattr(vf, "_get_json", lambda url: metas[url.split("/commits/")[1].split("?")[0]])
    monkeypatch.setattr(vf, "_get", lambda url: (200, raw[url.split("/r/", 1)[1]].encode())
                        if url.split("/r/", 1)[1] in raw else (404, None))
    assert set(vf.commit_files("o", "r", a)[1]) == {"pkg/old.py"}
    before, after = vf.commit_files("o", "r", b)
    assert set(before) == set(after) == {"pkg/new.py"}


def test_a_registration_candidate_carries_the_removed_statement():
    old = _src('''
        def unsafe_load(s):
            return pickle.loads(s)
        registry.register("python/pickle", unsafe_load)
    ''')
    new = "def unsafe_load(s):\n    return pickle.loads(s)\n"
    c = _by_name(vf.diff_functions({"pkg/m.py": old}, {"pkg/m.py": new}))["unsafe_load"]
    assert c.kind == "referenced" and 'registry.register("python/pickle", unsafe_load)' in c.lines


def test_a_name_vcnp_cannot_find_in_the_affected_release_is_flagged(monkeypatch):
    old = "import yaml\nif True:\n    def load_yaml(s):\n        return yaml.load(s)\n"
    new = old.replace("yaml.load(s)", "yaml.safe_load(s)")
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": old if v == "1.0" else new})
    monkeypatch.setattr(vf, "commit_files", lambda *a: None)
    p = vf.propose(SEED, advisory=_adv())
    assert p.vulnerable_functions == [{"pkg/m.py": "load_yaml"}]
    assert "pkg/m.py: load_yaml not found where VCNP looks" in p.needs_human


def test_a_commit_parent_newer_than_the_affected_release_is_flagged(monkeypatch):
    # the commit changes a function the pinned release does not have yet
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": OLD} if v == "1.0" else {})
    later_old = OLD + "\ndef load_safely(s):\n    return yaml.load(s)\n"
    later_new = OLD + "\ndef load_safely(s):\n    return yaml.safe_load(s)\n"
    monkeypatch.setattr(vf, "commit_files", lambda o, r, s: ({"pkg/m.py": later_old}, {"pkg/m.py": later_new}))
    adv = _adv(fix_commits=["https://github.com/o/r/commit/abcdef0123456789abcdef0123456789abcdef01"])
    p = vf.propose(SEED, advisory=adv)
    assert p.vulnerable_functions == [{"pkg/m.py": "load_safely"}]
    assert "pkg/m.py: load_safely not found where VCNP looks" in p.needs_human


def test_a_fallback_commit_that_deletes_a_module_is_kept(monkeypatch):
    monkeypatch.setattr(vf, "release_files", lambda name, v: {"pkg/m.py": OLD} if v == "1.0" else {})
    monkeypatch.setattr(vf, "commit_files", lambda o, r, s: ({"pkg/m.py": OLD}, {}))
    adv = _adv(fix_commits=["https://github.com/o/r/commit/abcdef0123456789abcdef0123456789abcdef01"])
    p = vf.propose(SEED, advisory=adv)
    assert p.upstream_fix == "commit abcdef0123"
    assert {c.qualname for c in p.candidates} >= {"load_yaml", "untouched"}
    assert all(c.kind == "removed" for c in p.candidates)


def test_unreachable_advisory_sources_are_flagged(releases):
    p = vf.propose(SEED, advisory=_adv(fetch_failures=["osv"]))
    assert p.vulnerable_functions == [{"pkg/m.py": "load_yaml"}]
    assert "advisory source(s) osv could not be reached" in p.needs_human


def test_main_check_leaves_seeds_without_a_hand_list_out_of_the_counts(releases, monkeypatch, tmp_path, capsys):
    import yaml
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "seed.yaml").write_text(yaml.safe_dump(SEED))
    (tmp_path / "b").mkdir()     # no hand list: would count as found (Mohannad on #149)
    (tmp_path / "b" / "seed.yaml").write_text(yaml.safe_dump({**SEED, "seed_id": "demo-b", "sink": {}}))
    monkeypatch.setattr("vexds.harvest.sources.aggregate", lambda *a, **k: _adv())
    assert vf.main(["--check", str(tmp_path / "a"), str(tmp_path / "b")]) == 0
    out = capsys.readouterr().out
    assert "nolist demo-b" in out
    assert "1 seeds with a hand list: same list 1, hand list within the candidates 1" in out
    assert "1 seeds with no hand list (not compared; 0 flagged)" in out
