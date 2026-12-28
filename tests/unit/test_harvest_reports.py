"""The CVE's report text, and how it reorders the entry points (never adds one)."""
from vexds.harvest import entry as E
from vexds.harvest import reports as R
from vexds.harvest.sources import MultiAdvisory

ADV = """Summary: path traversal.

### Details
`extract_archive` does not check members.

### PoC
```python
from termux_sync import extract_archive
extract_archive("evil.tar", "/tmp/out")
```

### Impact
Arbitrary write.
"""


def test_poc_sections_and_their_code():
    sec = R.poc_sections(ADV)
    assert "extract_archive(" in sec and "Arbitrary write" not in sec
    assert R._code_blocks(sec) == ['from termux_sync import extract_archive\nextract_archive("evil.tar", "/tmp/out")']


def _rep(code):
    return R.Report([R.Piece("advisory", "x", code, [code])])


def test_a_function_is_mentioned_by_its_call():
    rep = _rep("import yaml\nyaml.full_load(data)\n")
    assert R.mentions(rep, ["yaml.full_load", "yaml.load", "yaml.BaseLoader.construct_object"]) == ["yaml.full_load"]


def test_a_method_needs_its_class_named():
    assert R.mentions(_rep("r = repo.create_head('x')\nr.create(repo, 'p')"), ["git.Reference.create"]) == []
    assert R.mentions(_rep("from git import Reference\nReference.create(repo, '../x')"), ["git.Reference.create"])
    assert R.mentions(_rep("ref = Reference(repo, 'a')\nref.create(repo, '../x')"), ["git.Reference.create"])


def test_a_dunder_entry_is_mentioned_when_its_class_is_called():
    assert R.mentions(_rep("d = TemplatedDictionary(x)\nd['k']"), ["pkg.TemplatedDictionary.__getitem__"])


def test_issue_comments_after_the_fix_and_from_bots_are_left_out(monkeypatch):
    urls = {
        "https://api.github.com/repos/acme/lib/issues/3": {"title": "traversal", "body": "```\nlib.load('../x')\n```"},
        "https://api.github.com/repos/acme/lib/issues/3/comments?per_page=100": [
            {"user": {"login": "rep"}, "created_at": "2026-01-01T00:00:00Z", "body": "also `lib.save(p)`"},
            {"user": {"login": "ci[bot]"}, "created_at": "2026-01-02T00:00:00Z", "body": "bot"},
            {"user": {"login": "dev"}, "created_at": "2026-02-01T00:00:00Z", "body": "fixed in abc"}],
        "https://api.github.com/repos/acme/lib/commits/abc1234": {"commit": {"committer": {"date": "2026-01-15T00:00:00Z"}}},
    }
    monkeypatch.setattr(R.S, "_get_json", lambda u, h=None: urls.get(u))
    m = MultiAdvisory(vuln_id="CVE-2026-1", references=["https://github.com/acme/lib/issues/3"],
                      fix_commits=["https://github.com/acme/lib/commit/abc1234"])
    rep = R.gather(m)
    assert rep.cutoff == "2026-01-15T00:00:00Z"
    assert [p.source for p in rep.pieces] == ["issue", "comment"]
    assert "lib.load" in R.called(rep)


PKG = {
    "pkg/__init__.py": "from .api import load, safe_load\n",
    "pkg/api.py": "from ._c import _construct\n"
                  "def load(s):\n    return _construct(s)\n"
                  "def safe_load(s):\n    return load(s)\n",
    "pkg/_c.py": "def _construct(s):\n    return eval(s)\n",
}


def test_the_report_reorders_entries_but_adds_none():
    plain = E.entry_points(PKG, [{"pkg/_c.py": "_construct"}])["entries"]
    assert [e["names"][0] for e in plain][:2] == ["pkg.load", "pkg.safe_load"]
    rep = _rep("import pkg\npkg.safe_load(x)\npkg.dump(y)\n")
    ranked = E.entry_points(PKG, [{"pkg/_c.py": "_construct"}], report=rep)["entries"]
    assert ranked[0]["names"][0] == "pkg.safe_load" and "pkg.safe_load" in ranked[0]["reported"]
    assert len(ranked) == len(plain)


def test_an_issue_filed_after_the_fix_is_left_out(monkeypatch):
    """#191 review: the cut-off applied to comments only; an issue opened after the fix can
    name the fixed API."""
    urls = {
        "https://api.github.com/repos/acme/lib/issues/9": {"title": "after", "created_at": "2026-02-01T00:00:00Z",
                                                          "body": "```\nlib.safe_load(x)\n```"},
        "https://api.github.com/repos/acme/lib/issues/9/comments?per_page=100": [],
        "https://api.github.com/repos/acme/lib/commits/abc1234": {"commit": {"committer": {"date": "2026-01-15T00:00:00Z"}}},
    }
    monkeypatch.setattr(R.S, "_get_json", lambda u, h=None: urls.get(u))
    m = MultiAdvisory(vuln_id="CVE-2026-2", references=["https://github.com/acme/lib/issues/9"],
                      fix_commits=["https://github.com/acme/lib/commit/abc1234"])
    rep = R.gather(m)
    assert rep.pieces == [] and any("filed after the fix" in s for s in rep.skipped)
