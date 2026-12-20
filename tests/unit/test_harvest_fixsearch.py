"""Fix-commit search when the advisories link none: evidence rules, offline."""
import pytest

from vexds.harvest import fixsearch as F
from vexds.harvest.sources import MultiAdvisory

REPO = "acme/lib"
PY = {"files": [{"filename": "lib/core.py"}]}
DOCS = {"files": [{"filename": "docs/index.md"}, {"filename": "tests/test_core.py"}]}


@pytest.fixture
def gh(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setattr(F, "CACHE", tmp_path)
    monkeypatch.setattr(F, "choose_repo", lambda m: (REPO, "test"))
    routes = {}

    def api(path, accept=None):
        for prefix, val in routes.items():
            if path.startswith(prefix):
                return val(path) if callable(val) else val
        return None
    monkeypatch.setattr(F, "_api", api)
    return routes


def _adv(**kw):
    return MultiAdvisory(vuln_id="CVE-2026-1", aliases=["GHSA-aaaa-bbbb-cccc"], **kw)


def test_a_linked_merged_pull_request_gives_its_merge_commit(gh):
    gh["/repos/acme/lib/pulls/7"] = {"merged_at": "2026-01-01", "merge_commit_sha": "a" * 40, "title": "fix"}
    gh["/repos/acme/lib/commits/"] = PY
    s = F.search(_adv(references=["https://github.com/acme/lib/pull/7"]))
    assert s.used == [f"https://github.com/{REPO}/commit/{'a' * 40}"] and s.found[0].how == "pr"


def test_an_unmerged_pull_request_gives_nothing(gh):
    gh["/repos/acme/lib/pulls/7"] = {"merged_at": None, "merge_commit_sha": "a" * 40}
    assert F.search(_adv(references=["https://github.com/acme/lib/pull/7"])).used == []


def test_the_commit_that_closed_a_linked_issue_is_used(gh):
    gh["/repos/acme/lib/issues/3/timeline"] = [{"event": "closed", "commit_id": "b" * 40}]
    gh["/repos/acme/lib/commits/"] = PY
    s = F.search(_adv(references=["https://github.com/acme/lib/issues/3"]))
    assert s.used == [f"https://github.com/{REPO}/commit/{'b' * 40}"]


def test_commit_search_needs_the_id_in_the_message(gh):
    gh["/search/commits"] = {"items": [{"sha": "c" * 40, "commit": {"message": "Fix CVE-2026-1 traversal"}},
                                       {"sha": "d" * 40, "commit": {"message": "unrelated"}}]}
    gh["/repos/acme/lib/commits/"] = PY
    s = F.search(_adv())
    assert s.used == [f"https://github.com/{REPO}/commit/{'c' * 40}"]


def test_a_commit_without_python_changes_is_found_but_not_used(gh):
    gh["/search/commits"] = {"items": [{"sha": "c" * 40, "commit": {"message": "docs for CVE-2026-1"}}]}
    gh["/repos/acme/lib/commits/"] = DOCS
    s = F.search(_adv())
    assert s.used == [] and s.found[0].why_not == "changes no non-test .py file"


def test_the_release_range_uses_named_commits_and_only_reports_keywords(gh):
    gh["/repos/acme/lib/tags"] = [{"name": "v1.0"}, {"name": "v1.1"}]
    gh["/repos/acme/lib/compare/v1.0...v1.1"] = {"commits": [
        {"sha": "e" * 40, "commit": {"message": "Sanitize paths (#3)"}},
        {"sha": "f" * 40, "commit": {"message": "Harden against path traversal"}},
        {"sha": "9" * 40, "commit": {"message": "bump version"}}]}
    gh["/repos/acme/lib/commits/"] = PY
    s = F.search(_adv(references=["https://github.com/acme/lib/issues/3"]), "1.0", "1.1")
    by = {f.url[-40:]: f for f in s.found}
    assert by["e" * 40].used and by["e" * 40].how == "range"
    assert not by["f" * 40].used and by["f" * 40].how == "keyword"
    assert "9" * 40 not in by


def test_a_cherry_pick_and_a_same_message_copy_are_not_used_twice(gh):
    gh["/search/commits"] = {"items": [
        {"sha": "1" * 40, "commit": {"message": "Fix CVE-2026-1"}},
        {"sha": "2" * 40, "commit": {"message": "Fix CVE-2026-1\n\n(cherry picked from commit 1111111)"}},
        {"sha": "3" * 40, "commit": {"message": "[3.x] Fix CVE-2026-1 (#9)"}}]}
    gh["/repos/acme/lib/commits/"] = PY
    s = F.search(_adv())
    assert s.used == [f"https://github.com/{REPO}/commit/{'1' * 40}"]
    assert [f.why_not for f in s.found if f.url.endswith("3" * 40)] == ["same message as another found commit (a copy)"]


def test_augment_only_searches_when_nothing_is_linked(gh):
    gh["/search/commits"] = {"items": [{"sha": "c" * 40, "commit": {"message": "CVE-2026-1"}}]}
    gh["/repos/acme/lib/commits/"] = PY
    linked = _adv(fix_commits=["https://github.com/acme/lib/commit/" + "0" * 40])
    assert F.augment(linked) is None and len(linked.fix_commits) == 1
    bare = _adv()
    s = F.augment(bare)
    assert s.used and bare.fix_commits == s.used


def test_no_token_no_search(monkeypatch, tmp_path):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(F, "CACHE", tmp_path)
    assert F.search(_adv()).skipped == "no GITHUB_TOKEN"


def test_the_repository_is_the_one_pypi_and_the_advisory_share(monkeypatch):
    monkeypatch.setattr(F.S, "_pypi_json", lambda n: {"info": {"project_urls": {
        "Source": "https://github.com/acme/lib", "Other": "https://github.com/acme/docs"}}})
    m = _adv(pypi_name="lib", references=["https://github.com/acme/lib/issues/3",
                                          "https://github.com/reporter/poc"])
    assert F.choose_repo(m) == ("acme/lib", "PyPI project links and the advisory")


def test_advisory_databases_are_not_the_package_repository(monkeypatch):
    monkeypatch.setattr(F.S, "_pypi_json", lambda n: {"info": {}})
    m = _adv(pypi_name="lib", references=[
        "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", "https://github.com/CVEProject/cvelistV5/blob/x",
        "https://github.com/pypa/advisory-database/tree/main", "https://github.com/acme/lib/security"])
    assert F.choose_repo(m) == ("acme/lib", "the advisory's only repository")
    m.references += ["https://github.com/fork/lib", "https://github.com/acme/lib/pull/4"]
    assert F.choose_repo(m)[0] == "acme/lib"
