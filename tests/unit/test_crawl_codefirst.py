"""The code-first route: what counts as maintained (Mohannad, #23) and what
counts as a pinned vulnerable version."""

from __future__ import annotations

import json
from datetime import date

import pytest

from vexds.crawl.codefirst import maintained, pinned

TODAY = date(2026, 10, 22)


ACTIVE = {"archived": False, "fork": False, "last_commit": "2026-09-01T10:00:00Z", "commits_year": 40, "stars": 0}


@pytest.mark.parametrize("change, ok", [
    ({}, True),                                          # no stars needed
    ({"stars": 50000, "commits_year": 2}, False),        # popular but barely touched
    ({"last_commit": "2026-03-01T10:00:00Z"}, False),    # nothing in the last 6 months
    ({"archived": True}, False),
    ({"fork": True}, False),
    ({"last_commit": None, "commits_year": None}, False),  # never checked (pushed too long ago)
])
def test_maintained_means_recent_and_repeated_commits(change, ok):
    assert maintained({**ACTIVE, **change}, commit_within_days=183, min_commits_year=5, today=TODAY) is ok
    assert maintained({}, commit_within_days=183, min_commits_year=5, today=TODAY) is False


@pytest.mark.parametrize("kind, text, version", [
    ("requirements.txt", "pandas==2.0.3\npyarrow==13.0.0\n", "13.0.0"),
    ("requirements.txt", "pyarrow>=12.0.0\n", None),             # a lower bound installs the newest
    ("requirements.txt", "pyarrow\n", None),
    ("requirements.txt", "pyarrow-hotfix==0.6\n", None),         # another package
    ("requirements.txt", "PyArrow == 9.0.0  # pinned\n", "9.0.0"),
    ("pyproject.toml", '[project]\ndependencies = ["pyarrow==13.0.0"]\n', "13.0.0"),
    ("Pipfile.lock", json.dumps({"default": {"pyarrow": {"version": "==10.0.1"}}}), "10.0.1"),
    ("poetry.lock", '[[package]]\nname = "pyarrow"\nversion = "12.0.1"\n', "12.0.1"),
])
def test_only_an_exact_pin_or_a_lock_counts(kind, text, version):
    assert pinned("pyarrow", kind, text)[0] == version
