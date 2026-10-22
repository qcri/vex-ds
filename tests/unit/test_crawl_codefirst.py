"""The code-first route: what counts as maintained (Mohannad, #23) and what
counts as a pinned vulnerable version."""

from __future__ import annotations

import json
from datetime import date

import pytest

from vexds.crawl.codefirst import maintained, pinned

TODAY = date(2026, 10, 22)


@pytest.mark.parametrize("info, ok", [
    ({"stars": 120, "pushed_at": "2026-09-01T10:00:00Z", "archived": False}, True),
    ({"stars": 49, "pushed_at": "2026-09-01T10:00:00Z", "archived": False}, False),     # too few stars
    ({"stars": 900, "pushed_at": "2025-06-01T10:00:00Z", "archived": False}, False),    # no push in a year
    ({"stars": 900, "pushed_at": "2026-09-01T10:00:00Z", "archived": True}, False),     # archived
    ({}, False),                                                                       # repo not readable
])
def test_maintained_needs_stars_a_recent_push_and_not_archived(info, ok):
    assert maintained(info, stars=50, pushed_within_days=365, today=TODAY) is ok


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
