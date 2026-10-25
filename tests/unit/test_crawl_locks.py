"""Lockfiles as dependency graphs (stage 2 of the transitive crawl): which
package requires L, and whether the app asks for L itself."""

from __future__ import annotations

import pytest

from vexds.crawl import locks
from vexds.crawl.lockfiles import _spec, query

POETRY = '''
[[package]]
name = "PyYAML"
version = "5.1.2"

[[package]]
name = "whispers"
version = "1.4.3"

[package.dependencies]
pyyaml = "5.1.2"

[[package]]
name = "requests"
version = "2.31.0"
'''

PYPROJECT = '''
[tool.poetry.dependencies]
python = "^3.10"
whispers = "1.4.3"

[tool.poetry.group.dev.dependencies]
requests = "*"
'''

UV = '''
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "abjad" }]

[package.optional-dependencies]
docs = [{ name = "sphinx" }]

[[package]]
name = "abjad"
version = "3.19"
dependencies = [{ name = "ply" }]

[[package]]
name = "ply"
version = "3.11"
'''

PDM = '''
[[package]]
name = "transformers"
version = "4.48.0"
dependencies = ["torch>=2.0; extra == 'torch'", "numpy>=1.17"]

[[package]]
name = "torch"
version = "2.4.1"
'''


def test_poetry_needs_the_pyproject_for_what_the_app_asks_for():
    g = locks.parse_lock("poetry.lock", POETRY)
    assert g.packages["pyyaml"] == "5.1.2" and g.parents("PyYAML") == ["whispers"]
    assert g.classify("pyyaml") == "unknown"
    g.direct = locks.pyproject_direct(PYPROJECT)
    assert g.direct == {"whispers", "requests"}             # python is not a dependency; dev groups count
    assert g.classify("pyyaml") == "transitive" and g.classify("whispers") == "direct"
    assert g.classify("flask") == "absent"


def test_uv_names_the_app_in_the_lock():
    g = locks.parse_lock("uv.lock", UV)
    assert g.direct == {"abjad", "sphinx"} and "app" not in g.packages
    assert g.classify("ply") == "transitive" and g.parents("ply") == ["abjad"]


def test_pdm_dependencies_are_requirement_strings():
    g = locks.parse_lock("pdm.lock", PDM)
    g.direct = locks.pyproject_direct('[project]\ndependencies = ["transformers==4.48.0"]\n')
    assert g.parents("torch") == ["transformers"] and g.classify("torch") == "transitive"


def test_a_package_nothing_requires_is_an_orphan():
    g = locks.parse_lock("poetry.lock", POETRY)
    g.direct = {"whispers"}
    assert g.classify("requests") == "orphan"


def test_pep621_extras_and_groups_count_as_the_apps_own():
    d = locks.pyproject_direct('[project]\ndependencies = ["Flask>=2"]\n'
                               '[project.optional-dependencies]\nyaml = ["PyYAML"]\n'
                               '[dependency-groups]\ndev = ["pytest", {include-group = "x"}]\n')
    assert d == {"flask", "pyyaml", "pytest"}


@pytest.mark.parametrize("rng, inside, outside", [
    (">= 0.9.2, < 0.16.0", "0.10.0", "0.16.0"),
    ("<= 5.1.2", "5.1.2", "5.2"),
    ("= 1.0.0", "1.0.0", "1.0.1"),
])
def test_advisory_ranges_read_as_specifiers(rng, inside, outside):
    s = _spec(rng)
    assert s.contains(inside) and not s.contains(outside)


def test_one_query_per_lock_kind_library_and_version():
    assert query("uv.lock", "pyyaml", "5.1.2") == 'filename:uv.lock "name = \\"pyyaml\\"" "version = \\"5.1.2\\""'


def _wheel(files: dict[str, str]) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, t in files.items():
            z.writestr(n, t)
    return buf.getvalue()


def test_a_caller_is_found_in_code_and_tests_apart(monkeypatch, tmp_path):
    from vexds.crawl import callers as C
    whl = _wheel({"m/io.py": "import yaml\ndef read(s):\n    return yaml.load(s)\n",
                  "m/safe.py": "import yaml\nyaml.safe_load('a')\n# yaml.load(x) in a comment\n",
                  "tests/test_io.py": "import yaml\nyaml.full_load('a: 1')\n",
                  "m/other.py": "def load(x):\n    return json.load(x)\n"})
    monkeypatch.setattr(C, "_distribution", lambda name, version: ("m-1.0-py3-none-any.whl", whl))
    monkeypatch.setattr(C, "RESULTS", tmp_path)
    got = C.calls(C.SINKS["pyyaml"], "m", "1.0")
    assert got["code"] == ["m/io.py:3: return yaml.load(s)"]
    assert got["tests"] == ["tests/test_io.py:2: yaml.full_load('a: 1')"]


def test_a_path_with_spaces_is_quoted():
    from vexds.crawl.lockfiles import raw_url
    item = {"repository": {"full_name": "o/r"}, "path": "SOLUS Source Code/poetry.lock",
            "html_url": "https://github.com/o/r/blob/abc123/SOLUS%20Source%20Code/poetry.lock"}
    assert raw_url(item) == "https://raw.githubusercontent.com/o/r/abc123/SOLUS%20Source%20Code/poetry.lock"
    assert raw_url(item, "SOLUS Source Code/pyproject.toml").endswith("/SOLUS%20Source%20Code/pyproject.toml")


def test_a_dropped_connection_is_retried_once_then_counted(monkeypatch):
    import http.client
    from vexds.crawl import lockfiles as LF
    calls = []

    def flaky(url, headers=None):
        calls.append(url)
        raise http.client.IncompleteRead(b"partial", 100)
    monkeypatch.setattr(LF.sources, "_get", flaky)
    monkeypatch.setattr(LF.time, "sleep", lambda s: None)
    assert LF.get("https://example.invalid/x") == (0, None) and len(calls) == 2


def test_fetch_text_downloads_once_and_caches(monkeypatch, tmp_path):
    from vexds.crawl import lockfiles as LF
    calls = []
    monkeypatch.setattr(LF, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(LF.sources, "_get", lambda url, headers=None: (calls.append(url), (200, b"name = 1"))[1])
    assert LF.fetch_text("https://example.invalid/poetry.lock") == "name = 1"
    assert LF.fetch_text("https://example.invalid/poetry.lock") == "name = 1" and len(calls) == 1
