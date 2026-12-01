"""`vexds report realism`: size, complexity and call depth of an app.

Call depth must find the vulnerable call through each way an app reaches it:
module alias, from-import, submodule import, an object built from the library,
`with`/`for` bindings, `self.<attr>`, and a wrapper package (transitive).
"""

from __future__ import annotations

import ast
import textwrap
from types import SimpleNamespace

import pytest

from vexds.evaluate.metrics import realism


def _seed(module, fq_call, reach_via=()):
    loc = SimpleNamespace(module=module, fq_call=fq_call, reach_via=list(reach_via), transitive=bool(reach_via))
    return SimpleNamespace(cve=SimpleNamespace(location=loc))


def _depth(tmp_path, files: dict[str, str], seed):
    for rel, src in files.items():
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(textwrap.dedent(src))
    return realism.call_depth(tmp_path, realism.app_files(tmp_path), seed)


HANDLER = """
from http.server import BaseHTTPRequestHandler
{imports}
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(10)
{body}
"""


@pytest.mark.parametrize("imports, body, seed", [
    ("import yaml", "        yaml.full_load(body)", _seed("yaml", "yaml.full_load")),
    ("import yaml as y", "        y.full_load(body)", _seed("yaml", "yaml.full_load")),
    ("from yaml import full_load", "        full_load(body)", _seed("yaml", "yaml.full_load")),
    # a submodule imported by name, then called through
    ("from owlmixin import util", "        util.load_yaml(body)", _seed("owlmixin", "util.load_yaml")),
    ("from monai.data import utils", "        utils.pickle_operations(body)",
     _seed("monai.data.utils", "utils.pickle_operations")),
    # an object built from the library, at module level
    ("from flask_uploads import UploadSet\ndocs = UploadSet('docs')", "        docs.save(body)",
     _seed("flask_uploads.flask_uploads", "UploadSet.save")),
    # an object built in the function, then a chained call
    ("import banks", "        p = banks.Prompt(body)\n        p.text()", _seed("banks", "Prompt.text")),
    ("import pdfplumber", "        with pdfplumber.open(body) as pdf:\n            for page in pdf.pages:\n"
                          "                page.extract_text()",
     _seed("pdfminer.pdfinterp", "PDFPageInterpreter.process_page", ["pdfplumber.open", "Page.extract_text"])),
])
def test_a_handler_that_calls_the_library_has_depth_one(tmp_path, imports, body, seed):
    depth, note = _depth(tmp_path, {"app.py": HANDLER.format(imports=imports, body=body)}, seed)
    expected = 2 if seed.cve.location.transitive else 1
    assert (depth, note) == (expected, "route handler")


def test_an_import_alias_matches_by_the_name_it_imports(tmp_path):
    seed = _seed("yaml", "yaml.full_load")
    aliased = HANDLER.format(imports="from yaml import full_load as parse", body="        parse(body)")
    assert _depth(tmp_path, {"app.py": aliased}, seed) == (1, "route handler")
    safe = HANDLER.format(imports="from yaml import safe_load as full_load", body="        full_load(body)")
    assert _depth(tmp_path, {"app.py": safe}, seed)[0] is None


def test_an_aliased_first_party_helper_keeps_its_edge(tmp_path):
    files = {"app.py": """
        from flask import Flask
        from helpers import parse as p
        app = Flask(__name__)
        @app.route("/parse", methods=["POST"])
        def parse_route():
            return p("x")
        """,
             "helpers.py": "import yaml\ndef parse(text):\n    return yaml.full_load(text)\n"}
    assert _depth(tmp_path, files, _seed("yaml", "yaml.full_load")) == (2, "route handler")


def test_a_helper_between_the_route_and_the_call_adds_one(tmp_path):
    files = {"app.py": """
        from flask import Flask
        from helpers import parse
        app = Flask(__name__)
        @app.route("/parse", methods=["POST"])
        def parse_route():
            return parse("x")
        """,
             "helpers.py": """
        import yaml
        def parse(text):
            return yaml.full_load(text)
        """}
    assert _depth(tmp_path, files, _seed("yaml", "yaml.full_load")) == (2, "route handler")


def test_self_attribute_holding_a_library_object(tmp_path):
    files = {"app.py": """
        import jwt
        class Verifier:
            def __init__(self, url):
                self.client = jwt.PyJWKClient(url)
            @staticmethod
            def nothing():
                pass
        class H:
            def do_GET(self):
                v = Verifier("u")
                v.check()
        class Verifier2:
            def __init__(self):
                self.client = jwt.PyJWKClient("u")
            def check(self):
                return self.client.get_signing_key_from_jwt("t")
        """}
    seed = _seed("jwt", "PyJWKClient.get_signing_key_from_jwt")
    assert _depth(tmp_path, files, seed) == (2, "route handler")


def test_a_transitive_app_counts_the_wrapper_hop(tmp_path):
    files = {"app.py": """
        from token_verifier import verify_token
        class H:
            def do_POST(self):
                verify_token("t")
        """,
             "_vexds_deps/token-verifier/token_verifier/__init__.py": "import jwt\n"}
    seed = _seed("jwt", "jwt.PyJWKClient", ["token_verifier.verify_token"])
    assert _depth(tmp_path, files, seed) == (2, "route handler")


def test_no_call_to_the_library_gives_none_with_a_reason(tmp_path):
    depth, note = _depth(tmp_path, {"app.py": "import yaml\ndef f():\n    yaml.safe_load('x')\n"},
                         _seed("yaml", "yaml.full_load"))
    assert depth is None and "no call to full_load" in note


def test_a_same_named_call_on_another_library_does_not_count(tmp_path):
    depth, _ = _depth(tmp_path, {"app.py": "import json\ndef f():\n    json.load(open('x'))\n"},
                      _seed("yaml", "yaml.load"))
    assert depth is None


def test_app_files_leave_out_scaffolding_tests_and_staged_wrappers(tmp_path):
    for rel in ("app.py", "pkg/__init__.py", "pkg/mod.py", "poc.py", "run_harness.py", "tests/test_a.py",
                "test_b.py", "_vexds_deps/w/w/__init__.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x = 1\n")
    assert [str(p.relative_to(tmp_path)) for p in realism.app_files(tmp_path)] == \
        ["app.py", "pkg/__init__.py", "pkg/mod.py"]


def test_lines_of_code_leave_out_blanks_comments_and_docstrings():
    src = '"""Module doc."""\n\n# a comment\ndef f(x):\n    """Doc."""\n    return x  # trailing\n'
    assert realism.loc(src) == 2


def test_strings_continued_inside_brackets_are_code():
    assert realism.loc('x = (\n    "a"\n    "b"\n)\n') == 4


def test_cyclomatic_leaves_out_nested_functions():
    fn = ast.parse("def outer():\n    def helper(a):\n        if a:\n            return 1\n"
                   "    return helper(0)\n").body[0]
    assert realism.cyclomatic(fn) == 1


def test_cyclomatic_counts_branches_loops_and_boolean_operands():
    fn = ast.parse("def f(a, b):\n    if a and b:\n        return 1\n"
                   "    for i in range(3):\n        pass\n    return [x for x in a if x]\n").body[0]
    assert realism.cyclomatic(fn) == 1 + 1 + 1 + 1 + 2       # if, and, for, comprehension + its if


def test_the_table_says_when_depth_is_missing_on_some_apps():
    rows = [{"kind": "synthetic-direct", "loc": 10, "files": 1, "functions": 1, "cc_mean": 1.0, "cc_max": 1,
             "imports": 1, "ast_nodes": 20, "dep_closure": 1, "call_depth": d} for d in (1, None)]
    tex = realism.table(rows, "test")
    assert "1 [1--1] (1/2)" in tex
    assert "complexity of the consumers" in tex and "intermediate package $M$ of a transitive consumer" in tex


def test_the_table_writes_large_integers_with_a_thousands_separator():
    rows = [{"kind": "realworld-direct", "loc": loc, "files": 6, "functions": 21, "cc_mean": 2.1, "cc_max": 10,
             "imports": 47, "ast_nodes": nodes, "dep_closure": 40, "call_depth": 2}
            for loc, nodes in ((450, 3502), (2692, 17024), (59293, 330095))]
    tex = realism.table(rows, "test")
    assert r"Lines of code & 2{,}692 [450--59{,}293] \\" in tex
    assert r"AST nodes & 17{,}024 [3{,}502--330{,}095] \\" in tex
    assert r"Cyclomatic complexity, mean & 2.1 [2.1--2.1] \\" in tex       # decimals keep their plain form


def test_the_table_is_set_as_the_paper_sets_it():
    rows = [{"kind": "synthetic-direct", "loc": 10, "files": 1, "functions": 1, "cc_mean": 1.0, "cc_max": 1,
             "imports": 1, "ast_nodes": 20, "dep_closure": 1, "call_depth": 1}]
    tex = realism.table(rows, "test")
    assert r"  \footnotesize" in tex.splitlines() and r"\small" not in tex
    assert r"& \textbf{Synthetic, direct} ($n=1$) \\" in tex                 # head bold, n regular
    assert r"Call chain length & 1 [1--1] \\" in tex and "Call chain length: consumer functions" in tex
