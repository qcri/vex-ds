"""VCNP's renamed dummy on fq_call (Jawed, 2026-10-21; wiki/concepts/mutation-vcnp.md):
fq_call's body becomes a dummy, the def is renamed in the library (with the
library's own references to it), the app is rewritten to call the new name, and
V_spec checks the library first, then the app."""

from __future__ import annotations

import shutil
import subprocess
import sys
import textwrap
import types
from pathlib import Path

import pytest

from vexds.build.vcnp_dummy import (
    RenameTarget, rename_app_calls, rename_with_dummy, resolve_fq_call,
)
import ast

from vexds.verify.feature_off import MESSAGE
from vexds.verify.vcnp import find_def, is_dummy, renamed, renamed_dummy_applied


def dummies_in(source: str) -> list[str]:
    """Qualnames of the functions whose body is the feature-off raise."""
    out: list[str] = []

    def walk(body, prefix):
        for node in body:
            if isinstance(node, ast.ClassDef):
                walk(node.body, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and is_dummy(node):
                out.append(prefix + node.name)

    walk(ast.parse(source).body, "")
    return out

PKG_INIT = textwrap.dedent('''\
    from .client import Client
    from .ops import pickle_ops as ops_alias, other

    __all__ = ["Client", "pickle_ops_user"]
    ''')

OPS = textwrap.dedent('''\
    import pickle

    __all__ = ["pickle_ops", "other"]

    def pickle_ops(data, decode=True):
        if isinstance(data, list):
            return [pickle_ops(x, decode=decode) for x in data]
        return pickle.loads(data) if decode else data

    def other(pickle_ops=None):
        return pickle_ops

    def collate(batch):
        return pickle_ops(batch, decode=False)
    ''')

CLIENT = textwrap.dedent('''\
    class ClientError(Exception):
        pass

    class Client:
        """A client."""

        def __init__(self, uri):
            self.uri = uri

        def fetch(self):
            return self.uri

    class Prompt:
        def text(self, data=None):
            return "rendered"

        def twice(self):
            return self.text() + Prompt.text(self)
    ''')

FILES = {"lib/__init__.py": PKG_INIT, "lib/ops.py": OPS, "lib/client.py": CLIENT}


def _exec(source: str, name: str = "mod"):
    mod = types.ModuleType(name)
    exec(compile(source, f"{name}.py", "exec"), mod.__dict__)
    return mod


# ------------------------------------------------------------------ the library side

def test_the_name_rule_is_neutral():
    assert renamed("full_load") == "full_load_v2"
    assert RenameTarget("a.py", "Prompt.text").new == "Prompt.text_v2"


def test_a_function_is_renamed_with_its_calls_and_all_entry_and_becomes_a_dummy():
    out = rename_with_dummy(FILES, RenameTarget("lib/ops.py", "pickle_ops"))
    ops = out["lib/ops.py"]
    assert "def pickle_ops_v2(data, decode=True):" in ops
    assert "def pickle_ops(" not in ops
    assert dummies_in(ops) == ["pickle_ops_v2"]
    assert "return pickle_ops_v2(batch, decode=False)" in ops        # a library caller follows
    assert '__all__ = ["pickle_ops_v2", "other"]' in ops
    assert "def other(pickle_ops=None):" in ops                       # a parameter is not the def
    assert "    return pickle_ops\n" in ops                           # ...nor its uses
    # the package's own import of it, under an alias: only the imported name changes
    assert "from .ops import pickle_ops_v2 as ops_alias, other" in out["lib/__init__.py"]
    mod = _exec(ops)
    with pytest.raises(NotImplementedError) as caught:
        mod.collate([b"x"])
    assert str(caught.value) == MESSAGE


def test_a_method_is_renamed_with_its_self_and_class_references():
    out = rename_with_dummy(FILES, RenameTarget("lib/client.py", "Prompt.text"))
    assert set(out) == {"lib/client.py"}                              # a method is not imported by name
    src = out["lib/client.py"]
    assert "def text_v2(self, data=None):" in src
    assert "return self.text_v2() + Prompt.text_v2(self)" in src
    assert dummies_in(src) == ["Prompt.text_v2"]
    mod = _exec(src)
    assert not hasattr(mod.Prompt, "text")
    with pytest.raises(NotImplementedError):
        mod.Prompt().text_v2()


def test_a_class_is_renamed_its_constructor_becomes_the_dummy_and_its_reexport_follows():
    out = rename_with_dummy(FILES, RenameTarget("lib/client.py", "Client", is_class=True))
    src = out["lib/client.py"]
    assert "class Client_v2:" in src and "class Client:" not in src
    assert dummies_in(src) == ["Client_v2.__init__"]
    assert "def fetch(self):" in src and "return self.uri" in src    # the rest of the class is kept
    init = out["lib/__init__.py"]
    assert "from .client import Client_v2\n" in init
    assert '__all__ = ["Client_v2", "pickle_ops_user"]' in init
    mod = _exec(src)
    with pytest.raises(NotImplementedError):
        mod.Client_v2("http://x")


@pytest.mark.parametrize("target, msg", [
    (RenameTarget("lib/ops.py", "missing"), "not defined"),
    (RenameTarget("lib/nope.py", "x"), "not among"),
    (RenameTarget("lib/client.py", "Client.__init__"), "special method"),
])
def test_bad_rename_targets_are_refused(target, msg):
    with pytest.raises(ValueError, match=msg):
        rename_with_dummy(FILES, target)


# ------------------------------------------------------------------ the app side

@pytest.mark.parametrize("fq_call, app, expected", [
    ("yaml.full_load", "import yaml\nyaml.full_load(b)\n", "yaml.full_load_v2(b)"),
    ("yaml.full_load", "import yaml as y\ny.full_load(b)\n", "y.full_load_v2(b)"),
    ("yaml.full_load", "from yaml import full_load\nfull_load(b)\n",
     "from yaml import full_load_v2\nfull_load_v2(b)"),
    ("Prompt.text", "from banks import Prompt\np = Prompt(body)\nr = p.text()\n", "r = p.text_v2()"),
    ("Prompt.text", "from banks import Prompt\nr = Prompt(body).text()\n", "Prompt(body).text_v2()"),
    ("jwt.PyJWKClient", "import jwt\nc = jwt.PyJWKClient(url)\n", "jwt.PyJWKClient_v2(url)"),
])
def test_every_call_vspec_counts_is_rewritten(fq_call, app, expected):
    out, n = rename_app_calls(app, fq_call)
    assert n == 1 and expected in out


def test_an_unrelated_call_with_the_same_attribute_is_left_alone():
    app = "from banks import Prompt\nimport requests\nr = Prompt(b).text()\nt = requests.get(u).text()\n"
    out, n = rename_app_calls(app, "Prompt.text")
    assert n == 1 and "requests.get(u).text()" in out


def test_an_app_without_the_call_is_refused():
    with pytest.raises(ValueError, match="no call"):
        rename_app_calls("import yaml\nyaml.safe_load(b)\n", "yaml.full_load")


# ------------------------------------------------------------------ V_spec

def _mutant():
    lib = rename_with_dummy(FILES, RenameTarget("lib/client.py", "Prompt.text"))["lib/client.py"]
    app, _ = rename_app_calls("from lib import Prompt\nr = Prompt(b).text()\n", "Prompt.text")
    return lib, app


def _check(lib, app):
    return renamed_dummy_applied(lib, app, old="Prompt.text", new="Prompt.text_v2",
                                 dummy="Prompt.text_v2", fq_call="Prompt.text",
                                 new_fq_call="Prompt.text_v2")


def test_vspec_passes_on_a_mutant_and_checks_the_library_first():
    lib, app = _mutant()
    ok, detail = _check(lib, app)
    assert ok, detail
    # library wrong: reported even though the app is wrong too
    ok, detail = _check(CLIENT, "r = Prompt(b).text()\n")
    assert not ok and detail.startswith("library: `Prompt.text` is still defined")


def test_vspec_fails_when_the_new_def_is_not_a_dummy_or_the_app_still_calls_fq_call():
    lib, app = _mutant()
    real = CLIENT.replace("def text(", "def text_v2(")
    assert _check(real, app) == (False, "library: `Prompt.text_v2` is not a dummy")
    ok, detail = _check(lib, app + "s = Prompt(b).text()\n")
    assert not ok and detail == "app: 1 call(s) to `Prompt.text` left"
    ok, detail = _check(lib, "x = 1\n")
    assert not ok and detail == "app: no call to `Prompt.text_v2`"


# ------------------------------------------------------------------ a real library

def test_pyyaml_full_load_end_to_end(tmp_path):
    """The paper seed's fq_call on the installed PyYAML: resolved, renamed with a
    dummy, the package still imports, `full_load` is gone and `full_load_v2`
    raises the feature-off error."""
    import yaml
    file, qualname, is_class = resolve_fq_call("yaml", "yaml.full_load")
    assert (Path(file).name, qualname, is_class) == ("__init__.py", "full_load", False)
    pkg = Path(yaml.__file__).parent
    files = {f"yaml/{p.relative_to(pkg)}": p.read_text() for p in pkg.rglob("*.py")}
    out = rename_with_dummy(files, RenameTarget("yaml/__init__.py", "full_load"))
    copy = tmp_path / "yaml"
    shutil.copytree(pkg, copy)
    for rel, src in out.items():
        (tmp_path / rel).write_text(src)
    code = ("import yaml, sys\n"
            "assert not hasattr(yaml, 'full_load')\n"
            "try:\n    yaml.full_load_v2('a: 1')\nexcept NotImplementedError as e:\n"
            "    print(type(e).__name__, e)\n")
    run = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                         env={"PYTHONPATH": str(tmp_path)})
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == f"NotImplementedError {MESSAGE}"
