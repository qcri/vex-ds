"""Chain step 4: the reverse call graph from a root cause up to public entry points."""
from vexds.harvest import entry as E

PKG = {
    "pkg/__init__.py": "from ._core import *\nfrom .reg import load\nfrom . import _impl\n"
                       "def __getattr__(name):\n    return getattr(_impl, name)\n",
    "pkg/_core.py": """
from ._util import _check

class Base:
    def load(self, path):
        return self._read(path)

    def _read(self, path):
        _check(path)
        return open(path)

class Child(Base):
    pass

class Other(Base):
    def _read(self, path):
        return None

def run(x):
    w = Worker(x)
    return w.go()

class Worker:
    def __init__(self, x):
        self.x = x
    def go(self):
        return _check(self.x)

class Box:
    def __getitem__(self, k):
        return self.__render(k)
    def __render(self, k):
        return _check(k)
""",
    "pkg/_util.py": "def _check(p):\n    return p\n",
    "pkg/_impl.py": "from ._util import _check\ndef run_hidden(p):\n    return _check(p)\n",
    "pkg/reg.py": """
class Loader:
    handlers = {}

    @classmethod
    def add_handler(cls, tag, fn):
        cls.handlers[tag] = fn

    def construct(self, tag, v):
        return self.handlers[tag](v)

def _evil(v):
    return eval(v)

Loader.add_handler("!x", _evil)

def load(text):
    return Loader().construct("!x", text)
""",
    "pkg/fs.py": """
known = {"ref": {"class": "pkg.fs.RefFS"}}

def get_class(proto):
    return known[proto]["class"]

class RefFS:
    def __init__(self, url):
        self._open_refs(url)
    def _open_refs(self, url):
        return url
""",
}


def _entries(root, **kw):
    return E.entry_points(PKG, [root], **kw)["entries"]


def _names(entries):
    return [n for e in entries for n in e["names"]]


def test_a_private_root_cause_is_reached_through_its_public_callers():
    e = _entries({"pkg/_util.py": "_check"})
    names = _names(e)
    assert "pkg.Base.load" in names            # Base.load -> self._read -> _check, re-exported by `import *`
    assert "pkg.run" in names                  # run -> w.go() (receiver type unknown: by name) -> _check
    assert "pkg.Box.__getitem__" in names      # a dunder method is how an app reaches __render
    run = next(x for x in e if "pkg.run" in x["names"])
    assert run["edges"] == ["name", "call"]


def test_an_inherited_method_is_public_under_the_subclass():
    e = _entries({"pkg/_core.py": "Base._read"})
    assert "pkg.Child.load" in _names(e)
    assert E.matches(next(x for x in e if "pkg.Child.load" in x["names"]), "Child.load")


def test_a_getattr_forwarding_module_reexports_its_target():
    assert "pkg.run_hidden" in _names(_entries({"pkg/_impl.py": "run_hidden"}))


def test_a_function_stored_by_a_registrar_is_reached_from_the_reader():
    e = _entries({"pkg/reg.py": "_evil"})
    load = next(x for x in e if "pkg.load" in x["names"])
    assert "registry" in load["edges"]
    assert load["path"][-1] == "pkg.reg:_evil"


def test_a_class_named_in_a_table_by_its_dotted_path_is_reached():
    e = _entries({"pkg/fs.py": "RefFS._open_refs"})
    assert "pkg.fs.get_class" in _names(e)


def test_a_class_name_matches_any_of_its_methods():
    e = _entries({"pkg/_core.py": "Box.__render"})
    item = next(x for x in e if "pkg.Box.__getitem__" in x["names"])
    assert item["kind"] == "protocol" and E.matches(item, "pkg.Box")


def test_no_root_found_is_reported_not_guessed():
    r = E.entry_points(PKG, [{"pkg/_core.py": "nothere"}])
    assert r["roots"] == [] and r["missing"] == ["pkg/_core.py:nothere"] and r["entries"] == []


def test_a_repo_path_is_located_in_the_installed_files():
    assert E.locate(E.build(PKG), "src/pkg/_util.py", "_check") == "pkg._util:_check"


def test_a_command_line_entry_has_no_import_name_and_is_shown_as_python_m():
    """`pkg/__main__.py:main` is reached only as `python -m pkg`: no public name, so the
    driver prompt and the printout name it that way (justhtml, mail-parser, 12-22 pilot:
    both crashed on `names[0]`)."""
    files = {"cli/__init__.py": "", "cli/_w.py": "def write(p):\n    open(p, 'w')\n",
             "cli/__main__.py": "from ._w import write\n\ndef main():\n    write('x')\n\n"
                                "if __name__ == '__main__':\n    main()\n"}
    e = next(x for x in E.entry_points(files, [{"cli/_w.py": "write"}])["entries"]
             if x["id"] == "cli.__main__:main")
    assert e["names"] == [] and E.display_name(e) == "python -m cli"
    assert E.display_name({"id": "cli._w:write", "names": ["cli.write"]}) == "cli.write"
    assert E.display_name({"id": "cli._w:write", "names": []}) == "cli._w:write"


MRO = {"p/__init__.py": "from .m import *\n", "p/m.py": """
class A:
    def f(self): return 1
class B(A): pass
class C:
    def f(self): return 2
class D(B, C): pass
class X: pass
class Y(X): pass
class Z(X): pass
class W(Y, Z): pass
class Base:
    def load(self, p): return open(p)
class Child(Base):
    def load(self, p): return None
"""}


def test_method_lookup_follows_python_s_c3_order():
    """#191 review: breadth-first searched D, B, C, A; Python searches D, B, A, C."""
    g = E.build(MRO)
    assert [c.split(":")[1] for c in E.mro(g, "p.m:D")] == ["D", "B", "A", "C"]
    assert [c.split(":")[1] for c in E.mro(g, "p.m:W")] == ["W", "Y", "Z", "X"]
    assert E.mro_lookup(g, "p.m:D", "f") == "p.m:A.f"


def test_an_overridden_base_method_is_not_public_under_the_subclass():
    r = E.entry_points(MRO, [{"p/m.py": "Base.load"}])
    names = {n for e in r["entries"] for n in e["names"]}
    assert "p.Base.load" in names and "p.Child.load" not in names
