"""VCNP, form `dummy_function` (wiki/concepts/mutation-vcnp.md): the vulnerable
functions in the installed library keep their names and their bodies become the
feature-off raise (verify/feature_off.py). The app, the pinned version and the
manifest stay the parent's.

Which functions (Jawed, 2026-10-25, option (b) of the mutation rules, #62): the
seed's `vulnerable_functions`, the functions the CVE's fix changes or makes
unreachable (pyyaml 5.4 moves `python/object/new` and two more tags off
`FullConstructor`), so the bug is gone through every public entry point. With
no upstream fix (snorkel, terminal-controller) the seed names the def that holds
the dangerous line. A seed without them gets no VCNP: there is no fallback to
fq_call's own def, which missed the fixed code in owlmixin, copier and
templated_dictionary (P7, #133; #138 review, Jawed, 2026-11-18). A flaw in a
setting (jinja2: banks) declares no VCNP at all.

`dummy_in_place` rewrites the SOURCE of the installed library's files; building
the mutant's image around them is a separate step (sandbox/docker.py
`ensure_patched_image`). What a dummy looks like and the V_spec check are in
`vexds.verify.vcnp`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, replace
from pathlib import Path

import libcst as cst

from vexds.verify.feature_off import RAISE_SOURCE


class _Replace(cst.CSTTransformer):
    def __init__(self, targets: set[str]) -> None:
        self.targets = targets          # qualnames
        self.stack: list[str] = []      # enclosing classes and functions
        self.done: set[str] = set()

    def visit_ClassDef(self, node: cst.ClassDef) -> bool:
        self.stack.append(node.name.value)
        return True

    def leave_ClassDef(self, original: cst.ClassDef, updated: cst.ClassDef) -> cst.ClassDef:
        self.stack.pop()
        return updated

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self.stack.append(node.name.value)
        return True

    def leave_FunctionDef(self, original: cst.FunctionDef, updated: cst.FunctionDef) -> cst.FunctionDef:
        qualname = ".".join(self.stack)
        self.stack.pop()
        if qualname not in self.targets:
            return updated
        self.done.add(qualname)
        return updated.with_changes(body=cst.IndentedBlock(body=[cst.parse_statement(RAISE_SOURCE)]))


def apply_dummies(source: str, functions: list[str]) -> str:
    """Replace each function's body in `source` (one library file) by the
    feature-off raise; the name, signature, decorators and the rest of the file
    stay byte-identical. Raises ValueError when a target is not a top-level
    function or a method in that file (a function nested in another function is
    refused: its qualname is ambiguous)."""
    if not functions:
        raise ValueError("no dummy target given")
    from vexds.verify.vcnp import find_function
    tree = ast.parse(source)
    for qualname in functions:
        if find_function(tree, qualname) is None:
            raise ValueError(f"{qualname!r} is not a function or method in this file")
    replacer = _Replace(set(functions))
    out = cst.parse_module(source).visit(replacer)
    left = set(functions) - replacer.done
    if left:   # find_function and the transformer disagree: never write half a mutant
        raise ValueError(f"not replaced: {sorted(left)}")
    return out.code


@dataclass(frozen=True)
class DummyTarget:
    """A def in the installed library whose body becomes the dummy. `file` is its
    path inside site-packages, `qualname` its qualname in that file
    (`FullConstructor.construct_python_object_new`; `BaseLabeler.load` for
    snorkel's inherited `LabelModel.load`; `PyJWKClient`, a class, whose
    `__init__` becomes the dummy). `door`: it is fq_call's own def, the call the
    app makes, so the harmless request reaches it too."""
    file: str
    qualname: str
    is_class: bool = False
    door: bool = False

    @property
    def function(self) -> str:
        """The function holding the raise."""
        return f"{self.qualname}.__init__" if self.is_class else self.qualname


def resolve_fq_call(module: str, fq_call: str) -> tuple[str, str, bool]:
    """Where fq_call is defined, read from the INSTALLED library (run it in the
    image): (source file, qualname of the def, is a class). `module` is the
    seed's `cve.location.module`; fq_call's head is that module's last part
    (`yaml.full_load`, `utils.pickle_operations`) or a class in it
    (`Prompt.text`). An inherited method resolves to the base class's def, a name
    bound by assignment (`full_load = _impl`) to the def it names."""
    import importlib
    import inspect
    mod = importlib.import_module(module)
    parts = fq_call.split(".")
    head, last = (parts[-2], parts[-1]) if len(parts) > 1 else (None, parts[-1])
    owner = mod if head is None or head == module.rsplit(".", 1)[-1] else getattr(mod, head)
    obj = inspect.unwrap(getattr(owner, last))
    return inspect.getsourcefile(obj), obj.__qualname__, inspect.isclass(obj)


def _module_of(file: str) -> str:
    """The dotted module a library file is imported as (`jwt/jwks_client.py` ->
    `jwt.jwks_client`, `yaml/__init__.py` -> `yaml`)."""
    parts = list(Path(file).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def dummy_targets(seed_functions: list, fq_def: tuple[str, str, bool], files: dict[str, str]) -> list[DummyTarget]:
    """The defs VCNP turns into dummies: the seed's `vulnerable_functions`
    (`{file, function}` each; a class's `__init__` when the name is a class).
    Each target is marked `door` when its raise is in fq_call's own def `fq_def`
    (file, qualname, is_class): a class and its `__init__` are the same door
    (pyjwt's `PyJWKClient`). ValueError when the list is empty (no fallback to
    `fq_def`) or a seed target is not defined in the installed library."""
    from vexds.verify.vcnp import find_def
    if not seed_functions:
        raise ValueError("no vulnerable_functions given")
    fq_file, fq_qual, fq_is_class = fq_def
    fq = DummyTarget(fq_file, fq_qual, bool(fq_is_class), door=True)
    out = []
    for f in seed_functions:
        if f.file not in files:
            raise ValueError(f"vulnerable function {f.file}:{f.function}: {f.file} is not among "
                             "the installed library's files")
        node = find_def(ast.parse(files[f.file]), f.function)
        if node is None:
            raise ValueError(f"vulnerable function {f.function!r} is not defined in {f.file}")
        target = DummyTarget(f.file, f.function, isinstance(node, ast.ClassDef))
        out.append(replace(target, door=(target.file, target.function) == (fq.file, fq.function)))
    return out


def dummy_in_place(files: dict[str, str], targets: list[DummyTarget]) -> dict[str, str]:
    """Each target's def keeps its name and only its body becomes the feature-off
    raise (the constructor's, when the target is a class). Nothing else in the
    library or the app changes, so every caller, the app included, reaches the
    dummies. Returns the files that change; ValueError when a target is not in
    its file."""
    from vexds.verify.vcnp import find_def, find_function, is_dummy
    if not targets:
        raise ValueError("no dummy target given")
    by_file: dict[str, list[DummyTarget]] = {}
    for t in targets:
        if t.file not in files:
            raise ValueError(f"{t.file} is not among the library's files")
        if find_def(ast.parse(files[t.file]), t.qualname) is None:
            raise ValueError(f"{t.qualname!r} is not defined in {t.file}")
        by_file.setdefault(t.file, []).append(t)
    for file, ts in by_file.items():
        tree = ast.parse(files[file])
        for t in ts:
            fn = find_function(tree, t.function)
            if isinstance(fn, ast.AsyncFunctionDef) and _yields(fn):
                # Its dummy would be a plain coroutine: `async for` fails with a
                # TypeError before the raise runs, so no run could show the feature off.
                raise ValueError(f"{t.function!r} in {file} is an async generator: its dummy "
                                 "would never raise")
    out = {}
    for file, ts in by_file.items():
        new = apply_dummies(files[file], [t.function for t in ts])
        tree = ast.parse(new)
        for t in ts:
            fn = find_function(tree, t.function)
            if fn is None or not is_dummy(fn):
                raise ValueError(f"{t.function!r} in {file} could not be made a dummy")
        out[file] = new
    return out


def _yields(fn: ast.AST) -> bool:
    """`fn` itself yields (a yield in a nested def or lambda does not count)."""
    todo = list(ast.iter_child_nodes(fn))
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(node))
    return False


def source_sha256(text: str) -> str:
    """The hash of a library file's text as read (`read_installed`; replay's
    install step reads the replay image's file the same way)."""
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()


def vcnp_record(targets: list[DummyTarget], fq_call: str,
                originals: dict[str, str] | None = None) -> dict:
    """The mutant's VCNP record (`verify.vcnp.VCNP_KEYS`): the call the app makes,
    and each dummy (file inside site-packages, the function holding the raise,
    whether it is fq_call's own def). `originals` (path -> the installed source
    each rewritten file replaced) are recorded as hashes: replay refuses an image
    whose file differs from the one the mutant was built from."""
    rec = {"fq_call": fq_call,
           "dummies": [{"file": t.file, "function": t.function, "door": t.door} for t in targets]}
    if originals:
        rec["originals"] = {rel: source_sha256(text) for rel, text in sorted(originals.items())}
    return rec
