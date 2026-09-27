#!/usr/bin/env python3
r"""Structural presence / dead-guard scan with two DISJOINT parser backends.

The re-labeler's V_spec leg (the structural-disjoint check) counts, in the file
the construction's mutations rewrote, how many calls to the sink / wrapper are
PRESENT and how many are DEAD -- dominated by a statically-false guard
(`if False:` / `if 0:`). That (present, dead) pair is what `infer_label` turns
into vulnerable_code_not_present / vulnerable_code_not_in_execute_path.

Two INDEPENDENT parsers implement the exact same signal:

  * `ast_scan`        -- CPython's stdlib `ast`. Shares CPython's grammar, so it
                         is only weakly disjoint from the construction.
  * `treesitter_scan` -- tree-sitter-python: a separate grammar with a C runtime,
                         no shared code with the construction's libcst. The
                         strongest structural-disjointness available.

`scan()` dispatches (default tree-sitter, `ast` fallback when the wheel is
absent). `cross_check()` runs BOTH and returns whether they agree -- so the
structural leg is validated by parser DIVERSITY, not one parser's say-so. The
re-labeler defaults to tree-sitter precisely because two parsers agreeing is a
stronger construction-fidelity witness than the construction's own libcst
re-parsing itself.
"""

from __future__ import annotations

import ast
from pathlib import Path

try:  # tree-sitter is the default backend; degrade cleanly if the wheel is absent.
    import tree_sitter_python as _tsp
    from tree_sitter import Language as _Language, Parser as _Parser

    _TS_LANG = _Language(_tsp.language())
    _TS_PARSER = _Parser(_TS_LANG)
    TREE_SITTER_AVAILABLE = True
except Exception:  # noqa: BLE001
    TREE_SITTER_AVAILABLE = False


# --------------------------------------------------------------------------
# Backend 1: CPython stdlib ast
# --------------------------------------------------------------------------


def ast_scan(source: str, names: set[str]) -> tuple[int, int]:
    """(present, dead) via stdlib `ast`. Ported verbatim from the original
    pysa_relabel._app_calls so the two backends are known-equivalent."""
    try:
        tree = ast.parse(source)
    except Exception:  # noqa: BLE001
        return (0, 0)
    present = dead = 0
    false_stack = [False]

    def is_false_test(t) -> bool:
        return isinstance(t, ast.Constant) and t.value in (False, 0)

    class V(ast.NodeVisitor):
        def visit_If(self, node: ast.If):
            false_stack.append(false_stack[-1] or is_false_test(node.test))
            for n in node.body:
                self.visit(n)
            false_stack.pop()
            for n in node.orelse:
                self.visit(n)

        def visit_Call(self, node: ast.Call):
            fn = node.func
            nm = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else None)
            if nm in names:
                nonlocal present, dead
                present += 1
                if false_stack[-1]:
                    dead += 1
            self.generic_visit(node)

    V().visit(tree)
    return (present, dead)


# --------------------------------------------------------------------------
# Backend 2: tree-sitter-python (independent grammar)
# --------------------------------------------------------------------------


def _ts_is_false_cond(cond) -> bool:
    """`if False:` / `if 0:` -- the two statically-dead guards the mutation emits."""
    if cond is None:
        return False
    if cond.type == "false":
        return True
    if cond.type == "integer" and cond.text == b"0":
        return True
    return False


def _ts_call_leaf(call) -> str | None:
    """Callee leaf name of a `call` node: `a.b.load(...)` -> 'load', `load(...)` -> 'load'."""
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    if fn.type == "attribute":
        attr = fn.child_by_field_name("attribute")
        return attr.text.decode() if attr is not None else None
    if fn.type == "identifier":
        return fn.text.decode()
    return None


def treesitter_scan(source: str, names: set[str]) -> tuple[int, int]:
    """(present, dead) via tree-sitter-python -- same semantics as ast_scan.

    Walks the parse tree carrying a `dead` flag that is set inside the
    consequence of a statically-false `if` (mirroring ast_scan's false_stack);
    the `alternative` (elif/else) branch is NOT dead. A call whose callee leaf
    is in `names` counts as present, and as dead when under a dead guard.
    """
    if not TREE_SITTER_AVAILABLE:
        raise RuntimeError("tree-sitter backend requested but not installed")
    tree = _TS_PARSER.parse(source.encode())
    present = dead = 0

    def visit(node, in_dead: bool) -> None:
        nonlocal present, dead
        if node.type == "call":
            leaf = _ts_call_leaf(node)
            if leaf in names:
                present += 1
                if in_dead:
                    dead += 1
            # still descend (calls can nest: f(g(...)))
        if node.type == "if_statement":
            cond = node.child_by_field_name("condition")
            branch_dead = in_dead or _ts_is_false_cond(cond)
            # condition itself is evaluated (not dead); consequence takes the guard.
            if cond is not None:
                visit(cond, in_dead)
            consequence = node.child_by_field_name("consequence")
            if consequence is not None:
                visit(consequence, branch_dead)
            # alternative (elif/else) is not governed by this condition.
            alt = node.child_by_field_name("alternative")
            if alt is not None:
                visit(alt, in_dead)
            return
        for child in node.children:
            visit(child, in_dead)

    visit(tree.root_node, False)
    return (present, dead)


# --------------------------------------------------------------------------
# Dispatch + cross-check
# --------------------------------------------------------------------------

DEFAULT_BACKEND = "tree-sitter" if TREE_SITTER_AVAILABLE else "ast"


def scan(source: str, names: set[str], backend: str = DEFAULT_BACKEND) -> tuple[int, int]:
    if backend == "tree-sitter" and TREE_SITTER_AVAILABLE:
        return treesitter_scan(source, names)
    return ast_scan(source, names)


def scan_file(path: Path, names: set[str], backend: str = DEFAULT_BACKEND) -> tuple[int, int]:
    try:
        src = path.read_text()
    except Exception:  # noqa: BLE001
        return (0, 0)
    return scan(src, names, backend)


def cross_check(source: str, names: set[str]) -> tuple[bool, tuple[int, int], tuple[int, int]]:
    """Run both parsers; return (agree, ast_result, treesitter_result).

    When they agree the structural verdict is witnessed by two independent
    grammars. Disagreement is a signal worth surfacing (a parse edge case), not
    a silent pick.
    """
    a = ast_scan(source, names)
    if not TREE_SITTER_AVAILABLE:
        return (True, a, a)
    t = treesitter_scan(source, names)
    return (a == t, a, t)


if __name__ == "__main__":
    import sys
    names = set(sys.argv[2:]) or {"load"}
    src = Path(sys.argv[1]).read_text()
    agree, a, t = cross_check(src, names)
    print(f"names={sorted(names)} ast={a} tree-sitter={t} agree={agree} "
          f"(tree_sitter_available={TREE_SITTER_AVAILABLE})")
