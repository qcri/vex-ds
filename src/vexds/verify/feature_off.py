"""The deliberate error of the feature-off mutations, and how to find it
(wiki/decisions/2026-10-21-feature-off-expected-error.md).

The dead guard (VCNIEP) and CNP turn the app's feature off on purpose: the
statement holding the sink call is guarded, and the other branch raises

    raise NotImplementedError("feature disabled")

The error is neutral (no class or text names the mutation); the verifier tells
it apart by WHERE it was raised. The raise lines are found by structure in the
program being run, so obfuscated copies and replays need no stored line numbers:
the `else:` of an `if False:` (dead guard) or of an `if <name> is not None:`
(CNP guard) whose body is exactly that raise.

The coverage runner (`verify/dyn.py`) runs in the app's Python, without vexds,
and carries its own copy of `raise_lines`; a test keeps the two equal.
"""

from __future__ import annotations

import ast

ERROR = "NotImplementedError"
MESSAGE = "feature disabled"
#: The statement the mutations write, one line.
RAISE_SOURCE = f'raise {ERROR}("{MESSAGE}")\n'


def is_feature_off_raise(stmt: ast.stmt) -> bool:
    """`raise NotImplementedError("feature disabled")`, exactly."""
    if not isinstance(stmt, ast.Raise) or stmt.cause is not None:
        return False
    call = stmt.exc
    return (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id == ERROR and not call.keywords and len(call.args) == 1
            and isinstance(call.args[0], ast.Constant) and call.args[0].value == MESSAGE)


def is_guard_test(test: ast.expr) -> bool:
    """The guard's test: `False` (dead guard) or `<name> is not None` (CNP)."""
    if isinstance(test, ast.Constant) and test.value is False:
        return True
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
            and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot)
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None)


def _import_error_raises(node: ast.Try) -> list[int]:
    """A `try:` whose `except ImportError:` is only the feature-off raise: a transitive
    CNP app's call to the wrapper M, which may import L only when called
    (build/mutate.py `_GuardCallsOnAbsence._call_guard`, 2026-11-08), or CNP's
    call-only guard (`_GuardCallsOnImportError`, #109)."""
    return [h.body[0].lineno for h in node.handlers
            if isinstance(h.type, ast.Name) and h.type.id == "ImportError"
            and len(h.body) == 1 and is_feature_off_raise(h.body[0])]


def raise_lines(source: str) -> list[int]:
    """The line of every feature-off raise in an app's source, in order: the
    single statement of the `else:` of a guard `if`, and of any `except
    ImportError:` (`_import_error_raises`): in a guard's body, or CNP's call-only
    guard when M imports without L (#109). Empty when there is none or the
    source does not parse."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and is_guard_test(node.test):
            if len(node.orelse) == 1 and is_feature_off_raise(node.orelse[0]):
                lines.add(node.orelse[0].lineno)
        elif isinstance(node, ast.Try):
            lines.update(_import_error_raises(node))
    return sorted(lines)
