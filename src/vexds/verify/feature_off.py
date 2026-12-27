"""The deliberate error of the feature-off mutations, and how to find it
(wiki/decisions/2026-10-21-feature-off-expected-error.md).

The dead guard (VCNIEP) and CNP turn the app's feature off on purpose: the
statement holding the sink call is guarded, and the other branch raises

    raise NotImplementedError("feature disabled")

The error is neutral (no class or text names the mutation); V_dyn tells it apart
by WHERE it was raised: the sites of t, found by structure in the program being
run, so obfuscated copies and replays need no stored line numbers. The one copy of
that rule is the chain tracer's (`verify/chain/tracer.py` `off_raises`), which runs
in the app's Python without vexds: the `else:` of an `if False:` (dead guard) or of
an `if <name> is not None:` (CNP guard), an `except ImportError:`, whose single
statement is that raise, or a def whose whole body is it (a VCNP stub). This module
keeps the statement itself, which V_spec and the VCNP check read.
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
