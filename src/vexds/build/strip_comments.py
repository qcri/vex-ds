"""Strip comments from a synthetic parent app (P12; Jawed, 2026-11-17).

SYNTH sometimes writes comments that state the vulnerability ("pass
attacker-controlled input directly to execute_command"). The mutations rewrite
only the sink and the obfuscators keep comments, so a not_affected mutant or a
twin carried a comment that contradicts its label, and on a parent the comment
hints `affected`. A VEX tool can read it (NAT once quoted one to reach a wrong
label). So the build strips the comments of a synthetic parent once it is
admitted, before it is archived, mutated and obfuscated. SYNTH's retries and the
PoC prompt still see the commented app.

The verifiers do not read comments (V_dyn runs the code, V_stat is CodeQL /
Semgrep, V_spec reads calls and imports from the syntax tree), so the parent's
verdict holds for the stripped source, with two safeguards:

* line numbers are kept: a full-line comment becomes an empty line, a trailing
  comment is removed with the whitespace before it. The verdict's evidence (sink
  sites, V_stat paths, sink-call records) names lines.
* the tree check: `ast.dump` of the stripped source must equal the original's
  (no line/column attributes in the dump), else `CommentStripRefused`; the seed
  is refused rather than store a program no verifier saw.

A shebang on line 1 and a PEP 263 encoding declaration stay (a comment-only
line 1, or line 2 after a blank or comment-only line 1).
Strings and docstrings holding `#` are not comments: the tokenizer tells them
apart. See wiki/concepts/mutations.md, rule 6.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from dataclasses import dataclass

#: PEP 263's encoding declaration.
_CODING = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")


class CommentStripRefused(ValueError):
    """The stripped source is not the same program as the original (tree check),
    or the original cannot be tokenized or parsed."""


@dataclass(frozen=True)
class Stripped:
    source: str
    removed: int        # comments removed (the shebang and encoding line not counted)


def _comment_only(line: str, col: int = 0) -> bool:
    """Whether `line` holds nothing but whitespace before column `col`, then a
    comment or nothing (a blank line)."""
    rest = line[col:].strip()
    return not line[:col].strip() and (not rest or rest.startswith("#"))


def _kept(row: int, col: int, text: str, lines: list[str]) -> bool:
    """A shebang starting line 1, or a PEP 263 encoding declaration: a comment-only
    line 1, or a comment-only line 2 after a blank or comment-only line 1. A
    trailing comment that merely mentions `coding:` is not one."""
    if row == 1 and col == 0 and text.startswith("#!"):
        return True
    if row > 2 or not _comment_only(lines[row - 1], col):
        return False
    if row == 2 and not _comment_only(lines[0]):
        return False
    return bool(_CODING.match(text))


def _ending(line: str) -> str:
    return line[len(line.rstrip("\r\n")):]


def _drop_comments(source: str) -> tuple[str, int]:
    """Remove every comment token, keeping the line count (no tree check)."""
    # Rows as the tokenizer numbers them: split on "\n" only (str.splitlines also
    # splits on form feeds and other separators a Python line may hold).
    lines = io.StringIO(source).readlines()
    try:
        comments = [(t.start[0], t.start[1]) for t in
                    tokenize.generate_tokens(io.StringIO(source).readline)
                    if t.type == tokenize.COMMENT
                    and not _kept(t.start[0], t.start[1], t.string, lines)]
    except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
        raise CommentStripRefused(f"cannot tokenize the app: {exc}") from exc
    for row, col in comments:
        line = lines[row - 1]
        lines[row - 1] = line[:col].rstrip(" \t\f") + _ending(line)
    return "".join(lines), len(comments)


def same_tree(original: str, stripped: str) -> bool:
    """Whether both sources parse to the same syntax tree (line and column numbers
    left out of the comparison) and have the same number of lines."""
    try:
        same = ast.dump(ast.parse(stripped)) == ast.dump(ast.parse(original))
    except (SyntaxError, ValueError):
        return False
    return same and stripped.count("\n") == original.count("\n")


def strip_comments(source: str) -> Stripped:
    """`source` without its comments, line numbers unchanged; raises
    `CommentStripRefused` when the tree check fails."""
    stripped, removed = _drop_comments(source)
    if not same_tree(source, stripped):
        raise CommentStripRefused(
            "stripping the comments changed the program (tree check, P12)")
    return Stripped(stripped, removed)
