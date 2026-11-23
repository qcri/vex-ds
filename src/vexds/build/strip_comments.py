"""Strip comments and docstrings from a synthetic parent app (P12; Jawed, 2026-11-17).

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
Strings holding `#` are not comments: the tokenizer tells them apart.

Docstrings go too (Mohannad's #140 review, 2026-11-19): after the comment strip,
3 of nat-smoke's 22 synthetic parents still named the vulnerability in a
docstring of M ("attacker-controlled, enabling SSRF (CWE-918)"). A docstring is
the first statement of a module, class or function body when it is a string
literal; its lines become empty lines, and `pass` takes its first line when it was
the body's only statement (a module may be left empty), so line numbers stay. A
docstring followed by code on its line (`"doc"; x = 1`) leaves that code on
the docstring's first line. The tree check then compares the stripped tree with
the original's minus its docstrings (`pass` where a body became empty). A
docstring is runtime data (`__doc__`; ply's yacc reads `p_*` docstrings, click
a command's help), which no tree check sees: the build re-verifies a parent that
lost one (`build/run.py`, `reverify_stripped_parent`).
See wiki/concepts/mutations.md, rule 6.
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
    the original cannot be tokenized or parsed, or a docstring cannot be removed
    in place."""


@dataclass(frozen=True)
class Stripped:
    source: str
    removed: int        # comments removed (the shebang and encoding line not counted)
    docstrings: int = 0     # docstrings removed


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


#: The nodes a docstring belongs to (`ast.get_docstring`).
_DOC_OWNERS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


def _docstring(node: ast.AST) -> ast.Expr | None:
    """`node`'s docstring statement: the first statement of a module, class or
    function body when it is a string literal (not an f-string, not bytes)."""
    if not isinstance(node, _DOC_OWNERS) or not node.body:
        return None
    first = node.body[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
            and isinstance(first.value.value, str):
        return first
    return None


def _without_docstrings(tree: ast.AST) -> ast.AST:
    """`tree` with every docstring removed, in place: a class or function body
    left empty gets `pass`, a module may be empty. One pass: a string that becomes
    a body's first statement once the docstring is gone stays (as in the source)."""
    for node in ast.walk(tree):
        if _docstring(node) is not None:
            node.body = node.body[1:] or ([] if isinstance(node, ast.Module) else [ast.Pass()])
    return tree


def _char_col(line: str, byte_col: int) -> int:
    """The character column of `ast`'s UTF-8 byte offset `byte_col` in `line`."""
    return len(line.encode("utf-8")[:byte_col].decode("utf-8"))


def _drop_docstrings(source: str) -> tuple[str, int]:
    """Remove every docstring, keeping the line count (no tree check). A docstring's
    first line keeps what precedes it (its indentation, or a one-line body's
    `def f():`) followed by the code after its `;` if any, else `pass` when it was
    a class or function body's only statement; its other lines become empty."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        raise CommentStripRefused(f"cannot parse the app: {exc}") from exc
    lines = io.StringIO(source).readlines()
    docs = [(doc, len(node.body) == 1 and not isinstance(node, ast.Module))
            for node in ast.walk(tree) if (doc := _docstring(node)) is not None]
    for doc, only in sorted(docs, key=lambda d: d[0].lineno, reverse=True):
        first, last = doc.lineno - 1, doc.end_lineno - 1
        try:
            head = lines[first][:_char_col(lines[first], doc.col_offset)]
            tail = lines[last][_char_col(lines[last], doc.end_col_offset):]
        except (IndexError, UnicodeDecodeError) as exc:
            raise CommentStripRefused(f"line {doc.lineno}: cannot place the docstring") from exc
        tail = tail.rstrip("\r\n").strip(" \t\f")
        if tail and not tail.startswith(";"):
            raise CommentStripRefused(f"line {doc.end_lineno}: code after the docstring")
        if head.strip() and not head.rstrip().endswith(":"):
            raise CommentStripRefused(f"line {doc.lineno}: code before the docstring")
        rest = tail[1:].strip(" \t\f")
        put = rest or ("pass" if only else "")
        for row in range(first, last + 1):
            lines[row] = _ending(lines[row])
        lines[first] = (head + put if put else head.rstrip(" \t\f")) + lines[first]
    return "".join(lines), len(docs)


def same_tree(original: str, stripped: str) -> bool:
    """Whether `stripped` parses to the syntax tree of `original` without its
    docstrings (`pass` where a class or function body was its docstring alone;
    line and column numbers left out of the comparison), with the same number of
    lines."""
    try:
        same = ast.dump(ast.parse(stripped)) == ast.dump(_without_docstrings(ast.parse(original)))
    except (SyntaxError, ValueError):
        return False
    return same and stripped.count("\n") == original.count("\n")


def strip_comments(source: str) -> Stripped:
    """`source` without its comments and docstrings, line numbers unchanged; raises
    `CommentStripRefused` when the tree check fails."""
    no_comments, removed = _drop_comments(source)
    stripped, docstrings = _drop_docstrings(no_comments)
    if not same_tree(source, stripped):
        raise CommentStripRefused(
            "stripping the comments changed the program (tree check, P12)")
    return Stripped(stripped, removed, docstrings)
