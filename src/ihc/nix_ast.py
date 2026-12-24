"""Stdlib-only Nix lexer, recursive-descent AST parser, and semantic query library.

Zero third-party dependencies, zero subprocesses. Provides exact 1-based line/column
spans on every AST node, full Nix expression grammar support, mtime/size-cached file
parsing, error-tolerant parsing for partial/broken files and diff hunks, and high-level
semantic extractors for flakes, NixOS/nix-darwin/home-manager modules, and AST diffs.
"""

from __future__ import annotations

import bisect
import functools
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Literal

# ---------------------------------------------------------------------------
# Spans, errors, and tokens
# ---------------------------------------------------------------------------

NIX_KEYWORDS = frozenset({
    "assert", "else", "if", "in", "inherit", "let", "or", "rec", "then", "with",
})

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_'-]*")
_URI_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9%/?:@&=+$,_.!~*'()-]+")
_SEARCH_PATH_RE = re.compile(r"<[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*>")
_PATH_PREFIX_RE = re.compile(r"[A-Za-z0-9._+-]*/[A-Za-z0-9._+-/]*")
_HPATH_PREFIX_RE = re.compile(r"~/[A-Za-z0-9._+-/]*")
_FLOAT_RE = re.compile(r"(?:[1-9][0-9]*\.[0-9]*|0?\.[0-9]+)(?:[Ee][+-]?[0-9]+)?")
_INT_RE = re.compile(r"[0-9]+")
_REV_QUERY_RE = re.compile(r"[?&]rev=([0-9a-fA-F]{7,40})\b")
_REV_PATH_RE = re.compile(r"/([0-9a-fA-F]{40})(?:[/?#]|$)")


@dataclass(frozen=True, slots=True)
class Span:
    line: int
    col: int
    end_line: int
    end_col: int
    start: int
    end: int

    def merge(self, other: Span) -> Span:
        return Span(
            line=self.line,
            col=self.col,
            end_line=other.end_line,
            end_col=other.end_col,
            start=self.start,
            end=other.end,
        )


class NixSyntaxError(ValueError):
    def __init__(self, message: str, span: Span, filename: str = "<string>") -> None:
        self.message = message
        self.span = span
        self.filename = filename
        super().__init__(f"{filename}:{span.line}:{span.col}: {message}")


@dataclass(frozen=True, slots=True)
class Token:
    kind: str
    value: str
    span: Span
    raw: str = ""


class _LineIndex:
    """Fast O(log N) character offset -> 1-based (line, col) mapper."""

    __slots__ = ("_starts",)

    def __init__(self, text: str) -> None:
        starts = [0]
        idx = text.find("\n")
        while idx != -1:
            starts.append(idx + 1)
            idx = text.find("\n", idx + 1)
        self._starts = starts

    def pos(self, offset: int) -> tuple[int, int]:
        line_idx = bisect.bisect_right(self._starts, offset) - 1
        return line_idx + 1, (offset - self._starts[line_idx]) + 1

    def span(self, start: int, end: int) -> Span:
        l1, c1 = self.pos(start)
        l2, c2 = self.pos(end)
        return Span(l1, c1, l2, c2, start, end)


# ---------------------------------------------------------------------------
# AST Node definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Ident:
    name: str
    span: Span


@dataclass(frozen=True, slots=True)
class IntLit:
    value: int
    span: Span


@dataclass(frozen=True, slots=True)
class FloatLit:
    value: float
    span: Span


@dataclass(frozen=True, slots=True)
class StringLit:
    parts: tuple[str | Expr, ...]
    span: Span
    indented: bool = False
    raw_parts: tuple[tuple[str, Span] | Expr, ...] = ()


@dataclass(frozen=True, slots=True)
class PathLit:
    raw: str
    kind: Literal["relative", "absolute", "home", "search"]
    span: Span


@dataclass(frozen=True, slots=True)
class PathExpr:
    parts: tuple[str | Expr, ...]
    kind: Literal["relative", "absolute", "home"]
    span: Span


@dataclass(frozen=True, slots=True)
class UriLit:
    value: str
    span: Span


@dataclass(frozen=True, slots=True)
class ListExpr:
    items: tuple[Expr, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class AttrSeg:
    name: str | None
    expr: Expr | None
    quoted: bool
    span: Span


@dataclass(frozen=True, slots=True)
class AttrPath:
    segments: tuple[AttrSeg, ...]
    span: Span

    def static_names(self) -> tuple[str, ...] | None:
        out: list[str] = []
        for seg in self.segments:
            if seg.name is not None:
                out.append(seg.name)
            elif seg.expr is not None:
                s = as_str(seg.expr)
                if s is None:
                    return None
                out.append(s)
            else:
                return None
        return tuple(out)

    def dotted(self) -> str | None:
        names = self.static_names()
        return ".".join(names) if names is not None else None


@dataclass(frozen=True, slots=True)
class Binding:
    path: AttrPath
    value: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class Inherit:
    source: Expr | None
    attrs: tuple[AttrSeg, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class AttrSet:
    recursive: bool
    bindings: tuple[Binding, ...]
    inherits: tuple[Inherit, ...]
    span: Span


@dataclass(frozen=True, slots=True)
class LetExpr:
    bindings: tuple[Binding, ...]
    inherits: tuple[Inherit, ...]
    body: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class WithExpr:
    env: Expr
    body: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class AssertExpr:
    cond: Expr
    body: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class IfExpr:
    cond: Expr
    then_branch: Expr
    else_branch: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class Formal:
    name: str
    default: Expr | None
    span: Span


@dataclass(frozen=True, slots=True)
class LambdaParam:
    name: str | None
    formals: tuple[Formal, ...]
    ellipsis: bool
    at_name: str | None
    span: Span


@dataclass(frozen=True, slots=True)
class Lambda:
    param: LambdaParam
    body: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class Apply:
    func: Expr
    arg: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class Select:
    target: Expr
    path: AttrPath
    default: Expr | None
    span: Span


@dataclass(frozen=True, slots=True)
class HasAttr:
    target: Expr
    path: AttrPath
    span: Span


@dataclass(frozen=True, slots=True)
class UnaryOp:
    op: str
    operand: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class BinaryOp:
    op: str
    left: Expr
    right: Expr
    span: Span


@dataclass(frozen=True, slots=True)
class ErrorExpr:
    text: str
    span: Span


Expr = (
    Ident
    | IntLit
    | FloatLit
    | StringLit
    | PathLit
    | PathExpr
    | UriLit
    | ListExpr
    | AttrSet
    | LetExpr
    | WithExpr
    | AssertExpr
    | IfExpr
    | Lambda
    | Apply
    | Select
    | HasAttr
    | UnaryOp
    | BinaryOp
    | ErrorExpr
)


# ---------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------

_TWO_CHAR_OPS = {
    "//": "UPDATE",
    "++": "CONCAT",
    "->": "IMPL",
    "&&": "AND",
    "||": "OR_OP",
    "==": "EQ",
    "!=": "NEQ",
    "<=": "LEQ",
    ">=": "GEQ",
    "${": "DOLLAR_BRACE",
}

_ONE_CHAR_OPS = {
    "{": "LBRACE",
    "}": "RBRACE",
    "[": "LBRACKET",
    "]": "RBRACKET",
    "(": "LPAREN",
    ")": "RPAREN",
    ";": "SEMI",
    ":": "COLON",
    ",": "COMMA",
    ".": "DOT",
    "=": "ASSIGN",
    "@": "AT",
    "?": "QUESTION",
    "!": "NOT",
    "+": "PLUS",
    "-": "MINUS",
    "*": "MUL",
    "/": "DIV",
    "<": "LT",
    ">": "GT",
}

_PATH_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-/")
_PATH_SEG_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-")


def _match_path_span(text: str, start: int) -> tuple[int, bool] | None:
    """Match a Nix path token starting at `start`.

    Returns (end_index, ends_at_interpolation) or None.
    Carefully excludes:
    - `/*` block comments
    - `//` attrset update operator (e.g. `a//b` or `//`)
    - `/` division operator (`a / b`)
    """
    n = len(text)
    if start >= n:
        return None
    if text[start] == "~":
        if start + 1 >= n or text[start + 1] != "/":
            return None
        i = start + 2
        if i < n and text[i] == "/" :
            return None
        while i < n and text[i] in _PATH_CHARS:
            if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                break
            i += 1
        ends_interp = i + 1 < n and text[i : i + 2] == "${"
        if i == start + 2 and not ends_interp:
            return None
        return i, ends_interp

    # Walk leading segment chars before first `/`
    i = start
    while i < n and text[i] in _PATH_SEG_CHARS:
        i += 1
    if i >= n or text[i] != "/":
        return None
    # Immediately after first `/`: must NOT be `*` (block comment) or `/` (update op `a//b`)
    if i + 1 >= n:
        return None
    nxt = text[i + 1]
    if nxt == "*" or nxt == "/":
        return None
    # Must have either a valid path char OR `${` right after `/`
    if nxt not in _PATH_SEG_CHARS and not (nxt == "$" and i + 2 < n and text[i + 2] == "{"):
        return None

    # Consume rest of path literal up to non-path char or `${` or `/*`
    i += 1
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            break
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            return i, True
        if ch in _PATH_CHARS:
            i += 1
        else:
            break
    # Strip trailing `/` only if not followed by `${` (a path cannot end in bare `/`, except before `${`)
    if i > start and text[i - 1] == "/":
        # e.g. `./foo/ ` -> backtrack `/` if nothing after
        return None
    return i, False


def tokenize(text: str, *, filename: str = "<string>", keep_comments: bool = False) -> list[Token]:
    """Tokenize Nix source code with full support for comments, strings, indented strings,
    brace-balanced `${...}` antiquotations, paths, search paths, URIs, and operators."""
    idx = _LineIndex(text)
    tokens: list[Token] = []
    n = len(text)
    i = 0
    # Mode stack entries:
    #   ("normal",)
    #   ("interp", brace_depth)
    #   ("str",)
    #   ("indstr",)
    #   ("path",)
    modes: list[list] = [["normal"]]

    while i < n:
        mode = modes[-1][0]

        if mode == "str":
            if text[i] == '"':
                tokens.append(Token("STR_END", '"', idx.span(i, i + 1)))
                i += 1
                modes.pop()
                continue
            if text[i : i + 2] == "${":
                tokens.append(Token("INTERP_START", "${", idx.span(i, i + 2)))
                i += 2
                modes.append(["interp", 0])
                continue
            part_start = i
            buf: list[str] = []
            while i < n:
                ch = text[i]
                if ch == '"':
                    break
                if ch == "$" and i + 1 < n and text[i + 1] == "{":
                    break
                if ch == "\\":
                    if i + 1 >= n:
                        raise NixSyntaxError("unterminated string escape", idx.span(i, i + 1), filename)
                    esc = text[i + 1]
                    buf.append({"n": "\n", "r": "\r", "t": "\t"}.get(esc, esc))
                    i += 2
                else:
                    buf.append(ch)
                    i += 1
            tokens.append(Token("STR_PART", "".join(buf), idx.span(part_start, i), text[part_start:i]))
            continue

        if mode == "indstr":
            if text[i : i + 2] == "''":
                nxt = text[i + 2] if i + 2 < n else ""
                if nxt not in ("'", "$", "\\"):
                    tokens.append(Token("INDSTR_END", "''", idx.span(i, i + 2)))
                    i += 2
                    modes.pop()
                    continue
            if text[i : i + 2] == "${":
                tokens.append(Token("INTERP_START", "${", idx.span(i, i + 2)))
                i += 2
                modes.append(["interp", 0])
                continue
            part_start = i
            buf = []
            while i < n:
                if text[i : i + 2] == "${":
                    break
                if text[i : i + 2] == "''":
                    nxt = text[i + 2] if i + 2 < n else ""
                    if nxt == "'":
                        buf.append("''")
                        i += 3
                        continue
                    if nxt == "$":
                        buf.append("$")
                        i += 3
                        continue
                    if nxt == "\\":
                        if i + 3 >= n:
                            raise NixSyntaxError("unterminated indented string escape", idx.span(i, n), filename)
                        esc = text[i + 3]
                        buf.append({"n": "\n", "r": "\r", "t": "\t"}.get(esc, esc))
                        i += 4
                        continue
                    break
                buf.append(text[i])
                i += 1
            tokens.append(Token("STR_PART", "".join(buf), idx.span(part_start, i), text[part_start:i]))
            continue

        if mode == "path":
            if text[i : i + 2] == "${":
                tokens.append(Token("INTERP_START", "${", idx.span(i, i + 2)))
                i += 2
                modes.append(["interp", 0])
                continue
            part_start = i
            while i < n and text[i] in _PATH_CHARS:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    break
                if text[i] == "$" and i + 1 < n and text[i + 1] == "{":
                    break
                i += 1
            if i > part_start:
                tokens.append(Token("PATH_PART", text[part_start:i], idx.span(part_start, i)))
            if i + 1 < n and text[i : i + 2] == "${":
                continue
            tokens.append(Token("PATH_END", "", idx.span(i, i)))
            modes.pop()
            continue

        # Normal or interpolation expression mode
        ch = text[i]

        # Whitespace
        if ch in " \t\r\n":
            i += 1
            continue

        # Line comment `# ...`
        if ch == "#":
            cstart = i
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            if keep_comments:
                tokens.append(Token("COMMENT", text[cstart:i], idx.span(cstart, i)))
            continue

        # Block comment `/* ... */`
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            cstart = i
            end_c = text.find("*/", i + 2)
            if end_c == -1:
                raise NixSyntaxError("unterminated block comment", idx.span(cstart, n), filename)
            i = end_c + 2
            if keep_comments:
                tokens.append(Token("COMMENT", text[cstart:i], idx.span(cstart, i)))
            continue

        # Indented string `''...''`
        if ch == "'" and i + 1 < n and text[i + 1] == "'":
            tokens.append(Token("INDSTR_START", "''", idx.span(i, i + 2)))
            i += 2
            modes.append(["indstr"])
            continue

        # Regular string `"..."`
        if ch == '"':
            tokens.append(Token("STR_START", '"', idx.span(i, i + 1)))
            i += 1
            modes.append(["str"])
            continue

        # Ellipsis `...`
        if text[i : i + 3] == "...":
            tokens.append(Token("ELLIPSIS", "...", idx.span(i, i + 3)))
            i += 3
            continue

        # Search path `<nixpkgs>` / `<home-manager/nixos>`
        if ch == "<":
            ms = _SEARCH_PATH_RE.match(text, i)
            if ms:
                tokens.append(Token("SEARCH_PATH", ms.group(0), idx.span(i, ms.end())))
                i = ms.end()
                continue

        # Unquoted URI (`https://...`, `github:...`, etc.)
        # Only when followed by valid URI body and NOT `x: y` lambda!
        # In Nix, URI chars after `:` cannot start with whitespace; also exclude `a:b` when `:`
        # might be a lambda? Wait: in Nix `a:b` IS lexed as a URI! Only `a: b` is a lambda!
        # Let's match Nix's real lexer: scheme `[a-zA-Z][a-zA-Z0-9+.-]*:` + URI chars.
        if ch.isalpha():
            mu = _URI_RE.match(text, i)
            if mu:
                # Guard: in Nix `{ a:b }` is rare, while `x:x` IS a URI in Nix unless space after `:`
                # Wait: `let f = x:x; in f 1` actually parses as URI in Nix! However, in real configs
                # people occasionally write `p:p.foo` or `{}:{}`, wait: `{}` doesn't start with alpha.
                # For `a:b` with a single-letter scheme like `p:true` vs `https://...` or `http:...`
                # or `mailto:...` or `ftp:...`: real Nix URIs must match _URI_RE AND not be a single
                # identifier lambda unless scheme has `://` or known URI punctuation or len>=2 with `/`.
                raw_u = mu.group(0)
                colon = raw_u.index(":")
                after_colon = raw_u[colon + 1 :]
                if "://" in raw_u or (
                    colon >= 2
                    and not after_colon.startswith(" ")
                    and any(c in after_colon for c in "/?@#")
                ):
                    tokens.append(Token("URI", raw_u, idx.span(i, mu.end())))
                    i = mu.end()
                    continue

        # Home path `~/...` or file path `./...`, `../...`, `/...`, `a/b`
        if ch == "~" or ch in _PATH_SEG_CHARS or ch == "/":
            pm = _match_path_span(text, i)
            if pm is not None:
                pend, ends_interp = pm
                raw_p = text[i:pend]
                kind_tok = "HPATH" if raw_p.startswith("~/") else "PATH"
                if ends_interp:
                    tokens.append(Token(kind_tok + "_START", raw_p, idx.span(i, pend)))
                    i = pend
                    modes.append(["path"])
                    continue
                tokens.append(Token(kind_tok, raw_p, idx.span(i, pend)))
                i = pend
                continue

        # Numbers (float before int; avoid matching `.5` after `.` or `..` when preceded by expr?
        # In Nix `.5` is always a float unless preceded by attr target without space: `a.5` is invalid anyway)
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            mf = _FLOAT_RE.match(text, i)
            if mf:
                tokens.append(Token("FLOAT", mf.group(0), idx.span(i, mf.end())))
                i = mf.end()
                continue
            mi = _INT_RE.match(text, i)
            if mi:
                tokens.append(Token("INT", mi.group(0), idx.span(i, mi.end())))
                i = mi.end()
                continue

        # Identifiers and keywords
        if ch.isalpha() or ch == "_":
            m = _IDENT_RE.match(text, i)
            if m:
                word = m.group(0)
                tkind = word.upper() if word in NIX_KEYWORDS else "IDENT"
                tokens.append(Token(tkind, word, idx.span(i, m.end())))
                i = m.end()
                continue

        # Interpolation brace tracking
        if mode == "interp":
            if ch == "{":
                modes[-1][1] += 1
                tokens.append(Token("LBRACE", "{", idx.span(i, i + 1)))
                i += 1
                continue
            if ch == "}":
                if modes[-1][1] == 0:
                    tokens.append(Token("INTERP_END", "}", idx.span(i, i + 1)))
                    i += 1
                    modes.pop()
                    continue
                modes[-1][1] -= 1
                tokens.append(Token("RBRACE", "}", idx.span(i, i + 1)))
                i += 1
                continue

        # Two-char operators
        two = text[i : i + 2]
        if two in _TWO_CHAR_OPS:
            if two == "${" and mode == "interp":
                modes[-1][1] += 1
            tokens.append(Token(_TWO_CHAR_OPS[two], two, idx.span(i, i + 2)))
            i += 2
            continue

        # One-char operators
        if ch in _ONE_CHAR_OPS:
            tokens.append(Token(_ONE_CHAR_OPS[ch], ch, idx.span(i, i + 1)))
            i += 1
            continue

        raise NixSyntaxError(f"unexpected character {ch!r}", idx.span(i, i + 1), filename)

    if len(modes) > 1:
        top = modes[-1][0]
        raise NixSyntaxError(f"unterminated {top}", idx.span(n, n), filename)

    tokens.append(Token("EOF", "", idx.span(n, n)))
    return tokens


# ---------------------------------------------------------------------------
# String dedent & line mapping helpers
# ---------------------------------------------------------------------------


def _dedent_indented_parts(parts: list[str | Expr]) -> tuple[str | Expr, ...]:
    """Apply Nix indented string (`''...''`) common-indentation stripping to static parts."""
    if not parts:
        return ()
    # Work on a mutable copy of parts; strip leading whitespace-only first line
    out: list[str | Expr] = list(parts)
    if isinstance(out[0], str):
        first = out[0]
        nl = first.find("\n")
        if nl != -1 and first[:nl].strip(" \t") == "":
            out[0] = first[nl + 1 :]

    # Compute minimum indentation across all non-empty lines.
    # For static strings this is exact; for interpolated strings compute across line starts.
    at_line_start = True
    min_indent: int | None = None
    cur_line_spaces = 0
    line_has_content = False

    def _finish_line() -> None:
        nonlocal min_indent, cur_line_spaces, line_has_content, at_line_start
        if line_has_content:
            if min_indent is None or cur_line_spaces < min_indent:
                min_indent = cur_line_spaces
        cur_line_spaces = 0
        line_has_content = False
        at_line_start = True

    for p in out:
        if isinstance(p, str):
            for ch in p:
                if ch == "\n":
                    _finish_line()
                elif at_line_start and ch == " ":
                    cur_line_spaces += 1
                else:
                    at_line_start = False
                    line_has_content = True
        else:
            at_line_start = False
            line_has_content = True
    if line_has_content:
        if min_indent is None or cur_line_spaces < min_indent:
            min_indent = cur_line_spaces

    if not min_indent:
        return tuple(p for p in out if not (isinstance(p, str) and p == ""))

    # Strip `min_indent` leading spaces from each line start
    stripped: list[str | Expr] = []
    at_start = True
    rem = min_indent
    for p in out:
        if isinstance(p, str):
            buf: list[str] = []
            for ch in p:
                if at_start and rem > 0 and ch == " ":
                    rem -= 1
                    continue
                if ch == "\n":
                    buf.append(ch)
                    at_start = True
                    rem = min_indent
                else:
                    at_start = False
                    rem = 0
                    buf.append(ch)
            s = "".join(buf)
            if s:
                stripped.append(s)
        else:
            at_start = False
            rem = 0
            stripped.append(p)
    return tuple(stripped)


def _decode_raw_lines(raw: str, start_line: int, indented: bool) -> list[tuple[int, str]]:
    """Decode a raw string chunk into `(physical_1based_line, logical_line_text)` pairs.

    Only real physical newlines in `raw` increment `cur_line`; escaped newlines
    (`\\n` or `''\\n`) split the logical line while keeping its physical source line.
    """
    out: list[tuple[int, str]] = []
    cur_line = start_line
    buf: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        if indented and raw[i : i + 2] == "''":
            nxt = raw[i + 2] if i + 2 < n else ""
            if nxt == "'":
                buf.append("''")
                i += 3
                continue
            if nxt == "$":
                buf.append("$")
                i += 3
                continue
            if nxt == "\\" and i + 3 < n:
                esc = raw[i + 3]
                if esc == "n":
                    out.append((cur_line, "".join(buf)))
                    buf = []
                else:
                    buf.append({"r": "\r", "t": "\t"}.get(esc, esc))
                i += 4
                continue
        if not indented and raw[i] == "\\" and i + 1 < n:
            esc = raw[i + 1]
            if esc == "n":
                out.append((cur_line, "".join(buf)))
                buf = []
            else:
                buf.append({"r": "\r", "t": "\t"}.get(esc, esc))
            i += 2
            continue
        ch = raw[i]
        if ch == "\n":
            out.append((cur_line, "".join(buf)))
            buf = []
            cur_line += 1
        else:
            buf.append(ch)
        i += 1
    out.append((cur_line, "".join(buf)))
    return out


def string_lines(node: StringLit) -> list[tuple[int, str]]:
    """Return `[(physical 1-based file line, logical line_text), ...]` for a StringLit.

    Preserves exact physical source line numbers even after escaped `\\n` or `''\\n`.
    """
    out: list[tuple[int, str]] = []
    if node.raw_parts:
        for item in node.raw_parts:
            if isinstance(item, tuple):
                raw_chunk, sp = item
                for ln, txt in _decode_raw_lines(raw_chunk, sp.line, node.indented):
                    out.append((ln, txt))
            else:
                out.append((item.span.line, "${...}"))
        # Merge fragments that share the same physical line ONLY if no logical newline split them;
        # specifically, keep logical lines separate when split by escaped `\n`, merge only across `${...}` on same line.
        merged: list[tuple[int, str]] = []
        for idx_i, (ln, txt) in enumerate(out):
            prev_is_interp = idx_i > 0 and out[idx_i - 1][1] == "${...}"
            cur_is_interp = txt == "${...}"
            if merged and merged[-1][0] == ln and (prev_is_interp or cur_is_interp):
                merged[-1] = (ln, merged[-1][1] + txt)
            else:
                merged.append((ln, txt))
        return merged

    s = as_str(node)
    if s is None:
        return []
    base = node.span.line + (1 if node.indented else 0)
    return [(base + off, ln) for off, ln in enumerate(s.splitlines())]


# ---------------------------------------------------------------------------
# Recursive-Descent Parser
# ---------------------------------------------------------------------------

_SIMPLE_START_KINDS = frozenset({
    "IDENT",
    "INT",
    "FLOAT",
    "STR_START",
    "INDSTR_START",
    "PATH",
    "PATH_START",
    "HPATH",
    "HPATH_START",
    "SEARCH_PATH",
    "URI",
    "LPAREN",
    "LBRACKET",
    "LBRACE",
    "REC",
})

_ATTR_NAME_KINDS = frozenset({
    "IDENT",
    "OR",
    "STR_START",
    "DOLLAR_BRACE",
})


class _Parser:
    __slots__ = ("tokens", "pos", "filename", "tolerant", "errors")

    def __init__(self, tokens: list[Token], filename: str = "<string>", tolerant: bool = False) -> None:
        self.tokens = tokens
        self.pos = 0
        self.filename = filename
        self.tolerant = tolerant
        self.errors: list[NixSyntaxError] = []

    def peek(self, offset: int = 0) -> Token:
        idx = self.pos + offset
        if idx >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[idx]

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def expect(self, kind: str, msg: str | None = None) -> Token:
        tok = self.peek()
        if tok.kind == kind:
            return self.advance()
        err = NixSyntaxError(msg or f"expected {kind}, got {tok.kind} ({tok.value!r})", tok.span, self.filename)
        if not self.tolerant:
            raise err
        self.errors.append(err)
        return tok

    def _error(self, msg: str, tok: Token | None = None) -> NixSyntaxError:
        t = tok or self.peek()
        err = NixSyntaxError(msg, t.span, self.filename)
        if not self.tolerant:
            raise err
        self.errors.append(err)
        return err

    def parse_root(self) -> Expr:
        expr = self.parse_expr()
        if self.peek().kind != "EOF":
            self._error(f"unexpected token {self.peek().value!r}")
        return expr

    # ---- Top-level expression (lambdas, assert, with, let, if, operators) ----

    def parse_expr(self) -> Expr:
        tok = self.peek()

        # Lambda check
        if self._is_lambda_start():
            return self.parse_lambda()

        if tok.kind == "ASSERT":
            start = self.advance()
            cond = self.parse_expr()
            self.expect("SEMI", "expected ';' after assert condition")
            body = self.parse_expr()
            return AssertExpr(cond, body, start.span.merge(body.span))

        if tok.kind == "WITH":
            start = self.advance()
            env = self.parse_expr()
            self.expect("SEMI", "expected ';' after with expression")
            body = self.parse_expr()
            return WithExpr(env, body, start.span.merge(body.span))

        if tok.kind == "LET":
            if self.peek(1).kind == "LBRACE":
                # Legacy `let { body = ...; }`
                start = self.advance()
                aset = self.parse_attrset(recursive=True)
                return AttrSet(True, aset.bindings, aset.inherits, start.span.merge(aset.span))
            return self.parse_let()

        if tok.kind == "IF":
            start = self.advance()
            cond = self.parse_expr()
            self.expect("THEN", "expected 'then'")
            then_b = self.parse_expr()
            self.expect("ELSE", "expected 'else'")
            else_b = self.parse_expr()
            return IfExpr(cond, then_b, else_b, start.span.merge(else_b.span))

        return self.parse_impl()

    def _is_lambda_start(self) -> bool:
        t0 = self.peek(0)
        if t0.kind == "IDENT":
            t1 = self.peek(1)
            if t1.kind == "COLON":
                return True
            if t1.kind == "AT" and self.peek(2).kind == "LBRACE":
                return True
            return False
        if t0.kind == "LBRACE":
            return self._scan_formals_end() is not None
        return False

    def _scan_formals_end(self) -> int | None:
        """If tokens starting at self.pos form `{ formals }:` or `{ formals }@id:`,
        return the token index of `}` else None."""
        j = self.pos + 1
        n = len(self.tokens)
        if j >= n:
            return None
        # Empty `{ }:` or `{ }@x:`
        if self.tokens[j].kind == "RBRACE":
            after = self.tokens[j + 1].kind if j + 1 < n else "EOF"
            if after == "COLON" or (after == "AT" and j + 3 < n and self.tokens[j + 2].kind == "IDENT" and self.tokens[j + 3].kind == "COLON"):
                return j
            return None

        # Non-empty formals: comma-separated `IDENT (? expr)?` or `...`
        while j < n:
            tk = self.tokens[j].kind
            if tk == "ELLIPSIS":
                j += 1
                if j < n and self.tokens[j].kind == "COMMA":
                    j += 1
                if j < n and self.tokens[j].kind == "RBRACE":
                    break
                return None
            if tk == "IDENT":
                j += 1
                if j >= n:
                    return None
                nxt = self.tokens[j].kind
                if nxt == "ASSIGN" or nxt == "SEMI" or nxt == "DOT":
                    # Clearly an attrset binding `{ a = 1; }`!
                    return None
                if nxt == "QUESTION":
                    # Skip balanced default expression until top-level `,` or `}`
                    j += 1
                    depth = 0
                    while j < n:
                        dk = self.tokens[j].kind
                        if dk in ("LBRACE", "LPAREN", "LBRACKET", "INTERP_START", "STR_START", "INDSTR_START", "PATH_START", "HPATH_START"):
                            depth += 1
                        elif dk in ("RBRACE", "RPAREN", "RBRACKET", "INTERP_END", "STR_END", "INDSTR_END", "PATH_END"):
                            if depth == 0 and dk == "RBRACE":
                                break
                            depth = max(0, depth - 1)
                        elif dk == "COMMA" and depth == 0:
                            break
                        elif dk == "SEMI" and depth == 0:
                            return None
                        elif dk == "EOF":
                            return None
                        j += 1
                if j >= n:
                    return None
                if self.tokens[j].kind == "COMMA":
                    j += 1
                    if j < n and self.tokens[j].kind == "RBRACE":
                        break
                    continue
                if self.tokens[j].kind == "RBRACE":
                    break
                return None
            return None

        if j < n and self.tokens[j].kind == "RBRACE":
            after = self.tokens[j + 1].kind if j + 1 < n else "EOF"
            if after == "COLON":
                return j
            if after == "AT" and j + 3 < n and self.tokens[j + 2].kind == "IDENT" and self.tokens[j + 3].kind == "COLON":
                return j
        return None

    def parse_lambda(self) -> Lambda:
        start = self.peek()
        if start.kind == "IDENT":
            ident = self.advance()
            if self.peek().kind == "COLON":
                colon = self.advance()
                param = LambdaParam(ident.value, (), False, None, ident.span.merge(colon.span))
                body = self.parse_expr()
                return Lambda(param, body, ident.span.merge(body.span))
            # `args@{ ... }:`
            self.expect("AT")
            formals, ellipsis, rbrace = self._parse_formals()
            colon = self.expect("COLON")
            param = LambdaParam(None, formals, ellipsis, ident.value, ident.span.merge(colon.span))
            body = self.parse_expr()
            return Lambda(param, body, ident.span.merge(body.span))

        # `{ ... }:` or `{ ... }@args:`
        formals, ellipsis, rbrace = self._parse_formals()
        at_name: str | None = None
        if self.peek().kind == "AT":
            self.advance()
            at_tok = self.expect("IDENT", "expected identifier after '@'")
            at_name = at_tok.value
        colon = self.expect("COLON", "expected ':' after lambda formals")
        param = LambdaParam(None, formals, ellipsis, at_name, start.span.merge(colon.span))
        body = self.parse_expr()
        return Lambda(param, body, start.span.merge(body.span))

    def _parse_formals(self) -> tuple[tuple[Formal, ...], bool, Token]:
        self.expect("LBRACE")
        formals: list[Formal] = []
        ellipsis = False
        while self.peek().kind not in ("RBRACE", "EOF"):
            if self.peek().kind == "ELLIPSIS":
                self.advance()
                ellipsis = True
                if self.peek().kind == "COMMA":
                    self.advance()
                break
            name_tok = self.expect("IDENT", "expected parameter name")
            default: Expr | None = None
            end_sp = name_tok.span
            if self.peek().kind == "QUESTION":
                self.advance()
                default = self.parse_expr()
                end_sp = default.span
            formals.append(Formal(name_tok.value, default, name_tok.span.merge(end_sp)))
            if self.peek().kind == "COMMA":
                self.advance()
            else:
                break
        rbrace = self.expect("RBRACE", "expected '}' closing formals")
        return tuple(formals), ellipsis, rbrace

    def parse_let(self) -> LetExpr:
        start = self.advance()  # LET
        bindings, inherits = self._parse_bindings_until("IN")
        self.expect("IN", "expected 'in' after let bindings")
        body = self.parse_expr()
        return LetExpr(tuple(bindings), tuple(inherits), body, start.span.merge(body.span))

    # ---- Operator precedence chain ----

    def parse_impl(self) -> Expr:
        left = self.parse_or()
        if self.peek().kind == "IMPL":
            self.advance()
            right = self.parse_impl()  # right-associative
            return BinaryOp("->", left, right, left.span.merge(right.span))
        return left

    def parse_or(self) -> Expr:
        left = self.parse_and()
        while self.peek().kind == "OR_OP":
            self.advance()
            right = self.parse_and()
            left = BinaryOp("||", left, right, left.span.merge(right.span))
        return left

    def parse_and(self) -> Expr:
        left = self.parse_eq()
        while self.peek().kind == "AND":
            self.advance()
            right = self.parse_eq()
            left = BinaryOp("&&", left, right, left.span.merge(right.span))
        return left

    def parse_eq(self) -> Expr:
        left = self.parse_cmp()
        while self.peek().kind in ("EQ", "NEQ"):
            op = self.advance().value
            right = self.parse_cmp()
            left = BinaryOp(op, left, right, left.span.merge(right.span))
        return left

    def parse_cmp(self) -> Expr:
        left = self.parse_update()
        while self.peek().kind in ("LT", "LEQ", "GT", "GEQ"):
            op = self.advance().value
            right = self.parse_update()
            left = BinaryOp(op, left, right, left.span.merge(right.span))
        return left

    def parse_update(self) -> Expr:
        left = self.parse_not()
        if self.peek().kind == "UPDATE":
            self.advance()
            right = self.parse_update()  # right-associative
            return BinaryOp("//", left, right, left.span.merge(right.span))
        return left

    def parse_not(self) -> Expr:
        if self.peek().kind == "NOT":
            op = self.advance()
            operand = self.parse_not()
            return UnaryOp("!", operand, op.span.merge(operand.span))
        return self.parse_add()

    def parse_add(self) -> Expr:
        left = self.parse_mul()
        while self.peek().kind in ("PLUS", "MINUS"):
            op = self.advance().value
            right = self.parse_mul()
            left = BinaryOp(op, left, right, left.span.merge(right.span))
        return left

    def parse_mul(self) -> Expr:
        left = self.parse_concat()
        while self.peek().kind in ("MUL", "DIV"):
            op = self.advance().value
            right = self.parse_concat()
            left = BinaryOp(op, left, right, left.span.merge(right.span))
        return left

    def parse_concat(self) -> Expr:
        left = self.parse_has_attr()
        if self.peek().kind == "CONCAT":
            self.advance()
            right = self.parse_concat()  # right-associative
            return BinaryOp("++", left, right, left.span.merge(right.span))
        return left

    def parse_has_attr(self) -> Expr:
        left = self.parse_negate()
        while self.peek().kind == "QUESTION":
            self.advance()
            ap = self.parse_attrpath()
            left = HasAttr(left, ap, left.span.merge(ap.span))
        return left

    def parse_negate(self) -> Expr:
        if self.peek().kind == "MINUS":
            op = self.advance()
            operand = self.parse_negate()
            return UnaryOp("-", operand, op.span.merge(operand.span))
        return self.parse_app()

    def _can_start_select(self) -> bool:
        tk = self.peek().kind
        if tk in _SIMPLE_START_KINDS:
            return True
        if tk == "LET" and self.peek(1).kind == "LBRACE":
            return True
        if tk == "OR":
            # In Nix, `f or` passes `or` as an argument in some expressions
            return True
        return False

    def parse_app(self) -> Expr:
        fn = self.parse_select()
        if isinstance(fn, ErrorExpr):
            return fn
        while self._can_start_select():
            arg = self.parse_select()
            fn = Apply(fn, arg, fn.span.merge(arg.span))
        return fn

    def parse_select(self) -> Expr:
        expr = self.parse_simple()
        if self.peek().kind == "DOT":
            self.advance()
            ap = self.parse_attrpath()
            default: Expr | None = None
            end_sp = ap.span
            if self.peek().kind == "OR":
                self.advance()
                default = self.parse_select()
                end_sp = default.span
            return Select(expr, ap, default, expr.span.merge(end_sp))
        return expr

    def parse_simple(self) -> Expr:
        tok = self.peek()
        tk = tok.kind

        if tk in ("IDENT", "OR"):
            self.advance()
            return Ident(tok.value, tok.span)

        if tk == "INT":
            self.advance()
            return IntLit(int(tok.value), tok.span)

        if tk == "FLOAT":
            self.advance()
            return FloatLit(float(tok.value), tok.span)

        if tk == "STR_START":
            return self._parse_string(indented=False)

        if tk == "INDSTR_START":
            return self._parse_string(indented=True)

        if tk == "PATH":
            self.advance()
            pkind: Literal["relative", "absolute", "home", "search"] = (
                "absolute" if tok.value.startswith("/") else "relative"
            )
            return PathLit(tok.value, pkind, tok.span)

        if tk == "HPATH":
            self.advance()
            return PathLit(tok.value, "home", tok.span)

        if tk == "SEARCH_PATH":
            self.advance()
            return PathLit(tok.value, "search", tok.span)

        if tk in ("PATH_START", "HPATH_START"):
            return self._parse_interp_path()

        if tk == "URI":
            self.advance()
            return UriLit(tok.value, tok.span)

        if tk == "LPAREN":
            self.advance()
            inner = self.parse_expr()
            self.expect("RPAREN", "expected ')'")
            return inner

        if tk == "LBRACKET":
            start = self.advance()
            items: list[Expr] = []
            while self.peek().kind not in ("RBRACKET", "EOF"):
                if not self._can_start_select():
                    self._error(f"unexpected token {self.peek().value!r} in list")
                    if self.tolerant:
                        self.advance()
                        continue
                    break
                items.append(self.parse_select())
            end = self.expect("RBRACKET", "expected ']'")
            return ListExpr(tuple(items), start.span.merge(end.span))

        if tk == "REC":
            start = self.advance()
            aset = self.parse_attrset(recursive=True)
            return AttrSet(True, aset.bindings, aset.inherits, start.span.merge(aset.span))

        if tk == "LET" and self.peek(1).kind == "LBRACE":
            start = self.advance()
            aset = self.parse_attrset(recursive=True)
            return AttrSet(True, aset.bindings, aset.inherits, start.span.merge(aset.span))

        if tk == "LBRACE":
            return self.parse_attrset(recursive=False)

        self._error(f"unexpected token {tok.kind} ({tok.value!r})")
        if self.tolerant and tok.kind in ("SEMI", "RBRACE", "RPAREN", "RBRACKET", "IN", "COMMA", "EOF"):
            return ErrorExpr("", tok.span)
        bad = self.advance()
        return ErrorExpr(bad.value, bad.span)

    def _parse_string(self, *, indented: bool) -> StringLit:
        start = self.advance()
        end_kind = "INDSTR_END" if indented else "STR_END"
        parts: list[str | Expr] = []
        raw_parts: list[tuple[str, Span] | Expr] = []
        while self.peek().kind not in (end_kind, "EOF"):
            tk = self.peek().kind
            if tk == "STR_PART":
                t = self.advance()
                parts.append(t.value)
                raw_parts.append((t.raw if t.raw != "" or t.value == "" else t.value, t.span))
            elif tk == "INTERP_START":
                self.advance()
                expr = self.parse_expr()
                self.expect("INTERP_END", "expected '}' closing string interpolation")
                parts.append(expr)
                raw_parts.append(expr)
            else:
                self._error(f"unexpected token {tk} in string")
                break
        end = self.expect(end_kind, "unterminated string")
        final_parts = _dedent_indented_parts(parts) if indented else tuple(parts)
        return StringLit(final_parts, start.span.merge(end.span), indented=indented, raw_parts=tuple(raw_parts))

    def _parse_interp_path(self) -> PathExpr:
        start = self.advance()
        pkind: Literal["relative", "absolute", "home"] = (
            "home"
            if start.kind == "HPATH_START"
            else ("absolute" if start.value.startswith("/") else "relative")
        )
        parts: list[str | Expr] = [start.value]
        while self.peek().kind not in ("PATH_END", "EOF"):
            tk = self.peek().kind
            if tk == "PATH_PART":
                parts.append(self.advance().value)
            elif tk == "INTERP_START":
                self.advance()
                parts.append(self.parse_expr())
                self.expect("INTERP_END", "expected '}' closing path interpolation")
            else:
                self._error(f"unexpected token {tk} in path")
                break
        end = self.expect("PATH_END")
        return PathExpr(tuple(parts), pkind, start.span.merge(end.span))

    def parse_attrset(self, *, recursive: bool) -> AttrSet:
        start = self.expect("LBRACE")
        bindings, inherits = self._parse_bindings_until("RBRACE")
        end = self.expect("RBRACE", "expected '}' closing attrset")
        return AttrSet(recursive, tuple(bindings), tuple(inherits), start.span.merge(end.span))

    def _parse_bindings_until(self, stop_kind: str) -> tuple[list[Binding], list[Inherit]]:
        bindings: list[Binding] = []
        inherits: list[Inherit] = []
        while self.peek().kind not in (stop_kind, "EOF"):
            if self.peek().kind == "INHERIT":
                inh_start = self.advance()
                src: Expr | None = None
                if self.peek().kind == "LPAREN":
                    self.advance()
                    src = self.parse_expr()
                    self.expect("RPAREN", "expected ')' after inherit source")
                attrs: list[AttrSeg] = []
                while self.peek().kind not in ("SEMI", "EOF", stop_kind):
                    attrs.append(self._parse_attrseg())
                semi = self.expect("SEMI", "expected ';' after inherit")
                inherits.append(Inherit(src, tuple(attrs), inh_start.span.merge(semi.span)))
                continue

            if self.peek().kind not in _ATTR_NAME_KINDS:
                self._error(f"expected attribute binding, got {self.peek().kind} ({self.peek().value!r})")
                if not self.tolerant:
                    break
                # Skip to next `;` or closing brace to recover
                while self.peek().kind not in ("SEMI", stop_kind, "EOF"):
                    self.advance()
                if self.peek().kind == "SEMI":
                    self.advance()
                continue

            ap = self.parse_attrpath()
            self.expect("ASSIGN", "expected '=' in attribute binding")
            val = self.parse_expr()
            semi = self.expect("SEMI", "expected ';' after attribute binding")
            bindings.append(Binding(ap, val, ap.span.merge(semi.span)))
        return bindings, inherits

    def parse_attrpath(self) -> AttrPath:
        segs = [self._parse_attrseg()]
        while self.peek().kind == "DOT":
            self.advance()
            segs.append(self._parse_attrseg())
        return AttrPath(tuple(segs), segs[0].span.merge(segs[-1].span))

    def _parse_attrseg(self) -> AttrSeg:
        tok = self.peek()
        if tok.kind in ("IDENT", "OR") or tok.kind in ("IN", "REC", "LET", "IF", "THEN", "ELSE", "WITH", "ASSERT", "INHERIT"):
            # IDENT and `or` are always valid; keywords only allowed in tolerant recovery
            if tok.kind not in ("IDENT", "OR") and not self.tolerant:
                self._error(f"unexpected keyword {tok.value!r} as attribute name")
            self.advance()
            return AttrSeg(tok.value, None, False, tok.span)
        if tok.kind == "STR_START":
            st = self._parse_string(indented=False)
            static = as_str(st)
            return AttrSeg(static, None if static is not None else st, True, st.span)
        if tok.kind == "DOLLAR_BRACE":
            start = self.advance()
            expr = self.parse_expr()
            end = self.expect("RBRACE", "expected '}' closing dynamic attribute")
            return AttrSeg(None, expr, False, start.span.merge(end.span))
        self._error(f"expected attribute name, got {tok.kind} ({tok.value!r})")
        bad = self.advance()
        return AttrSeg(bad.value, None, False, bad.span)


# ---------------------------------------------------------------------------
# Public parse / formatting / utility entrypoints
# ---------------------------------------------------------------------------


def parse(text: str, *, filename: str = "<string>") -> Expr:
    """Parse Nix source code strictly. Raises `NixSyntaxError` on syntax errors."""
    tokens = tokenize(text, filename=filename)
    return _Parser(tokens, filename=filename, tolerant=False).parse_root()


def parse_tolerant(text: str, *, filename: str = "<string>") -> tuple[Expr | None, list[NixSyntaxError]]:
    """Best-effort parse returning `(expr_or_none, errors)` for partial or broken files."""
    try:
        tokens = tokenize(text, filename=filename)
    except NixSyntaxError as exc:
        return None, [exc]
    p = _Parser(tokens, filename=filename, tolerant=True)
    try:
        expr = p.parse_root()
    except NixSyntaxError as exc:
        p.errors.append(exc)
        return None, p.errors
    return expr, p.errors


@functools.lru_cache(maxsize=512)
def _parse_file_cached(path_str: str, mtime_ns: int, size: int) -> Expr | None:
    try:
        text = Path(path_str).read_text(errors="replace")
    except OSError:
        return None
    try:
        return parse(text, filename=path_str)
    except NixSyntaxError:
        expr, _ = parse_tolerant(text, filename=path_str)
        return expr


def parse_file(path: Path | str) -> Expr | None:
    """Parse a `.nix` file with `(path, mtime_ns, size)` caching so edits are never stale."""
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        return None
    return _parse_file_cached(str(p), st.st_mtime_ns, st.st_size)


def parse_bindings_fragment(text: str) -> list[Binding]:
    """Parse a Nix diff hunk or snippet containing one or more bindings.

    Tries wrapping as an attrset `{ <text> }`, then falls back to per-statement/
    token-stream extraction so partial multi-line diff fragments still yield typed
    `Binding` nodes while skipping comments and strings.
    """
    stripped = text.strip()
    if not stripped:
        return []

    # 1. Try direct parse as a full expression if it looks like an attrset/module
    try:
        expr = parse(stripped, filename="<fragment>")
        if isinstance(expr, AttrSet):
            return list(expr.bindings)
    except NixSyntaxError:
        pass

    # 2. Try wrapping in `{ ... }` (both with and without trailing `;`)
    for candidate in (f"{{\n{text}\n}}", f"{{\n{text};\n}}"):
        expr, errs = parse_tolerant(candidate, filename="<fragment>")
        if isinstance(expr, AttrSet) and expr.bindings and not errs:
            return list(expr.bindings)

    # 3. Line-by-line / statement recovery via tolerant lexer + parser
    out: list[Binding] = []
    # Strip comments via lexer first if possible, else collect candidate statements
    lines = text.splitlines()
    buf: list[str] = []
    for line in lines:
        buf.append(line)
        chunk = "\n".join(buf).strip()
        if not chunk or chunk.startswith("#"):
            buf.clear()
            continue
        for cand in (f"{{\n{chunk}\n}}", f"{{\n{chunk};\n}}"):
            try:
                ex = parse(cand, filename="<fragment>")
                if isinstance(ex, AttrSet) and ex.bindings:
                    out.extend(ex.bindings)
                    buf.clear()
                    break
            except NixSyntaxError:
                pass
    if buf:
        chunk = "\n".join(buf)
        expr, _ = parse_tolerant(f"{{\n{chunk}\n}}", filename="<fragment>")
        if isinstance(expr, AttrSet) and expr.bindings:
            out.extend(expr.bindings)
        else:
            # Final fallback: token-level `attrpath = rhs` extraction (still comment/string aware!)
            out.extend(_token_fallback_bindings(chunk))
    return out


def _token_fallback_bindings(text: str) -> list[Binding]:
    try:
        toks = tokenize(text, filename="<fragment>")
    except NixSyntaxError:
        return []
    out: list[Binding] = []
    i = 0
    n = len(toks) - 1  # exclude EOF
    while i < n:
        if toks[i].kind in ("IDENT", "STR_START"):
            start_i = i
            segs: list[AttrSeg] = []
            ok = True
            while i < n:
                if toks[i].kind == "IDENT":
                    segs.append(AttrSeg(toks[i].value, None, False, toks[i].span))
                    i += 1
                elif toks[i].kind == "STR_START" and i + 2 < n and toks[i + 1].kind == "STR_PART" and toks[i + 2].kind == "STR_END":
                    sp = toks[i].span.merge(toks[i + 2].span)
                    segs.append(AttrSeg(toks[i + 1].value, None, True, sp))
                    i += 3
                else:
                    ok = False
                    break
                if i < n and toks[i].kind == "DOT":
                    i += 1
                    continue
                break
            if ok and segs and i < n and toks[i].kind == "ASSIGN":
                i += 1
                if i < n:
                    rhs_start = i
                    # Take up to SEMI or EOF or unbalanced RBRACE
                    rhs_toks: list[Token] = []
                    depth = 0
                    while i < n:
                        tk = toks[i].kind
                        if tk in ("LBRACE", "LPAREN", "LBRACKET"):
                            depth += 1
                        elif tk in ("RBRACE", "RPAREN", "RBRACKET"):
                            if depth == 0:
                                break
                            depth -= 1
                        elif tk == "SEMI" and depth == 0:
                            i += 1
                            break
                        rhs_toks.append(toks[i])
                        i += 1
                    if rhs_toks:
                        rhs_src = text[rhs_toks[0].span.start : rhs_toks[-1].span.end]
                        val_expr, _ = parse_tolerant(rhs_src, filename="<fragment>")
                        if val_expr is None:
                            val_expr = ErrorExpr(rhs_src, rhs_toks[0].span.merge(rhs_toks[-1].span))
                        ap = AttrPath(tuple(segs), segs[0].span.merge(segs[-1].span))
                        out.append(Binding(ap, val_expr, ap.span.merge(val_expr.span)))
                        continue
            i = start_i + 1
        else:
            i += 1
    return out


def quote_attr(name: str) -> str:
    """Return bare Nix attribute identifier if valid and non-keyword, else properly quoted."""
    if name and name not in NIX_KEYWORDS and _IDENT_RE.fullmatch(name):
        return name
    escaped = (
        name.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("${", "\\${")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def strip_comments(text: str) -> str:
    """Strip `#` and `/* ... */` comments accurately while preserving line numbers and strings."""
    try:
        tokens = tokenize(text, keep_comments=True)
    except NixSyntaxError:
        # Fallback: remove only `#` outside simple double quotes line-by-line
        return "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    out: list[str] = []
    cursor = 0
    for tok in tokens:
        if tok.kind == "COMMENT":
            out.append(text[cursor : tok.span.start])
            # Preserve newlines inside block comments so line numbers stay exact
            out.append("\n" * tok.value.count("\n"))
            cursor = tok.span.end
    out.append(text[cursor:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Generic AST traversal & structural comparison
# ---------------------------------------------------------------------------


def walk(node: Expr) -> Iterator[Expr]:
    """Depth-first pre-order iterator over all Expr nodes."""
    yield node
    if isinstance(node, StringLit):
        for p in node.parts:
            if not isinstance(p, str):
                yield from walk(p)
    elif isinstance(node, PathExpr):
        for p in node.parts:
            if not isinstance(p, str):
                yield from walk(p)
    elif isinstance(node, ListExpr):
        for item in node.items:
            yield from walk(item)
    elif isinstance(node, AttrSet):
        for inh in node.inherits:
            if inh.source is not None:
                yield from walk(inh.source)
            for seg in inh.attrs:
                if seg.expr is not None:
                    yield from walk(seg.expr)
        for b in node.bindings:
            for seg in b.path.segments:
                if seg.expr is not None:
                    yield from walk(seg.expr)
            yield from walk(b.value)
    elif isinstance(node, LetExpr):
        for inh in node.inherits:
            if inh.source is not None:
                yield from walk(inh.source)
        for b in node.bindings:
            for seg in b.path.segments:
                if seg.expr is not None:
                    yield from walk(seg.expr)
            yield from walk(b.value)
        yield from walk(node.body)
    elif isinstance(node, WithExpr):
        yield from walk(node.env)
        yield from walk(node.body)
    elif isinstance(node, AssertExpr):
        yield from walk(node.cond)
        yield from walk(node.body)
    elif isinstance(node, IfExpr):
        yield from walk(node.cond)
        yield from walk(node.then_branch)
        yield from walk(node.else_branch)
    elif isinstance(node, Lambda):
        for f in node.param.formals:
            if f.default is not None:
                yield from walk(f.default)
        yield from walk(node.body)
    elif isinstance(node, Apply):
        yield from walk(node.func)
        yield from walk(node.arg)
    elif isinstance(node, Select):
        yield from walk(node.target)
        for seg in node.path.segments:
            if seg.expr is not None:
                yield from walk(seg.expr)
        if node.default is not None:
            yield from walk(node.default)
    elif isinstance(node, HasAttr):
        yield from walk(node.target)
        for seg in node.path.segments:
            if seg.expr is not None:
                yield from walk(seg.expr)
    elif isinstance(node, UnaryOp):
        yield from walk(node.operand)
    elif isinstance(node, BinaryOp):
        yield from walk(node.left)
        yield from walk(node.right)


def ast_equal(a: Expr | None, b: Expr | None) -> bool:
    """Structural AST equality ignoring source `Span`s and whitespace/comments."""
    if a is None or b is None:
        return a is b
    if type(a) is not type(b):
        return False
    if isinstance(a, Ident):
        return a.name == b.name  # type: ignore[union-attr]
    if isinstance(a, (IntLit, FloatLit, UriLit)):
        return a.value == b.value  # type: ignore[union-attr]
    if isinstance(a, PathLit):
        return a.raw == b.raw and a.kind == b.kind  # type: ignore[union-attr]
    if isinstance(a, StringLit):
        if len(a.parts) != len(b.parts):  # type: ignore[union-attr]
            return False
        for pa, pb in zip(a.parts, b.parts):  # type: ignore[union-attr]
            if isinstance(pa, str) or isinstance(pb, str):
                if pa != pb:
                    return False
            elif not ast_equal(pa, pb):
                return False
        return True
    if isinstance(a, PathExpr):
        if a.kind != b.kind or len(a.parts) != len(b.parts):  # type: ignore[union-attr]
            return False
        for pa, pb in zip(a.parts, b.parts):  # type: ignore[union-attr]
            if isinstance(pa, str) or isinstance(pb, str):
                if pa != pb:
                    return False
            elif not ast_equal(pa, pb):
                return False
        return True
    if isinstance(a, ListExpr):
        return len(a.items) == len(b.items) and all(ast_equal(x, y) for x, y in zip(a.items, b.items))  # type: ignore[union-attr]
    if isinstance(a, AttrSet):
        if a.recursive != b.recursive:  # type: ignore[union-attr]
            return False
        if len(a.inherits) != len(b.inherits) or len(a.bindings) != len(b.bindings):  # type: ignore[union-attr]
            return False
        for ia, ib in zip(a.inherits, b.inherits):  # type: ignore[union-attr]
            if not ast_equal(ia.source, ib.source) or len(ia.attrs) != len(ib.attrs):
                return False
            if any(sa.name != sb.name or not ast_equal(sa.expr, sb.expr) for sa, sb in zip(ia.attrs, ib.attrs)):
                return False
        for ba, bb in zip(a.bindings, b.bindings):  # type: ignore[union-attr]
            if ba.path.static_names() != bb.path.static_names() or not ast_equal(ba.value, bb.value):
                return False
        return True
    if isinstance(a, LetExpr):
        if len(a.bindings) != len(b.bindings) or not ast_equal(a.body, b.body):  # type: ignore[union-attr]
            return False
        return all(
            ba.path.static_names() == bb.path.static_names() and ast_equal(ba.value, bb.value)
            for ba, bb in zip(a.bindings, b.bindings)  # type: ignore[union-attr]
        )
    if isinstance(a, WithExpr):
        return ast_equal(a.env, b.env) and ast_equal(a.body, b.body)  # type: ignore[union-attr]
    if isinstance(a, AssertExpr):
        return ast_equal(a.cond, b.cond) and ast_equal(a.body, b.body)  # type: ignore[union-attr]
    if isinstance(a, IfExpr):
        return ast_equal(a.cond, b.cond) and ast_equal(a.then_branch, b.then_branch) and ast_equal(a.else_branch, b.else_branch)  # type: ignore[union-attr]
    if isinstance(a, Lambda):
        pa, pb = a.param, b.param  # type: ignore[union-attr]
        if pa.name != pb.name or pa.ellipsis != pb.ellipsis or pa.at_name != pb.at_name:
            return False
        if len(pa.formals) != len(pb.formals):
            return False
        if any(fa.name != fb.name or not ast_equal(fa.default, fb.default) for fa, fb in zip(pa.formals, pb.formals)):
            return False
        return ast_equal(a.body, b.body)  # type: ignore[union-attr]
    if isinstance(a, Apply):
        return ast_equal(a.func, b.func) and ast_equal(a.arg, b.arg)  # type: ignore[union-attr]
    if isinstance(a, Select):
        return (
            ast_equal(a.target, b.target)  # type: ignore[union-attr]
            and a.path.static_names() == b.path.static_names()  # type: ignore[union-attr]
            and ast_equal(a.default, b.default)  # type: ignore[union-attr]
        )
    if isinstance(a, HasAttr):
        return ast_equal(a.target, b.target) and a.path.static_names() == b.path.static_names()  # type: ignore[union-attr]
    if isinstance(a, UnaryOp):
        return a.op == b.op and ast_equal(a.operand, b.operand)  # type: ignore[union-attr]
    if isinstance(a, BinaryOp):
        return a.op == b.op and ast_equal(a.left, b.left) and ast_equal(a.right, b.right)  # type: ignore[union-attr]
    if isinstance(a, ErrorExpr):
        return a.text == b.text  # type: ignore[union-attr]
    return False


# ---------------------------------------------------------------------------
# Value unwrapping & literal extractors
# ---------------------------------------------------------------------------

_UNARY_MK_FUNCS = frozenset({
    "mkDefault", "mkForce", "mkBefore", "mkAfter", "mkOptionDefault", "mkVMOverride",
})


def _callee_tail(expr: Expr) -> str | None:
    if isinstance(expr, Ident):
        return expr.name
    if isinstance(expr, Select):
        names = expr.path.static_names()
        if names:
            return names[-1]
    return None


def _callee_full(expr: Expr) -> tuple[str, ...] | None:
    if isinstance(expr, Ident):
        return (expr.name,)
    if isinstance(expr, Select):
        base = _callee_full(expr.target)
        names = expr.path.static_names()
        if base is not None and names is not None:
            return base + names
    return None


def _flatten_apply(expr: Apply) -> tuple[Expr, list[Expr]]:
    args: list[Expr] = []
    cur: Expr = expr
    while isinstance(cur, Apply):
        args.append(cur.arg)
        cur = cur.func
    args.reverse()
    return cur, args


def unwrap_value(expr: Expr) -> Expr:
    """Unwrap NixOS module-system wrappers (`lib.mkDefault`, `lib.mkForce`, `lib.mkOverride`,
    `lib.mkBefore`, `lib.mkAfter`, `lib.mkIf cond body`)."""
    cur = expr
    for _ in range(8):
        if isinstance(cur, Apply):
            fn, args = _flatten_apply(cur)
            tail = _callee_tail(fn)
            if tail in _UNARY_MK_FUNCS and len(args) == 1:
                cur = args[0]
                continue
            if tail == "mkOverride" and len(args) == 2:
                cur = args[1]
                continue
            if tail == "mkIf" and len(args) == 2:
                cur = args[1]
                continue
        break
    return cur


def as_bool(expr: Expr) -> bool | None:
    v = unwrap_value(expr)
    if isinstance(v, Ident):
        if v.name == "true":
            return True
        if v.name == "false":
            return False
    return None


def as_str(expr: Expr) -> str | None:
    v = unwrap_value(expr)
    if isinstance(v, StringLit):
        if all(isinstance(p, str) for p in v.parts):
            return "".join(p for p in v.parts if isinstance(p, str))
        return None
    if isinstance(v, UriLit):
        return v.value
    if isinstance(v, BinaryOp) and v.op == "+":
        left, right = as_str(v.left), as_str(v.right)
        if left is not None and right is not None:
            return left + right
    return None


def as_int(expr: Expr) -> int | None:
    v = unwrap_value(expr)
    if isinstance(v, IntLit):
        return v.value
    if isinstance(v, UnaryOp) and v.op == "-" and isinstance(v.operand, IntLit):
        return -v.operand.value
    return None


def as_str_list(expr: Expr) -> list[str]:
    """Extract static string elements from a list expression (including `a ++ b` concatenations
    and `lib.optionals cond [...]` / `lib.optional cond "..."`)."""
    v = unwrap_value(expr)
    if isinstance(v, ListExpr):
        out: list[str] = []
        for item in v.items:
            s = as_str(item)
            if s is not None:
                out.append(s)
        return out
    if isinstance(v, BinaryOp) and v.op == "++":
        return as_str_list(v.left) + as_str_list(v.right)
    if isinstance(v, Apply):
        fn, args = _flatten_apply(v)
        tail = _callee_tail(fn)
        if tail == "optionals" and len(args) == 2:
            return as_str_list(args[1])
        if tail == "optional" and len(args) == 2:
            s = as_str(args[1])
            return [s] if s is not None else []
        if tail == "mkMerge" and len(args) == 1 and isinstance(args[0], ListExpr):
            merged: list[str] = []
            for item in args[0].items:
                merged.extend(as_str_list(item))
            return merged
    return []


# ---------------------------------------------------------------------------
# Semantic binding resolution & extractors
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ResolvedBinding:
    path: tuple[str, ...]
    value: Expr
    span: Span
    file: Path | None = None

    @property
    def dotted(self) -> str:
        return ".".join(self.path)


def _merge_let_env(bindings: tuple[Binding, ...], base: dict[str, Expr]) -> dict[str, Expr]:
    env = dict(base)
    for b in bindings:
        names = b.path.static_names()
        if names and len(names) == 1:
            env[names[0]] = b.value
    return env


def _resolve_in_expr(
    expr: Expr,
    prefix: tuple[str, ...],
    out: list[ResolvedBinding],
    file: Path | None,
    unwrap_mk: bool,
    resolve_let: bool,
    let_env: dict[str, Expr],
) -> None:
    if isinstance(expr, Lambda):
        _resolve_in_expr(expr.body, prefix, out, file, unwrap_mk, resolve_let, let_env)
        return
    if isinstance(expr, LetExpr):
        new_env = _merge_let_env(expr.bindings, let_env) if resolve_let else let_env
        _resolve_in_expr(expr.body, prefix, out, file, unwrap_mk, resolve_let, new_env)
        return
    if isinstance(expr, (WithExpr, AssertExpr)):
        _resolve_in_expr(expr.body, prefix, out, file, unwrap_mk, resolve_let, let_env)
        return
    if isinstance(expr, IfExpr):
        _resolve_in_expr(expr.then_branch, prefix, out, file, unwrap_mk, resolve_let, let_env)
        _resolve_in_expr(expr.else_branch, prefix, out, file, unwrap_mk, resolve_let, let_env)
        return
    if isinstance(expr, BinaryOp) and expr.op == "//":
        _resolve_in_expr(expr.left, prefix, out, file, unwrap_mk, resolve_let, let_env)
        _resolve_in_expr(expr.right, prefix, out, file, unwrap_mk, resolve_let, let_env)
        return
    if isinstance(expr, Apply):
        fn, args = _flatten_apply(expr)
        tail = _callee_tail(fn)
        if tail == "mkIf" and len(args) == 2:
            _resolve_in_expr(args[1], prefix, out, file, unwrap_mk, resolve_let, let_env)
            return
        if tail == "mkMerge" and len(args) == 1 and isinstance(args[0], ListExpr):
            for item in args[0].items:
                _resolve_in_expr(item, prefix, out, file, unwrap_mk, resolve_let, let_env)
            return
        if unwrap_mk and tail in _UNARY_MK_FUNCS and len(args) == 1:
            _resolve_in_expr(args[0], prefix, out, file, unwrap_mk, resolve_let, let_env)
            return
        if unwrap_mk and tail == "mkOverride" and len(args) == 2:
            _resolve_in_expr(args[1], prefix, out, file, unwrap_mk, resolve_let, let_env)
            return
        return
    if isinstance(expr, Ident) and resolve_let and expr.name in let_env:
        target = let_env[expr.name]
        # Avoid infinite recursion on self-referential let bindings
        sub_env = {k: v for k, v in let_env.items() if k != expr.name}
        if isinstance(target, AttrSet):
            _resolve_in_expr(target, prefix, out, file, unwrap_mk, resolve_let, sub_env)
        return
    if not isinstance(expr, AttrSet):
        return

    for b in expr.bindings:
        names = b.path.static_names()
        if not names:
            continue
        full = prefix + names
        val = b.value
        if resolve_let and isinstance(val, Ident) and val.name in let_env:
            resolved_val = let_env[val.name]
        else:
            resolved_val = val
        final_val = unwrap_value(resolved_val) if unwrap_mk else resolved_val
        out.append(ResolvedBinding(full, final_val, b.span, file))

        # Recurse into nested attrsets (or mkIf/mkMerge/let wrappers producing attrsets)
        # Special case: top-level `config = { ... };` in a NixOS/HM module exposes module options
        # under both `("config", ...)` AND root option paths if `options` is sibling.
        inner_target = final_val if unwrap_mk else resolved_val
        if isinstance(inner_target, (AttrSet, LetExpr, WithExpr, AssertExpr, IfExpr)) or (
            isinstance(inner_target, BinaryOp) and inner_target.op == "//"
        ) or (
            isinstance(inner_target, Apply) and _callee_tail(_flatten_apply(inner_target)[0]) in ("mkIf", "mkMerge")
        ):
            _resolve_in_expr(inner_target, full, out, file, unwrap_mk, resolve_let, let_env)
            if prefix == () and full == ("config",):
                # Also index options directly without the `config.` wrapper for `{ options = ...; config = { services.foo.enable = true; }; }` modules
                _resolve_in_expr(inner_target, (), out, file, unwrap_mk, resolve_let, let_env)


def resolve_bindings(
    expr: Expr,
    *,
    file: Path | None = None,
    unwrap_mk: bool = True,
    resolve_let: bool = True,
) -> list[ResolvedBinding]:
    """Flatten nested attrsets, dotted attrpaths, `let`/`with`/`mkIf`/`mkMerge` into
    canonical `ResolvedBinding` records with exact source spans."""
    out: list[ResolvedBinding] = []
    _resolve_in_expr(expr, (), out, file, unwrap_mk, resolve_let, {})
    return out


def extract_enabled_options(expr: Expr, *, file: Path | None = None) -> list[dict]:
    """Return `[{option, file, line}]` for every resolved `*.enable = true` option.

    Handles dotted paths (`services.openssh.enable = true`), arbitrarily nested blocks
    (`services = { jack = { jackd = { enable = true; }; }; };`), `lib.mkDefault true`,
    `lib.mkForce true`, and `mkIf` blocks, while ignoring comments and `enable = false`.
    """
    bindings = resolve_bindings(expr, file=file, unwrap_mk=True, resolve_let=True)
    # Track last explicit boolean value per option so `enable = false` overrides cleanly
    enabled: dict[str, int] = {}
    for b in bindings:
        if len(b.path) >= 2 and b.path[-1] == "enable":
            val = as_bool(b.value)
            opt = ".".join(b.path[:-1])
            if val is True:
                enabled.setdefault(opt, b.span.line)
            elif val is False:
                enabled.pop(opt, None)
    fstr = str(file) if file is not None else ""
    return [{"option": opt, "file": fstr, "line": line} for opt, line in enabled.items()]


def extract_path_refs(expr: Expr, *, base_dir: Path) -> list[tuple[PathLit, Path]]:
    """Extract all relative, absolute, and home `PathLit` nodes and resolve them against `base_dir`."""
    out: list[tuple[PathLit, Path]] = []
    seen: set[tuple[int, Path]] = set()
    for node in walk(expr):
        if not isinstance(node, PathLit) or node.kind == "search":
            continue
        if node.kind == "relative":
            resolved = (base_dir / node.raw).resolve()
        elif node.kind == "home":
            resolved = Path(node.raw).expanduser().resolve()
        else:
            resolved = Path(node.raw).resolve()
        key = (node.span.start, resolved)
        if key not in seen:
            seen.add(key)
            out.append((node, resolved))
    return out


def extract_search_paths(expr: Expr) -> list[PathLit]:
    """Extract all Nix `<channel>` / `<nixpkgs/lib>` search path nodes."""
    return [node for node in walk(expr) if isinstance(node, PathLit) and node.kind == "search"]


# ---------------------------------------------------------------------------
# Flake inputs & outputs extractors
# ---------------------------------------------------------------------------


def is_pinned_url(url: str | None) -> bool:
    if not url:
        return False
    return bool(_REV_QUERY_RE.search(url) or _REV_PATH_RE.search(url))


def extract_url_rev(url: str | None) -> str | None:
    if not url:
        return None
    m = _REV_QUERY_RE.search(url)
    if m:
        return m.group(1)
    m = _REV_PATH_RE.search(url)
    return m.group(1) if m else None


@dataclass(frozen=True, slots=True)
class FlakeInputSpec:
    name: str
    url: str | None
    flake: bool | None
    follows: dict[str, str]
    pinned: bool
    span: Span


def _find_top_attrset(expr: Expr) -> AttrSet | None:
    cur: Expr = expr
    while isinstance(cur, (LetExpr, WithExpr, AssertExpr)):
        cur = cur.body
    return cur if isinstance(cur, AttrSet) else None


def extract_flake_inputs(expr: Expr) -> dict[str, FlakeInputSpec]:
    """Parse `inputs = { ... }` and top-level `inputs.<name>.*` bindings in a `flake.nix` AST."""
    top = _find_top_attrset(expr)
    if top is None:
        return {}

    urls: dict[str, str] = {}
    flakes: dict[str, bool] = {}
    follows: dict[str, dict[str, str]] = {}
    spans: dict[str, Span] = {}
    names_order: list[str] = []

    def _register(name: str, sp: Span) -> None:
        if name not in spans:
            spans[name] = sp
            names_order.append(name)

    def _consume_input_binding(path: tuple[str, ...], val: Expr, sp: Span) -> None:
        if not path:
            return
        name = path[0]
        _register(name, sp)
        rest = path[1:]
        if not rest:
            if isinstance(val, AttrSet):
                for sub_b in val.bindings:
                    sub_names = sub_b.path.static_names()
                    if sub_names:
                        _consume_input_binding((name,) + sub_names, sub_b.value, sub_b.span)
            return
        if rest == ("url",):
            s = as_str(val)
            if s is not None:
                urls[name] = s
        elif rest == ("flake",):
            bv = as_bool(val)
            if bv is not None:
                flakes[name] = bv
        elif rest == ("follows",):
            s = as_str(val)
            if s is not None:
                follows.setdefault(name, {})[""] = s
        elif len(rest) >= 1 and rest[0] == "inputs":
            # Arbitrary-depth `inputs.<a>.inputs.<b>.follows = "target"` (dotted or nested AttrSet forms)
            if len(rest) >= 3 and rest[-1] == "follows":
                s = as_str(val)
                if s is not None:
                    sub_key = "/".join(seg for seg in rest[1:-1] if seg != "inputs")
                    follows.setdefault(name, {})[sub_key] = s
            elif isinstance(val, AttrSet):
                for sub_b in val.bindings:
                    sub_names = sub_b.path.static_names()
                    if sub_names:
                        _consume_input_binding((name,) + rest + sub_names, sub_b.value, sub_b.span)

    for b in top.bindings:
        p = b.path.static_names()
        if not p or p[0] != "inputs":
            continue
        if len(p) == 1 and isinstance(b.value, AttrSet):
            for ib in b.value.bindings:
                ip = ib.path.static_names()
                if ip:
                    _consume_input_binding(ip, ib.value, ib.span)
        elif len(p) >= 2:
            _consume_input_binding(p[1:], b.value, b.span)

    out: dict[str, FlakeInputSpec] = {}
    for name in names_order:
        url = urls.get(name)
        out[name] = FlakeInputSpec(
            name=name,
            url=url,
            flake=flakes.get(name),
            follows=follows.get(name, {}),
            pinned=is_pinned_url(url),
            span=spans[name],
        )
    return out


@dataclass(frozen=True, slots=True)
class FlakeOutputsSpec:
    containers: dict[str, list[str]]
    output_formals: set[str]
    inputs_alias: str | None
    passes_inputs: bool
    hm_paths: list[Path]


_OUTPUT_CONTAINERS = (
    "nixosConfigurations",
    "darwinConfigurations",
    "homeConfigurations",
    "nixosModules",
    "darwinModules",
    "homeModules",
    "homeManagerModules",
    "packages",
    "apps",
    "devShells",
    "checks",
    "overlays",
)


def _find_outputs_expr(expr: Expr) -> Expr | None:
    top = _find_top_attrset(expr)
    if top is None:
        return None
    for b in top.bindings:
        p = b.path.static_names()
        if p == ("outputs",):
            return b.value
    return None


def extract_flake_outputs(expr: Expr) -> FlakeOutputsSpec:
    """Extract output containers (`nixosConfigurations`, `darwinConfigurations`,
    `homeConfigurations`, ...), lambda parameter bindings, `inputs` forwarding, and
    absolute home-manager module paths from a `flake.nix` AST."""
    out_expr = _find_outputs_expr(expr)
    containers: dict[str, list[str]] = {}
    formals: set[str] = set()
    inputs_alias: str | None = None
    passes_inputs = False
    hm_paths: list[Path] = []

    if out_expr is None:
        return FlakeOutputsSpec(containers, formals, inputs_alias, passes_inputs, hm_paths)

    body = out_expr
    if isinstance(body, Lambda):
        if body.param.name:
            inputs_alias = body.param.name
        else:
            formals = {f.name for f in body.param.formals}
            inputs_alias = body.param.at_name
        body = body.body

    # Check if `inputs_alias` is passed into modules (`specialArgs`, `extraSpecialArgs`, `inherit inputs`)
    if inputs_alias:
        for node in walk(body):
            if isinstance(node, (AttrSet, LetExpr)):
                for inh in node.inherits:
                    if inh.source is None and any(a.name == inputs_alias for a in inh.attrs):
                        passes_inputs = True
                        break
                if passes_inputs:
                    break
                for b in node.bindings:
                    bp = b.path.static_names()
                    if not bp:
                        continue
                    if bp[-1] in ("specialArgs", "extraSpecialArgs"):
                        if any(isinstance(sub, Ident) and sub.name == inputs_alias for sub in walk(b.value)):
                            passes_inputs = True
                            break
                        if isinstance(b.value, AttrSet) and any(
                            inh.source is None and any(a.name == inputs_alias for a in inh.attrs)
                            for inh in b.value.inherits
                        ):
                            passes_inputs = True
                            break
                    if bp[-1] == inputs_alias and isinstance(b.value, Ident) and b.value.name == inputs_alias:
                        passes_inputs = True
                        break
                if passes_inputs:
                    break

    # Extract output container keys via resolved bindings of outputs body
    resolved = resolve_bindings(body, unwrap_mk=False, resolve_let=True)
    for rb in resolved:
        if len(rb.path) >= 2 and rb.path[0] in _OUTPUT_CONTAINERS:
            lst = containers.setdefault(rb.path[0], [])
            if rb.path[1] not in lst:
                lst.append(rb.path[1])
        # Also record container presence even if empty or generated dynamically
        if len(rb.path) == 1 and rb.path[0] in _OUTPUT_CONTAINERS:
            containers.setdefault(rb.path[0], [])

    # Extract absolute `/home/.../*.nix` or `/Users/.../*.nix` paths referenced in outputs (especially homeConfigurations)
    for node in walk(body):
        if isinstance(node, PathLit) and node.kind == "absolute":
            if (node.raw.startswith("/home/") or node.raw.startswith("/Users/")) and node.raw.endswith(".nix"):
                p = Path(node.raw)
                if p not in hm_paths:
                    hm_paths.append(p)

    return FlakeOutputsSpec(containers, formals, inputs_alias, passes_inputs, hm_paths)


def extract_input_references(
    expr: Expr,
    names: set[str],
    *,
    inputs_alias: str | None = "inputs",
    exclude_inputs_decl: bool = False,
) -> set[str]:
    """Return the subset of `names` referenced in `expr`.

    Recognizes:
    - direct identifier use `foo` (when bound in outputs/module formals)
    - attribute access `inputs.foo` / `inputs."foo"` (using `inputs_alias`)
    - `inherit (inputs) foo;`
    When `exclude_inputs_decl=True`, skips the top-level `inputs = { ... }` / `inputs.*`
    declarations in `flake.nix` so declaration sites don't count as usage.
    """
    if not names:
        return set()
    roots: list[Expr] = []
    if exclude_inputs_decl:
        top = _find_top_attrset(expr)
        if top is not None:
            for b in top.bindings:
                p = b.path.static_names()
                if p and p[0] == "inputs":
                    continue
                roots.append(b.value)
        else:
            roots.append(expr)
    else:
        roots.append(expr)

    # Check if this module takes `{ inputs, ... }:` or `{ foo, ... }:` as formals
    module_formals: set[str] = set()
    aliases: set[str] = set()
    if inputs_alias:
        aliases.add(inputs_alias)
    if not exclude_inputs_decl and isinstance(expr, Lambda):
        if expr.param.name:
            if expr.param.name in names:
                module_formals.add(expr.param.name)
        else:
            for f in expr.param.formals:
                if f.name in names:
                    module_formals.add(f.name)
                if f.name == "inputs":
                    aliases.add("inputs")
            if expr.param.at_name:
                aliases.add(expr.param.at_name)

    used: set[str] = set()
    for root in roots:
        # Collect formal names bound by outputs lambda if exclude_inputs_decl
        active_bare: set[str] = set(module_formals)
        scan_root = root
        if exclude_inputs_decl and isinstance(root, Lambda):
            if root.param.at_name:
                aliases.add(root.param.at_name)
            if root.param.name:
                aliases.add(root.param.name)
            for f in root.param.formals:
                if f.name in names:
                    active_bare.add(f.name)
            scan_root = root.body

        for node in walk(scan_root):
            if isinstance(node, Ident) and node.name in active_bare:
                used.add(node.name)
            elif isinstance(node, Select) and isinstance(node.target, Ident) and node.target.name in aliases:
                seg0 = node.path.segments[0]
                key = seg0.name if seg0.name is not None else (as_str(seg0.expr) if seg0.expr else None)
                if key in names:
                    used.add(key)
            elif isinstance(node, HasAttr) and isinstance(node.target, Ident) and node.target.name in aliases:
                seg0 = node.path.segments[0]
                key = seg0.name if seg0.name is not None else (as_str(seg0.expr) if seg0.expr else None)
                if key in names:
                    used.add(key)
            elif isinstance(node, (AttrSet, LetExpr)):
                for inh in node.inherits:
                    if inh.source is not None:
                        if isinstance(inh.source, Ident) and inh.source.name in aliases:
                            for seg in inh.attrs:
                                if seg.name in names:
                                    used.add(seg.name)
                    else:
                        for seg in inh.attrs:
                            if seg.name in active_bare:
                                used.add(seg.name)
    return used


# ---------------------------------------------------------------------------
# Fetch call & attrset entry extractors
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FetchCall:
    kind: str  # fetchTarball | fetchurl | fetchGit
    url: str | None
    has_hash: bool
    span: Span


_FETCH_NAMES = frozenset({"fetchTarball", "fetchurl", "fetchGit"})
_HASH_KEYS = frozenset({"sha256", "hash", "narHash"})


def extract_fetch_calls(expr: Expr) -> list[FetchCall]:
    """Find every `builtins.fetchTarball` / `builtins.fetchurl` / `builtins.fetchGit`
    call (including bare calls inside `with builtins;`) and check whether its actual
    argument attrset supplies `sha256`, `hash`, or `narHash`."""
    calls: list[FetchCall] = []
    seen_starts: set[int] = set()

    def _visit(node: Expr, in_with_builtins: bool, let_env: dict[str, Expr]) -> None:
        if isinstance(node, LetExpr):
            env2 = _merge_let_env(node.bindings, let_env)
            for b in node.bindings:
                _visit(b.value, in_with_builtins, env2)
            _visit(node.body, in_with_builtins, env2)
            return
        if isinstance(node, WithExpr):
            wb = in_with_builtins or (isinstance(node.env, Ident) and node.env.name == "builtins")
            _visit(node.env, in_with_builtins, let_env)
            _visit(node.body, wb, let_env)
            return
        if isinstance(node, Apply):
            full = _callee_full(node.func)
            kind: str | None = None
            if full in (("builtins", "fetchTarball"), ("fetchTarball",)):
                kind = "fetchTarball"
            elif full == ("builtins", "fetchurl"):
                kind = "fetchurl"
            elif full == ("builtins", "fetchGit"):
                kind = "fetchGit"
            elif in_with_builtins and full and len(full) == 1 and full[0] in _FETCH_NAMES:
                kind = full[0]
            if kind is not None and node.span.start not in seen_starts:
                seen_starts.add(node.span.start)
                arg = node.arg
                if isinstance(arg, Ident) and arg.name in let_env:
                    arg = let_env[arg.name]
                url: str | None = None
                has_hash = False
                if isinstance(arg, AttrSet):
                    for b in arg.bindings:
                        bp = b.path.static_names()
                        if not bp:
                            continue
                        if bp == ("url",):
                            url = as_str(b.value)
                        if bp[0] in _HASH_KEYS:
                            has_hash = True
                    for inh in arg.inherits:
                        for seg in inh.attrs:
                            if seg.name in _HASH_KEYS:
                                has_hash = True
                else:
                    url = as_str(arg)
                calls.append(FetchCall(kind=kind, url=url, has_hash=has_hash, span=node.span))
            _visit(node.func, in_with_builtins, let_env)
            _visit(node.arg, in_with_builtins, let_env)
            return

        # Recurse generically
        if isinstance(node, StringLit):
            for p in node.parts:
                if not isinstance(p, str):
                    _visit(p, in_with_builtins, let_env)
        elif isinstance(node, PathExpr):
            for p in node.parts:
                if not isinstance(p, str):
                    _visit(p, in_with_builtins, let_env)
        elif isinstance(node, ListExpr):
            for item in node.items:
                _visit(item, in_with_builtins, let_env)
        elif isinstance(node, AttrSet):
            for inh in node.inherits:
                if inh.source is not None:
                    _visit(inh.source, in_with_builtins, let_env)
            for b in node.bindings:
                _visit(b.value, in_with_builtins, let_env)
        elif isinstance(node, AssertExpr):
            _visit(node.cond, in_with_builtins, let_env)
            _visit(node.body, in_with_builtins, let_env)
        elif isinstance(node, IfExpr):
            _visit(node.cond, in_with_builtins, let_env)
            _visit(node.then_branch, in_with_builtins, let_env)
            _visit(node.else_branch, in_with_builtins, let_env)
        elif isinstance(node, Lambda):
            for f in node.param.formals:
                if f.default is not None:
                    _visit(f.default, in_with_builtins, let_env)
            _visit(node.body, in_with_builtins, let_env)
        elif isinstance(node, Select):
            _visit(node.target, in_with_builtins, let_env)
            if node.default is not None:
                _visit(node.default, in_with_builtins, let_env)
        elif isinstance(node, HasAttr):
            _visit(node.target, in_with_builtins, let_env)
        elif isinstance(node, UnaryOp):
            _visit(node.operand, in_with_builtins, let_env)
        elif isinstance(node, BinaryOp):
            _visit(node.left, in_with_builtins, let_env)
            _visit(node.right, in_with_builtins, let_env)

    _visit(expr, False, {})
    return calls


def _unwrap_to_attrset(expr: Expr) -> AttrSet | None:
    """Unwrap `mk { ... }`, `lib.mkIf c { ... }`, `let ... in { ... }` to the inner AttrSet."""
    cur = unwrap_value(expr)
    while isinstance(cur, (LetExpr, WithExpr, AssertExpr)):
        cur = cur.body
    if isinstance(cur, AttrSet):
        return cur
    if isinstance(cur, Apply):
        # e.g., `mk { name = ...; image = ...; }` or `f a { ... }`
        if isinstance(cur.arg, AttrSet):
            return cur.arg
        return _unwrap_to_attrset(cur.arg)
    return None


def extract_attrset_entries(expr: Expr, attr_name: str) -> list[tuple[str, AttrSet, Span]]:
    """Extract top-level `<entry_name> = { ... }` / `<entry_name> = mk { ... }` entries
    from any binding whose path ends with `attr_name` (e.g. `profiles` or `colorScheme.palette`).

    Replaces ad-hoc brace scanners like `aesthetics._block` / `_entries` / `_fields`.
    """
    target_parts = tuple(attr_name.split("."))
    out: list[tuple[str, AttrSet, Span]] = []
    seen_spans: set[int] = set()
    for rb in resolve_bindings(expr, unwrap_mk=True, resolve_let=True):
        if len(rb.path) >= len(target_parts) and rb.path[-len(target_parts) :] == target_parts:
            aset = _unwrap_to_attrset(rb.value)
            if aset is None or aset.span.start in seen_spans:
                continue
            seen_spans.add(aset.span.start)
            for b in aset.bindings:
                names = b.path.static_names()
                if not names:
                    continue
                entry_set = _unwrap_to_attrset(b.value)
                if entry_set is not None:
                    out.append((".".join(names), entry_set, b.span))
    return out


# ---------------------------------------------------------------------------
# Multi-file search & semantic hit helpers (AST replacement for `_grep_active`)
# ---------------------------------------------------------------------------


def _line_text(path: Path, line_no: int) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()[:160]
    except OSError:
        pass
    return ""


def find_bindings(
    files: Iterable[Path],
    *,
    exact: Iterable[str] = (),
    prefixes: Iterable[str] = (),
    suffix: str | None = None,
    unwrap_mk: bool = True,
) -> list[ResolvedBinding]:
    """Find resolved Nix bindings across `files` matching exact paths, prefixes, or a suffix."""
    exact_set = {tuple(e.split(".")) for e in exact}
    prefix_list = [tuple(p.split(".")) for p in prefixes]
    suffix_parts = tuple(suffix.split(".")) if suffix else None

    hits: list[ResolvedBinding] = []
    for f in files:
        ast = parse_file(f)
        if ast is None:
            continue
        for rb in resolve_bindings(ast, file=f, unwrap_mk=unwrap_mk, resolve_let=True):
            matched = False
            if exact_set and rb.path in exact_set:
                matched = True
            if not matched and prefix_list:
                for pfx in prefix_list:
                    if len(rb.path) >= len(pfx) and rb.path[: len(pfx)] == pfx:
                        matched = True
                        break
            if not matched and suffix_parts:
                if len(rb.path) >= len(suffix_parts) and rb.path[-len(suffix_parts) :] == suffix_parts:
                    matched = True
            if matched:
                hits.append(rb)
    return hits


def find_semantic_hits(
    files: Iterable[Path],
    *,
    attr_prefixes: Iterable[str] = (),
    idents: Iterable[str] = (),
    attr_names: Iterable[str] = (),
    string_substrings: Iterable[str] = (),
) -> list[dict]:
    """AST-based replacement for `_grep_active`, returning `[{file, line, text}]`.

    Matches only real AST nodes (resolved attrpath prefixes, identifier/select names,
    attribute segment names, or active string literals) — never `#` or `/* ... */` comments.
    """
    pfx_tuples = [tuple(p.split(".")) for p in attr_prefixes]
    ident_set = set(idents)
    attr_set = set(attr_names)
    str_subs = tuple(string_substrings)

    results: list[dict] = []
    for f in files:
        ast = parse_file(f)
        if ast is None:
            continue
        try:
            src_lines = f.read_text(errors="replace").splitlines()
        except OSError:
            src_lines = []
        hit_lines: set[int] = set()

        def _add(line_no: int) -> None:
            if line_no not in hit_lines:
                hit_lines.add(line_no)
                txt = src_lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(src_lines) else ""
                results.append({"file": str(f), "line": line_no, "text": txt})

        if pfx_tuples or attr_set:
            for rb in resolve_bindings(ast, file=f, unwrap_mk=True, resolve_let=True):
                if pfx_tuples and any(len(rb.path) >= len(p) and rb.path[: len(p)] == p for p in pfx_tuples):
                    _add(rb.span.line)
                elif attr_set and any(seg in attr_set for seg in rb.path):
                    _add(rb.span.line)

        if ident_set or attr_set or str_subs:
            for node in walk(ast):
                if isinstance(node, Ident) and node.name in ident_set:
                    _add(node.span.line)
                elif isinstance(node, Select):
                    names = node.path.static_names() or ()
                    if attr_set and any(n in attr_set for n in names):
                        _add(node.span.line)
                    elif ident_set and any(n in ident_set for n in names):
                        _add(node.span.line)
                elif isinstance(node, StringLit) and str_subs:
                    for ln, ltxt in string_lines(node):
                        if any(sub in ltxt for sub in str_subs):
                            _add(ln)

    results.sort(key=lambda h: (h["file"], h["line"]))
    return results


# ---------------------------------------------------------------------------
# AST Diffing
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AstDiff:
    added: list[ResolvedBinding] = field(default_factory=list)
    removed: list[ResolvedBinding] = field(default_factory=list)
    changed: list[tuple[ResolvedBinding, ResolvedBinding]] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.changed)


def _index_leaf_bindings(text: str | None, file: Path | None) -> dict[tuple[str, ...], ResolvedBinding]:
    if not text or not text.strip():
        return {}
    expr, _ = parse_tolerant(text, filename=str(file or "<string>"))
    if expr is None:
        return {}
    out: dict[tuple[str, ...], ResolvedBinding] = {}
    for rb in resolve_bindings(expr, file=file, unwrap_mk=False, resolve_let=False):
        # Skip non-empty intermediate AttrSet containers so dotted `a.b = 1` and nested `a = { b = 1; }`
        # normalize to the exact same canonical binding map.
        if isinstance(rb.value, AttrSet) and (rb.value.bindings or rb.value.inherits):
            continue
        out[rb.path] = rb
    return out


def diff_files(before: str | None, after: str | None, *, file: Path | None = None) -> AstDiff:
    """Compare resolved bindings between two versions of a Nix file.

    Ignores comments, formatting, and whitespace-only edits. Reports added, removed,
    and structurally changed bindings (filtering out parent attrset noise when a
    more specific child binding explains the change).
    """
    b_map = _index_leaf_bindings(before, file)
    a_map = _index_leaf_bindings(after, file)

    added: list[ResolvedBinding] = []
    removed: list[ResolvedBinding] = []
    changed: list[tuple[ResolvedBinding, ResolvedBinding]] = []

    for path, a_rb in a_map.items():
        if path not in b_map:
            added.append(a_rb)
        elif not ast_equal(b_map[path].value, a_rb.value):
            changed.append((b_map[path], a_rb))

    for path, b_rb in b_map.items():
        if path not in a_map:
            removed.append(b_rb)

    # Filter out container AttrSet diffs when a child path under that container also changed,
    # unless the container itself changed type (e.g. AttrSet -> scalar) or became empty.
    all_diff_paths = {rb.path for rb in added} | {rb.path for rb in removed} | {b.path for b, _ in changed}

    def _has_child_diff(p: tuple[str, ...]) -> bool:
        n = len(p)
        return any(len(other) > n and other[:n] == p for other in all_diff_paths)

    filtered_changed = [
        (b, a)
        for b, a in changed
        if not (isinstance(b.value, AttrSet) and isinstance(a.value, AttrSet) and _has_child_diff(b.path))
    ]
    return AstDiff(added=added, removed=removed, changed=filtered_changed)
