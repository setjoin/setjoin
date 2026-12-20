#!/usr/bin/env python3
"""Shared O(n) Rust source scanner for comments, literals, and #[cfg(test)] scopes.

Used by:
  - scripts/guards/check-rust-unwrap-ratchet.py
  - scripts/ci/report-rust-changed-coverage.py
"""

from __future__ import annotations

import re
from bisect import bisect_right

CFG_TEST_INNER_RE = re.compile(r"^\s*cfg\s*\(\s*test\s*\)\s*$")
FUNCTION_SIGNATURE_RE = re.compile(r"\bfn\s+(?:r#)?[^\W\d]\w*\s*(?=[<(])")
SIGNATURE_DELIMITERS = {"(": ")", "[": "]", "{": "}", "<": ">"}
ITEM_HEADER_RE = re.compile(
    r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:(?:async|unsafe|const|extern|default)\s+)*"
    r"(?:fn|impl|trait|struct|enum|union|type)\b"
)
MACRO_RULES_NAME_RE = re.compile(r"(?:r#)?[^\W\d]\w*")
EXPRESSION_KEYWORDS = {
    "become",
    "break",
    "if",
    "in",
    "match",
    "return",
    "while",
    "yield",
}


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def strip_comments_and_literals(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces, preserving newlines.

    Preserving ``\n`` characters ensures every remaining code character keeps its
    exact 1-based line number from ``src``. Scans strictly in O(n) without tail slicing.
    """
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]

        # Line comment: // ...
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            out.append(" ")
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_start = -1
        if ch == "r" and (i == 0 or not _is_ident_char(src[i - 1])):
            raw_start = i + 1
        elif (
            ch in ("b", "c")
            and i + 1 < n
            and src[i + 1] == "r"
            and (i == 0 or not _is_ident_char(src[i - 1]))
        ):
            raw_start = i + 2
        if raw_start != -1:
            j = raw_start
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end = src.find(closing, j)
                end_pos = n if end == -1 else end + len(closing)
                nl_count = src.count("\n", j, end_pos)
                out.append(" " + ("\n" * nl_count) if nl_count else " ")
                i = end_pos
                continue

        # Normal / byte / C string literal: "...", b"...", c"..."
        str_quote = -1
        if ch == '"':
            str_quote = i
        elif (
            ch in ("b", "c")
            and i + 1 < n
            and src[i + 1] == '"'
            and (i == 0 or not _is_ident_char(src[i - 1]))
        ):
            str_quote = i + 1
        if str_quote != -1:
            out.append(" ")
            j = str_quote + 1
            while j < n:
                if src[j] == "\\":
                    if j + 1 < n and src[j + 1] == "\n":
                        out.append("\n")
                    elif j + 2 < n and src[j + 1] == "\r" and src[j + 2] == "\n":
                        out.append("\n")
                        j += 1
                    j += 2
                elif src[j] == "\n":
                    out.append("\n")
                    j += 1
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            i = j
            continue

        # Byte char literal: b'a', b'\n'
        if (
            ch == "b"
            and i + 1 < n
            and src[i + 1] == "'"
            and (i == 0 or not _is_ident_char(src[i - 1]))
        ):
            j = i + 2
            if j < n and src[j] == "\\":
                j += 2
                while j < n and src[j] != "'" and src[j] != "\n" and j - i <= 14:
                    j += 1
                if j < n and src[j] == "'":
                    j += 1
            elif j + 1 < n and src[j + 1] == "'" and src[j] not in ("\n", "\r", "'"):
                j += 2
            i = j
            out.append(" ")
            continue

        # Char literal vs lifetime ('a / 'static)
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 3
                while j < n and src[j] != "'" and src[j] != "\n" and j - i <= 14:
                    j += 1
                if j < n and src[j] == "'":
                    i = j + 1
                    out.append(" ")
                    continue
            elif (
                i + 2 < n and src[i + 2] == "'" and src[i + 1] not in ("\n", "\r", "'")
            ):
                i += 3
                out.append(" ")
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def _skip_ws(code: str, idx: int) -> int:
    n = len(code)
    while idx < n and code[idx].isspace():
        idx += 1
    return idx


def _skip_token_group(code: str, start: int) -> int:
    """Return the index after the matching delimiter of a token group."""
    opener = code[start]
    closer = SIGNATURE_DELIMITERS[opener]
    n = len(code)
    depth = 1
    i = start + 1
    while i < n and depth > 0:
        if code[i] == opener:
            depth += 1
        elif code[i] == closer:
            depth -= 1
        i += 1
    return i


def _is_cfg_test_inner(inside: str) -> bool:
    if CFG_TEST_INNER_RE.match(inside):
        return True
    stripped = re.sub(r"\s+", "", inside)
    if stripped.startswith("cfg(all(") and stripped.endswith("))"):
        inner = stripped[len("cfg(all(") : -2]
        depth = 0
        start = 0
        for idx, ch in enumerate(inner):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                if inner[start:idx] == "test":
                    return True
                start = idx + 1
        if inner[start:] == "test":
            return True
    return False


def _skip_attached_item(code: str, start: int) -> int:
    """Skip any chained ``#[...]`` attributes and the Rust item/stmt/field that follows."""
    n = len(code)
    i = _skip_ws(code, start)
    while i + 1 < n and code[i] == "#" and code[i + 1] == "[":
        i = _skip_token_group(code, i + 1)
        i = _skip_ws(code, i)

    item_header = ITEM_HEADER_RE.match(code, i) is not None
    parens = 0
    brackets = 0
    braces = 0
    angles = 0

    while i < n:
        ch = code[i]
        if ch == "(":
            parens += 1
        elif ch == ")":
            if parens > 0:
                parens -= 1
        elif ch == "[":
            brackets += 1
        elif ch == "]":
            if brackets > 0:
                brackets -= 1
        elif ch == "{":
            braces += 1
        elif ch == "}":
            if braces > 0:
                braces -= 1
                if not (braces or parens or brackets or angles):
                    nxt = _skip_ws(code, i + 1)
                    if code.startswith("else", nxt) and (
                        nxt + 4 == n or not _is_ident_char(code[nxt + 4])
                    ):
                        i = nxt + 4
                        continue
                    if nxt < n and code[nxt] == ";":
                        return nxt + 1
                    return i + 1
            elif parens == 0 and brackets == 0:
                # Trailing struct field / match arm without comma before closing ``}``
                return i
        elif not (parens or brackets or braces):
            if ch == "<" and item_header:
                angles += 1
            elif ch == ">" and angles and code[i - 1] != "-":
                angles -= 1
            elif not angles and (ch == ";" or (ch == "," and not item_header)):
                return i + 1
        i += 1
    return n


def _macro_group_start(code: str, bang: int) -> int:
    """Locate the token group after a macro bang, or return the end of the source."""
    end = bang
    while end > 0 and code[end - 1].isspace():
        end -= 1
    if end == 0 or not _is_ident_char(code[end - 1]):
        return len(code)

    name_start = end - 1
    while name_start > 0 and _is_ident_char(code[name_start - 1]):
        name_start -= 1
    macro_name = code[name_start:end]
    if macro_name in EXPRESSION_KEYWORDS and not code.endswith("r#", 0, name_start):
        return len(code)  # The bang is a unary operator after the keyword.

    start = _skip_ws(code, bang + 1)
    if macro_name == "macro_rules":
        name = MACRO_RULES_NAME_RE.match(code, start)
        if name is not None:
            start = _skip_ws(code, name.end())
    if start < len(code) and code[start] in "([{":
        return start
    return len(code)


def _iter_cfg_test_spans(
    code: str, *, exclude_macro_tokens: bool = False
) -> tuple[bool, list[tuple[int, int]]]:
    """Return test-only scope spans and optionally macro token groups."""
    spans: list[tuple[int, int]] = []
    n = len(code)
    i = 0
    closing: list[str] = []
    while i < n:
        ch = code[i]
        if ch == "!":
            group = _macro_group_start(code, i)
            if group < n:
                i = _skip_token_group(code, group)
                if exclude_macro_tokens:
                    spans.append((group, i))
                continue
        elif ch in "([{":
            closing.append(SIGNATURE_DELIMITERS[ch])
        elif closing and ch == closing[-1]:
            closing.pop()
        elif ch == "#":
            j = _skip_ws(code, i + 1)
            if j < n and code[j] == "!":
                k = _skip_ws(code, j + 1)
                if k < n and code[k] == "[":
                    end = _skip_token_group(code, k)
                    if (not closing or closing[-1] == "}") and _is_cfg_test_inner(
                        code[k + 1 : end - 1]
                    ):
                        if not closing:
                            return True, []
                        # Keep the enclosing closing brace and resume at it.
                        start = i
                        nested = 1
                        i = end
                        while i < n:
                            if code[i] == "{":
                                nested += 1
                            elif code[i] == "}":
                                nested -= 1
                                if nested == 0:
                                    break
                            i += 1
                        spans.append((start, i))
                        continue
                    i = end
                    continue
            elif j < n and code[j] == "[":
                end = _skip_token_group(code, j)
                if _is_cfg_test_inner(code[j + 1 : end - 1]):
                    item_end = _skip_attached_item(code, end)
                    spans.append((i, item_end))
                    i = item_end
                else:
                    i = end
                continue
        i += 1
    return False, spans


def strip_cfg_test(code: str, *, exclude_macro_tokens: bool = False) -> str:
    """Remove test-only scopes and optionally macro token groups."""
    whole_file, spans = _iter_cfg_test_spans(
        code, exclude_macro_tokens=exclude_macro_tokens
    )
    if whole_file:
        return ""
    if not spans:
        return code
    out: list[str] = []
    cursor = 0
    for start, end in spans:
        if start > cursor:
            out.append(code[cursor:start])
        out.append(" ")
        cursor = end
    if cursor < len(code):
        out.append(code[cursor:])
    return "".join(out)


def has_function_definitions(source_text: str) -> bool:
    """Check for a Rust function body outside test-only scopes and macro arguments."""
    code = strip_cfg_test(
        strip_comments_and_literals(source_text), exclude_macro_tokens=True
    )
    for match in FUNCTION_SIGNATURE_RE.finditer(code):
        closing: list[str] = []
        for idx in range(match.end(), len(code)):
            ch = code[idx]
            if not closing and ch == "{":
                return True
            if not closing and ch in ";)}]":
                break
            # Rust generic delimiters only matter outside nested token trees.
            if ch in "([{" or (ch == "<" and (not closing or closing[-1] == ">")):
                closing.append(SIGNATURE_DELIMITERS[ch])
            elif closing and ch == closing[-1] and (ch != ">" or code[idx - 1] != "-"):
                closing.pop()
    return False


def find_cfg_test_lines(source_text: str) -> set[int]:
    """Return 1-based line numbers belonging to ``#[cfg(test)]`` items in Rust source."""
    if "#" not in source_text or "cfg" not in source_text or "test" not in source_text:
        return set()

    code = strip_comments_and_literals(source_text)
    whole_file, spans = _iter_cfg_test_spans(code)
    if whole_file:
        return set(range(1, len(source_text.splitlines()) + 1))
    if not spans:
        return set()

    line_starts = [0]
    for idx, ch in enumerate(code):
        if ch == "\n":
            line_starts.append(idx + 1)

    excluded: set[int] = set()
    for start, end in spans:
        last = end - 1
        while last > start and code[last].isspace():
            last -= 1
        start_line = bisect_right(line_starts, start)
        end_line = bisect_right(line_starts, last)
        excluded.update(range(start_line, end_line + 1))
    return excluded
