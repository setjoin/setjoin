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


def _parse_attr_bracket(code: str, open_bracket: int) -> int:
    """Given index of ``[`` in ``#[...]`` or ``#![...]``, return index after matching ``]``."""
    n = len(code)
    depth = 1
    i = open_bracket + 1
    while i < n and depth > 0:
        if code[i] == "[":
            depth += 1
        elif code[i] == "]":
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
        i = _parse_attr_bracket(code, i + 1)
        i = _skip_ws(code, i)

    parens = 0
    brackets = 0
    braces = 0
    seen_brace = False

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
            seen_brace = True
        elif ch == "}":
            if braces > 0:
                braces -= 1
                if braces == 0 and seen_brace and parens == 0 and brackets == 0:
                    nxt = _skip_ws(code, i + 1)
                    if code.startswith("else", nxt) and (
                        nxt + 4 == n or not _is_ident_char(code[nxt + 4])
                    ):
                        seen_brace = False
                        i = nxt + 4
                        continue
                    if nxt < n and code[nxt] == ";":
                        return nxt + 1
                    return i + 1
            elif parens == 0 and brackets == 0:
                # Trailing struct field / match arm without comma before closing ``}``
                return i
        elif ch in (";", ",") and parens == 0 and brackets == 0 and braces == 0:
            return i + 1
        i += 1
    return n


def _iter_cfg_test_spans(code: str) -> tuple[bool, list[tuple[int, int]]]:
    """Return ``(whole_file_is_cfg_test, [(start_idx, end_idx), ...])`` for ``code``."""
    spans: list[tuple[int, int]] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i] == "#":
            j = _skip_ws(code, i + 1)
            if j < n and code[j] == "!":
                k = _skip_ws(code, j + 1)
                if k < n and code[k] == "[":
                    end = _parse_attr_bracket(code, k)
                    if _is_cfg_test_inner(code[k + 1 : end - 1]):
                        return True, []
            elif j < n and code[j] == "[":
                end = _parse_attr_bracket(code, j)
                if _is_cfg_test_inner(code[j + 1 : end - 1]):
                    item_end = _skip_attached_item(code, end)
                    spans.append((i, item_end))
                    i = item_end
                    continue
        i += 1
    return False, spans


def strip_cfg_test(code: str) -> str:
    """Remove ``#![cfg(test)]`` files and ``#[cfg(test)]`` items/modules/fields."""
    whole_file, spans = _iter_cfg_test_spans(code)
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
