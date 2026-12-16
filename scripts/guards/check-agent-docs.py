#!/usr/bin/env python3
"""Offline link and GitHub-compatible heading anchor guard for AGENTS and DOX docs."""

from __future__ import annotations

import argparse
import html
import io
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse
from collections import Counter
from collections.abc import Mapping
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from pathlib import Path

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "build",
        "dist",
        "target",
        "test-results",
        "coverage",
        ".cache",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        ".tox",
        ".svelte-kit",
        ".next",
        ".nuxt",
        ".turbo",
        ".gradle",
        ".build",
        "Pods",
    }
)
EXCLUDED_TREES = frozenset({".claude/worktrees", ".codex/worktrees"})
FROZEN_PREFIXES = ("docs/archive/", "handover")

HOT_EXACT = frozenset(
    {
        "AGENTS.md",
        "CONTRIBUTING.md",
        "docs/guides/TASK_EXECUTION_AND_CLEANUP.md",
        "docs/guides/VERIFICATION_COMMANDS.md",
    }
)

URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]+:")
WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:(?:[\\/]|$)")
LINE_ANCHOR_RE = re.compile(r"^L\d+(-L\d+)?$")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
ATX_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$")
SETEXT_UNDERLINE_RE = re.compile(r"^[ \t]{0,3}(=+|-+)[ \t]*$")
THEMATIC_BREAK_RE = re.compile(
    r"^[ \t]{0,3}(?:(-[ \t]*){3,}|(\*[ \t]*){3,}|(_[ \t]*){3,})$"
)
NON_PARAGRAPH_START_RE = re.compile(
    r"^[ \t]*(?:#{1,6}(?:[ \t]|$)|>|[-*+][ \t]|\d+[.)][ \t]|```|~~~|\|)"
)
YAML_KEY_RE = re.compile(r"^[A-Za-z0-9_.\"-]+[ \t]*:(?:[ \t]|$)")
UNORDERED_LIST_RE = re.compile(r"^([-*+])(?:([ \t]+)(.*)|$)$")
ORDERED_LIST_RE = re.compile(r"^(\d{1,9})([.)])(?:([ \t]+)(.*)|$)$")
HTML_ATTR_ID_RE = re.compile(r'<[a-zA-Z][^>]*\bid\s*=\s*(?:"([^"]+)"|\'([^\']+)\')')
HTML_A_NAME_RE = re.compile(
    r'<a\b[^>]*\bname\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', re.IGNORECASE
)
HTML_TAG_RE = re.compile(r"<[^>]+>")
BACKSLASH_PUNCT_RE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")
CLOSING_HASHES_RE = re.compile(r"(?:^|[ \t]+)#+[ \t]*$")
ASCII_PUNCT = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")


@dataclass(frozen=True)
class LinkOccurrence:
    line: int
    col: int
    raw_target: str
    parsed_target: str
    is_image: bool = False


@dataclass(frozen=True)
class Finding:
    tier: str  # "mandatory" or "expanded"
    source: str
    line: int
    col: int
    raw_target: str
    kind: str  # "missing-file", "missing-anchor", "escapes-root", "invalid-path", "unreadable"
    reason: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.source, self.raw_target, self.kind)


def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def is_excluded_path(rel_posix: str) -> bool:
    if not rel_posix:
        return True
    parts = rel_posix.split("/")
    if any(part in EXCLUDED_DIRS for part in parts):
        return True
    for tree in EXCLUDED_TREES:
        if rel_posix == tree or rel_posix.startswith(tree + "/"):
            return True
    return False


def is_frozen_source(rel_posix: str) -> bool:
    return any(rel_posix.startswith(prefix) for prefix in FROZEN_PREFIXES)


def is_hot_doc(rel_posix: str) -> bool:
    if rel_posix in HOT_EXACT:
        return True
    if rel_posix.endswith("/AGENTS.md"):
        return True
    return rel_posix.startswith("docs/agents/") and rel_posix.endswith(".md")


def is_dox_filename(name: str, *, case_sensitive: bool = True) -> bool:
    if case_sensitive:
        return name == "DOX.md" or name.endswith(".DOX.md")
    low = name.lower()
    return low == "dox.md" or low.endswith(".dox.md")


def is_dox_doc(rel_posix: str) -> bool:
    return is_dox_filename(rel_posix.rsplit("/", 1)[-1], case_sensitive=True)


def classify_target_role(file_part_decoded: str) -> str | None:
    """Return 'agents', 'dox', or None for candidate incoming target classification."""
    if not file_part_decoded:
        return None
    name = re.split(r"[/\\]", file_part_decoded)[-1]
    if name.lower() == "agents.md":
        return "agents"
    if is_dox_filename(name, case_sensitive=False):
        return "dox"
    return None


def is_external_uri(target: str) -> bool:
    if target.startswith("//"):
        return True
    if WINDOWS_DRIVE_RE.match(target):
        return False
    return bool(URI_SCHEME_RE.match(target))


def _split_blockquote_prefix(
    line: str, max_depth: int | None = None
) -> tuple[int, str, int]:
    """Strip up to max_depth blockquote markers, returning (depth, remainder, start_col)."""
    depth = 0
    pos = 0
    n = len(line)
    while pos < n and (max_depth is None or depth < max_depth):
        idx = pos
        while idx < n and line[idx] in (" ", "\t") and (idx - pos) < 4:
            idx += 1
        if idx < n and line[idx] == ">":
            depth += 1
            pos = idx + 1
            if pos < n and line[pos] in (" ", "\t"):
                pos += 1
        else:
            break
    return depth, line[pos:], pos + 1


def _leading_columns(text: str, start_col: int = 0) -> tuple[int, int]:
    """Return (expanded_column_width, char_index) of leading spaces/tabs."""
    col = start_col
    idx = 0
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch == " ":
            col += 1
        elif ch == "\t":
            col += 4 - (col % 4)
        else:
            break
        idx += 1
    return col - start_col, idx


def _strip_columns(text: str, target_cols: int) -> str | None:
    """Strip target_cols leading columns (tab-expanded). Return None if dedented."""
    if not text.strip():
        return ""
    if target_cols <= 0:
        return text
    col = 0
    idx = 0
    n = len(text)
    while idx < n and col < target_cols:
        ch = text[idx]
        if ch == " ":
            col += 1
            idx += 1
        elif ch == "\t":
            next_col = col + (4 - (col % 4))
            if next_col > target_cols:
                return (" " * (next_col - target_cols)) + text[idx + 1 :]
            col = next_col
            idx += 1
        else:
            return None
    return text[idx:]


def _consume_list_markers(line: str, list_indents: list[int]) -> tuple[list[int], str]:
    """Consume list markers at allowed indents, returning (updated_indents, content_line)."""
    indents = list(list_indents)
    cur = line
    cur_col = 0
    while True:
        base_indent = indents[-1] if indents else 0
        rel_cols, idx = _leading_columns(cur, start_col=cur_col)
        lead_cols = cur_col + rel_cols
        if lead_cols < base_indent or (lead_cols - base_indent) > 3:
            break
        rest = cur[idx:]
        m_ul = UNORDERED_LIST_RE.match(rest)
        m_ol = None if m_ul else ORDERED_LIST_RE.match(rest)
        if m_ul:
            marker_width = 1
            ws = m_ul.group(2) or ""
            after_ws = m_ul.group(3) or ""
        elif m_ol:
            marker_width = len(m_ol.group(1)) + 1
            ws = m_ol.group(3) or ""
            after_ws = m_ol.group(4) or ""
        else:
            break

        marker_end_col = lead_cols + marker_width
        if not ws:
            indents.append(marker_end_col + 1)
            cur = ""
            break
        ws_cols, _ = _leading_columns(ws, start_col=marker_end_col)
        if not after_ws.strip():
            indents.append(marker_end_col + 1)
            cur = ""
            break
        if ws_cols >= 5:
            # Indented code inside list item: 1 space belongs to marker, >=4 stay on content.
            indents.append(marker_end_col + 1)
            extra = ws_cols - 1
            cur = (" " * extra) + after_ws
            break
        next_indent = marker_end_col + ws_cols
        indents.append(next_indent)
        cur = after_ws
        cur_col = next_indent
    return indents, cur


class FenceTracker:
    """CommonMark-aligned tracker for fenced code blocks inside blockquotes and lists."""

    def __init__(self) -> None:
        self.fence: tuple[str, int, int, int] | None = None
        self.bq_depth = 0
        self.list_indents: list[int] = []

    def step(self, raw_line: str) -> tuple[bool, str, int]:
        """Advance one line.

        Returns (skip_line, content_line, start_col_in_raw_line).
        For non-fence lines, content_line preserves original indentation after blockquotes
        so source line/column coordinates stay exact.
        """
        if self.fence is not None:
            fence_char, fence_len, fence_bq, fence_indent = self.fence
            stripped_depth, inner, start_col = _split_blockquote_prefix(
                raw_line, max_depth=fence_bq
            )
            if stripped_depth < fence_bq:
                self.fence = None
                self.list_indents = []
                self.bq_depth = stripped_depth
            elif not inner.strip():
                return True, "", start_col
            else:
                fence_inner = _strip_columns(inner, fence_indent)
                if fence_inner is None:
                    # Dedented out of enclosing list item -> closes fence, reprocess line.
                    self.fence = None
                    lead_cols, _ = _leading_columns(inner)
                    while self.list_indents and lead_cols < self.list_indents[-1]:
                        self.list_indents.pop()
                else:
                    close_pat = (
                        rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$"
                    )
                    if re.match(close_pat, fence_inner):
                        self.fence = None
                    return True, "", start_col

        bq_depth, inner, start_col = _split_blockquote_prefix(raw_line)
        if bq_depth != self.bq_depth:
            self.bq_depth = bq_depth
            self.list_indents = []

        if not inner.strip():
            return False, inner, start_col

        lead_cols, _ = _leading_columns(inner)
        while self.list_indents and lead_cols < self.list_indents[-1]:
            self.list_indents.pop()

        new_indents, after_markers = _consume_list_markers(inner, self.list_indents)
        if len(new_indents) > len(self.list_indents):
            self.list_indents = new_indents
            candidate = after_markers
            fence_indent = new_indents[-1]
        elif self.list_indents:
            fence_indent = self.list_indents[-1]
            stripped = _strip_columns(inner, fence_indent)
            candidate = stripped if stripped is not None else inner
        else:
            fence_indent = 0
            candidate = inner

        m = FENCE_OPEN_RE.match(candidate)
        if m:
            marker, info = m.group(1), m.group(2)
            if not (marker[0] == "`" and "`" in info):
                self.fence = (marker[0], len(marker), bq_depth, fence_indent)
                return True, "", start_col

        return False, inner, start_col


def _is_escaped(text: str, index: int) -> bool:
    backslashes = 0
    pos = index - 1
    while pos >= 0 and text[pos] == "\\":
        backslashes += 1
        pos -= 1
    return (backslashes % 2) == 1


def _skip_inline_code(text: str, start: int) -> int:
    """Given text[start] == '`', return index right after closing ticks or past opening run."""
    end = start
    n = len(text)
    while end < n and text[end] == "`":
        end += 1
    tick_len = end - start
    pos = end
    while pos < n:
        if text[pos] == "`":
            run_end = pos
            while run_end < n and text[run_end] == "`":
                run_end += 1
            if (run_end - pos) == tick_len:
                return run_end
            pos = run_end
        else:
            pos += 1
    return end


def _mask_inline_code_preserve_newlines(text: str) -> str:
    """Replace closed inline code spans with spaces (preserving newlines)."""
    chars = list(text)
    pos = 0
    n = len(chars)
    while pos < n:
        ch = chars[pos]
        if ch == "\\" and pos + 1 < n and chars[pos + 1] in ASCII_PUNCT:
            pos += 2
            continue
        if ch == "`":
            run_end = pos
            while run_end < n and chars[run_end] == "`":
                run_end += 1
            end = _skip_inline_code(text, pos)
            if end > run_end:
                for idx in range(pos, end):
                    if chars[idx] != "\n":
                        chars[idx] = " "
                pos = end
            else:
                pos = run_end
            continue
        pos += 1
    return "".join(chars)


def _find_closing_bracket(text: str, open_idx: int) -> int:
    """Find matching ']' for '[' at open_idx, respecting escapes and inline code."""
    depth = 1
    pos = open_idx + 1
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n and text[pos + 1] in ASCII_PUNCT:
            pos += 2
            continue
        if ch == "`":
            pos = _skip_inline_code(text, pos)
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return -1


def _skip_optional_title_to_paren(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t", "\r", "\n"):
        pos += 1
    if pos >= n:
        return -1
    if text[pos] == ")":
        return pos
    quote = text[pos]
    if quote not in ('"', "'", "("):
        return -1
    end_quote = ")" if quote == "(" else quote
    pos += 1
    while pos < n:
        if text[pos] == "\\" and pos + 1 < n and text[pos + 1] in ASCII_PUNCT:
            pos += 2
            continue
        if text[pos] == end_quote:
            pos += 1
            break
        pos += 1
    else:
        return -1
    while pos < n and text[pos] in (" ", "\t", "\r", "\n"):
        pos += 1
    if pos < n and text[pos] == ")":
        return pos
    return -1


def _parse_link_destination(text: str, paren_idx: int) -> tuple[str, str, int] | None:
    """Parse (...) destination starting at '('.

    Returns (raw_dest, parsed_dest, next_idx) or None if malformed.
    """
    n = len(text)
    pos = paren_idx + 1
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    if pos < n and text[pos] == "\n":
        pos += 1
        while pos < n and text[pos] in (" ", "\t"):
            pos += 1
    if pos >= n:
        return None
    if text[pos] == ")":
        return "", "", pos + 1

    if text[pos] == "<":
        pos += 1
        raw_start = pos
        parsed_chars: list[str] = []
        while pos < n:
            ch = text[pos]
            if ch == "\n":
                return None
            if ch == "\\" and pos + 1 < n and text[pos + 1] in ASCII_PUNCT:
                parsed_chars.append(text[pos + 1])
                pos += 2
                continue
            if ch == ">":
                raw_dest = text[raw_start:pos].strip()
                pos += 1
                break
            parsed_chars.append(ch)
            pos += 1
        else:
            return None
        parsed_dest = "".join(parsed_chars).strip()
        close_idx = _skip_optional_title_to_paren(text, pos)
        if close_idx < 0:
            return None
        return raw_dest, parsed_dest, close_idx + 1

    paren_depth = 0
    raw_start = pos
    parsed_chars = []
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n and text[pos + 1] in ASCII_PUNCT:
            parsed_chars.append(text[pos + 1])
            pos += 2
            continue
        if ch in (" ", "\t", "\n"):
            break
        if ch == "(":
            paren_depth += 1
            parsed_chars.append(ch)
        elif ch == ")":
            if paren_depth == 0:
                raw_dest = text[raw_start:pos]
                return raw_dest, "".join(parsed_chars), pos + 1
            paren_depth -= 1
            parsed_chars.append(ch)
        else:
            parsed_chars.append(ch)
        pos += 1

    raw_dest = text[raw_start:pos]
    close_idx = _skip_optional_title_to_paren(text, pos)
    if close_idx < 0:
        return None
    return raw_dest, "".join(parsed_chars), close_idx + 1


def _normalize_ref_label(label: str) -> str:
    return re.sub(r"[ \t\r\n]+", " ", label.strip()).casefold()


def _consume_ref_title(text: str, pos: int) -> int | None:
    """Parse a single-line link reference title at pos; return end index or None."""
    n = len(text)
    if pos >= n:
        return None
    opener = text[pos]
    if opener == '"':
        closer = '"'
    elif opener == "'":
        closer = "'"
    elif opener == "(":
        closer = ")"
    else:
        return None

    cur = pos + 1
    while cur < n:
        ch = text[cur]
        if ch == "\\" and cur + 1 < n and text[cur + 1] in ASCII_PUNCT:
            cur += 2
            continue
        if opener == "(" and ch == "(":
            return None
        if ch == closer:
            return cur + 1
        cur += 1
    return None


def _is_standalone_ref_title(line: str) -> bool:
    """Return True if line holds only a single-line link reference title."""
    stripped = line.strip()
    if not stripped:
        return False
    end = _consume_ref_title(stripped, 0)
    return end is not None and end == len(stripped)


def _parse_ref_def_line(rest: str) -> tuple[tuple[str, str], bool] | None:
    """Parse destination and optional single-line title of a link reference definition."""
    rest = rest.strip()
    if not rest:
        return None
    if rest.startswith("<"):
        pos = 1
        n = len(rest)
        end = -1
        while pos < n:
            ch = rest[pos]
            if ch == "\\" and pos + 1 < n and rest[pos + 1] in ASCII_PUNCT:
                pos += 2
                continue
            if ch == "<":
                return None
            if ch == ">":
                end = pos
                break
            pos += 1
        if end < 0:
            return None
        raw_dest = rest[1:end].strip()
        parsed_dest = BACKSLASH_PUNCT_RE.sub(r"\1", raw_dest)
        tail = rest[end + 1 :]
    else:
        raw_chars: list[str] = []
        parsed_chars: list[str] = []
        pos = 0
        n = len(rest)
        paren_depth = 0
        while pos < n:
            ch = rest[pos]
            if ch in (" ", "\t"):
                break
            if ord(ch) < 32 or ord(ch) == 127:
                return None
            if ch == "\\" and pos + 1 < n and rest[pos + 1] in ASCII_PUNCT:
                raw_chars.append(rest[pos : pos + 2])
                parsed_chars.append(rest[pos + 1])
                pos += 2
                continue
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth == 0:
                    return None
                paren_depth -= 1
            raw_chars.append(ch)
            parsed_chars.append(ch)
            pos += 1
        if not parsed_chars or paren_depth != 0:
            return None
        raw_dest = "".join(raw_chars)
        parsed_dest = "".join(parsed_chars)
        tail = rest[pos:]

    if not tail:
        return (raw_dest, parsed_dest), False
    if tail[0] not in (" ", "\t"):
        return None
    title_start = 0
    while title_start < len(tail) and tail[title_start] in (" ", "\t"):
        title_start += 1
    if title_start >= len(tail):
        return (raw_dest, parsed_dest), False
    title_end = _consume_ref_title(tail, title_start)
    if title_end is None or tail[title_end:].strip():
        return None
    return (raw_dest, parsed_dest), True


def _iter_outside_fences(text: str) -> list[tuple[int, str, int, bool]]:
    """Return list of (1_based_lineno, content_line, start_col, is_fence_break)."""
    out: list[tuple[int, str, int, bool]] = []
    tracker = FenceTracker()
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        skip_line, inner, start_col = tracker.step(raw_line)
        if skip_line:
            out.append((lineno, "", 1, True))
        else:
            out.append((lineno, inner, start_col, False))
    return out


def _extract_chunk_ref_defs(
    chunk: list[tuple[int, str, int]],
) -> tuple[dict[str, tuple[str, str]], list[tuple[int, str, int]]]:
    """Collect single- and two-line reference definitions from one code-masked chunk."""
    joined = "\n".join(line for _, line, _ in chunk)
    masked_lines = _mask_inline_code_preserve_newlines(joined).splitlines()
    ref_defs: dict[str, tuple[str, str]] = {}
    consumed: set[int] = set()
    idx = 0
    while idx < len(chunk):
        m = re.match(r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(.*)$", masked_lines[idx])
        if not m or m.group(1).startswith("^"):
            idx += 1
            continue
        label = m.group(1)
        rest = m.group(2).strip()
        if rest:
            parsed = _parse_ref_def_line(rest)
            if parsed is not None:
                dest_pair, has_title = parsed
                ref_defs.setdefault(_normalize_ref_label(label), dest_pair)
                consumed.add(idx)
                if (
                    not has_title
                    and idx + 1 < len(chunk)
                    and _is_standalone_ref_title(masked_lines[idx + 1])
                ):
                    consumed.add(idx + 1)
                    idx += 2
                    continue
                idx += 1
                continue
        elif idx + 1 < len(chunk):
            parsed = _parse_ref_def_line(masked_lines[idx + 1])
            if parsed is not None:
                dest_pair, has_title = parsed
                ref_defs.setdefault(_normalize_ref_label(label), dest_pair)
                consumed.add(idx)
                consumed.add(idx + 1)
                if (
                    not has_title
                    and idx + 2 < len(chunk)
                    and _is_standalone_ref_title(masked_lines[idx + 2])
                ):
                    consumed.add(idx + 2)
                    idx += 3
                    continue
                idx += 2
                continue
        idx += 1

    remaining = [item for i, item in enumerate(chunk) if i not in consumed]
    return ref_defs, remaining


def _scan_links_span(
    joined: str,
    start: int,
    end: int,
    pos_map: list[tuple[int, int]],
    ref_defs: dict[str, tuple[str, str]],
) -> list[LinkOccurrence]:
    """Scan [start, end) of joined chunk for inline and reference links/images."""
    links: list[LinkOccurrence] = []
    pos = start
    while pos < end:
        ch = joined[pos]
        if ch == "\\" and pos + 1 < end and joined[pos + 1] in ASCII_PUNCT:
            pos += 2
            continue
        if ch == "`":
            pos = _skip_inline_code(joined, pos)
            continue

        is_image = (
            ch == "!"
            and pos + 1 < end
            and joined[pos + 1] == "["
            and not _is_escaped(joined, pos)
        )
        if is_image or (ch == "[" and not _is_escaped(joined, pos)):
            open_b = pos + 1 if is_image else pos
            close_b = _find_closing_bracket(joined, open_b)
            if close_b != -1 and close_b < end:
                lineno, col = pos_map[pos]
                candidate: tuple[str, str, int] | None = None
                if close_b + 1 < end and joined[close_b + 1] == "(":
                    parsed = _parse_link_destination(joined, close_b + 1)
                    if parsed is not None and parsed[2] <= end:
                        candidate = parsed
                elif close_b + 1 < end and joined[close_b + 1] == "[":
                    close_r = _find_closing_bracket(joined, close_b + 1)
                    if close_r != -1 and close_r < end:
                        ref_text = joined[close_b + 2 : close_r]
                        ref_key = _normalize_ref_label(
                            ref_text
                            if ref_text.strip()
                            else joined[open_b + 1 : close_b]
                        )
                        if ref_key in ref_defs:
                            raw_d, parsed_d = ref_defs[ref_key]
                            candidate = (raw_d, parsed_d, close_r + 1)
                else:
                    ref_key = _normalize_ref_label(joined[open_b + 1 : close_b])
                    if ref_key in ref_defs:
                        raw_d, parsed_d = ref_defs[ref_key]
                        candidate = (raw_d, parsed_d, close_b + 1)

                if candidate is not None:
                    raw_d, parsed_d, next_pos = candidate
                    if not is_image and "[" in joined[open_b + 1 : close_b]:
                        inner_items = _scan_links_span(
                            joined, open_b + 1, close_b, pos_map, ref_defs
                        )
                        if any(not item.is_image for item in inner_items):
                            pos += 1
                            continue
                        links.extend(inner_items)
                    if parsed_d:
                        links.append(
                            LinkOccurrence(
                                lineno, col, raw_d, parsed_d, is_image=is_image
                            )
                        )
                    pos = next_pos
                    continue
            pos += 2 if is_image else 1
            continue
        pos += 1
    return links


def _collect_ref_defs_and_chunks(
    text: str,
) -> tuple[dict[str, tuple[str, str]], list[list[tuple[int, str, int]]]]:
    """Collect document-wide link reference definitions and remaining non-def chunks."""
    outside_lines = _iter_outside_fences(text)

    raw_chunks: list[list[tuple[int, str, int]]] = []
    cur_chunk: list[tuple[int, str, int]] = []
    for lineno, line, start_col, is_break in outside_lines:
        if is_break or not line.strip():
            if cur_chunk:
                raw_chunks.append(cur_chunk)
                cur_chunk = []
            continue
        if ATX_HEADING_RE.match(line):
            if cur_chunk:
                raw_chunks.append(cur_chunk)
                cur_chunk = []
            raw_chunks.append([(lineno, line, start_col)])
            continue
        cur_chunk.append((lineno, line, start_col))
    if cur_chunk:
        raw_chunks.append(cur_chunk)

    ref_defs: dict[str, tuple[str, str]] = {}
    chunks: list[list[tuple[int, str, int]]] = []
    for raw_chunk in raw_chunks:
        chunk_defs, remaining = _extract_chunk_ref_defs(raw_chunk)
        for k, v in chunk_defs.items():
            ref_defs.setdefault(k, v)
        if remaining:
            chunks.append(remaining)
    return ref_defs, chunks


def extract_links(text: str) -> list[LinkOccurrence]:
    """Extract inline and reference-style links/images across paragraph boundaries.

    Excludes fenced code blocks (including inside lists and blockquotes) and inline
    code spans (including multiline spans within a paragraph).
    """
    ref_defs, chunks = _collect_ref_defs_and_chunks(text)

    links: list[LinkOccurrence] = []
    for chunk in chunks:
        joined = "\n".join(line for _, line, _ in chunk)
        pos_map: list[tuple[int, int]] = []
        for lineno, line, start_col in chunk:
            for offset in range(len(line)):
                pos_map.append((lineno, start_col + offset))
            pos_map.append((lineno, start_col + len(line)))
        pos_map.pop()
        links.extend(_scan_links_span(joined, 0, len(joined), pos_map, ref_defs))
    return links


def _unwrap_heading_links(
    text: str, ref_defs: Mapping[str, tuple[str, str]] | None = None
) -> str:
    """Unwrap inline and defined reference Markdown links/images inside headings."""
    active_refs = ref_defs or {}
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n and text[pos + 1] in ASCII_PUNCT:
            out.append(text[pos : pos + 2])
            pos += 2
            continue
        is_image = (
            ch == "!"
            and pos + 1 < n
            and text[pos + 1] == "["
            and not _is_escaped(text, pos)
        )
        if is_image or (ch == "[" and not _is_escaped(text, pos)):
            open_b = pos + 1 if is_image else pos
            close_b = _find_closing_bracket(text, open_b)
            if close_b != -1:
                inner_label = text[open_b + 1 : close_b]
                if close_b + 1 < n and text[close_b + 1] == "(":
                    parsed = _parse_link_destination(text, close_b + 1)
                    if parsed is not None:
                        out.append(_unwrap_heading_links(inner_label, active_refs))
                        pos = parsed[2]
                        continue
                if close_b + 1 < n and text[close_b + 1] == "[":
                    close_r = _find_closing_bracket(text, close_b + 1)
                    if close_r != -1:
                        ref_text = text[close_b + 2 : close_r]
                        ref_key = _normalize_ref_label(
                            ref_text if ref_text.strip() else inner_label
                        )
                        if ref_key in active_refs:
                            out.append(_unwrap_heading_links(inner_label, active_refs))
                            pos = close_r + 1
                            continue
            out.append("![" if is_image else "[")
            pos += 2 if is_image else 1
            continue
        out.append(ch)
        pos += 1
    return "".join(out)


def _strip_heading_markdown(
    raw_heading: str, ref_defs: Mapping[str, tuple[str, str]] | None = None
) -> str:
    """Convert inline Markdown inside a heading into visible text for GitHub slugging."""
    code_tokens: list[str] = []
    out: list[str] = []
    pos = 0
    n = len(raw_heading)
    while pos < n:
        if raw_heading[pos] == "`" and not _is_escaped(raw_heading, pos):
            end = _skip_inline_code(raw_heading, pos)
            tick_end = pos
            while tick_end < n and raw_heading[tick_end] == "`":
                tick_end += 1
            tick_len = tick_end - pos
            if end > tick_end and raw_heading[end - tick_len : end] == "`" * tick_len:
                code_content = raw_heading[tick_end : end - tick_len]
                token_idx = len(code_tokens)
                code_tokens.append(code_content)
                out.append(f"\ue000{token_idx}\ue001")
            else:
                out.append(raw_heading[pos:end])
            pos = end
        else:
            out.append(raw_heading[pos])
            pos += 1

    text = _unwrap_heading_links("".join(out), ref_defs)
    text = HTML_TAG_RE.sub("", text)
    text = BACKSLASH_PUNCT_RE.sub(r"\1", text)
    text = text.replace("**", "").replace("~~", "").replace("*", "")
    text = re.sub(r"(?<![\w])__|__(?![\w])", "", text)
    text = re.sub(r"(?<![\w])_|_(?![\w])", "", text)
    text = html.unescape(text)
    for idx, literal in enumerate(code_tokens):
        text = text.replace(f"\ue000{idx}\ue001", literal)
    return text


def github_slug(
    raw_heading: str, ref_defs: Mapping[str, tuple[str, str]] | None = None
) -> str:
    visible = _strip_heading_markdown(raw_heading, ref_defs).strip().lower()
    out: list[str] = []
    for ch in visible:
        if ch in (" ", "-"):
            out.append("-")
        elif ch == "_" or unicodedata.category(ch)[0] in ("L", "M", "N"):
            out.append(ch)
    return "".join(out)


def _frontmatter_end_index(lines: list[str]) -> int:
    """Return line index after closing YAML frontmatter delimiter, or 0 if not frontmatter."""
    if not lines or lines[0].strip() != "---":
        return 0
    saw_mapping = False
    for idx in range(1, len(lines)):
        stripped = lines[idx].strip()
        if stripped in ("---", "..."):
            return idx + 1 if saw_mapping else 0
        if ATX_HEADING_RE.match(lines[idx]):
            return 0
        if YAML_KEY_RE.match(lines[idx]):
            saw_mapping = True
    return 0


def extract_anchors(text: str) -> tuple[set[str], set[str]]:
    """Return (heading_slugs, explicit_html_ids) from Markdown document text."""
    ref_defs, _ = _collect_ref_defs_and_chunks(text)
    seen: dict[str, int] = {}
    used: set[str] = set()
    html_ids: set[str] = set()
    tracker = FenceTracker()
    lines = text.splitlines()
    prev_plain_line: str | None = None
    start_idx = _frontmatter_end_index(lines)

    def add_heading(raw_title: str) -> None:
        base = github_slug(raw_title, ref_defs)
        idx = seen.get(base, 0)
        cand = base if idx == 0 else f"{base}-{idx}"
        while cand in used:
            idx += 1
            cand = f"{base}-{idx}"
        seen[base] = idx + 1
        used.add(cand)

    outside_for_html: list[str] = []
    for raw_line in lines[start_idx:]:
        skip_line, line, _ = tracker.step(raw_line)
        if skip_line:
            prev_plain_line = None
            outside_for_html.append("")
            continue
        outside_for_html.append(line)

        hm = ATX_HEADING_RE.match(line)
        if hm:
            raw_title = CLOSING_HASHES_RE.sub("", (hm.group(2) or "").strip())
            add_heading(raw_title)
            prev_plain_line = None
            continue

        if prev_plain_line is not None and SETEXT_UNDERLINE_RE.match(line):
            add_heading(prev_plain_line)
            prev_plain_line = None
            continue

        if (
            line.strip()
            and not NON_PARAGRAPH_START_RE.match(line)
            and not THEMATIC_BREAK_RE.match(line)
        ):
            prev_plain_line = line.strip()
        else:
            prev_plain_line = None

    para_lines: list[str] = []
    for line in [*outside_for_html, ""]:
        if not line.strip():
            if para_lines:
                masked_block = _mask_inline_code_preserve_newlines(
                    "\n".join(para_lines)
                )
                for m in HTML_ATTR_ID_RE.finditer(masked_block):
                    val = m.group(1) or m.group(2)
                    if val:
                        html_ids.add(val)
                for m in HTML_A_NAME_RE.finditer(masked_block):
                    val = m.group(1) or m.group(2)
                    if val:
                        html_ids.add(val)
                para_lines = []
        else:
            para_lines.append(line)

    return used, html_ids


def _git_bytes(
    root: Path, *args: str, check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        check=check,
    )


class RepoSnapshot:
    """Read-only view of Markdown files, exact-cased paths, and anchors."""

    def __init__(self) -> None:
        self._anchors: dict[str, tuple[set[str], set[str]]] = {}

    def active_md_files(self) -> list[str]:
        raise NotImplementedError

    def read_text(self, rel_posix: str) -> str | None:
        raise NotImplementedError

    def path_exists(self, rel_posix: str) -> tuple[bool, bool, str | None]:
        """Return (is_file, is_dir, error_kind_if_invalid)."""
        raise NotImplementedError

    def has_anchor(self, rel_posix: str, raw_anchor: str) -> bool:
        anchor_decoded = urllib.parse.unquote(raw_anchor)
        if LINE_ANCHOR_RE.match(anchor_decoded):
            return True
        if not rel_posix.lower().endswith(".md"):
            return True
        if rel_posix not in self._anchors:
            content = self.read_text(rel_posix)
            if content is None:
                return False
            self._anchors[rel_posix] = extract_anchors(content)
        heading_slugs, html_ids = self._anchors[rel_posix]
        return anchor_decoded.lower() in heading_slugs or anchor_decoded in html_ids


class WorkingTreeSnapshot(RepoSnapshot):
    """Live working tree snapshot with Windows/Linux case-sensitive path verification."""

    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = root.resolve()
        self._dir_entries: dict[Path, set[str]] = {}
        self._text_cache: dict[str, str | None] = {}
        out = _git_bytes(
            self.root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"
        ).stdout
        raw_paths = {p.decode("utf-8", errors="replace") for p in out.split(b"\0") if p}
        self._md_files = sorted(
            p
            for p in raw_paths
            if p.lower().endswith(".md")
            and not is_excluded_path(p)
            and self._exact_fs_state(p) == "file"
        )

    def _entries(self, directory: Path) -> set[str]:
        if directory not in self._dir_entries:
            try:
                self._dir_entries[directory] = set(os.listdir(directory))
            except OSError:
                self._dir_entries[directory] = set()
        return self._dir_entries[directory]

    def _exact_fs_state(self, rel_posix: str) -> str | None:
        """Return 'file', 'dir', 'escapes-root', or None using exact segment casing."""
        if not rel_posix or rel_posix == ".":
            return "dir"
        cur = self.root
        parts = [part for part in rel_posix.split("/") if part and part != "."]
        for idx, part in enumerate(parts):
            if part not in self._entries(cur):
                return None
            cur = cur / part
            is_last = idx == len(parts) - 1
            if not is_last and cur.is_symlink():
                try:
                    cur.resolve(strict=True).relative_to(self.root)
                except (OSError, ValueError):
                    return "escapes-root"
        try:
            cur.resolve(strict=True).relative_to(self.root)
        except ValueError:
            return "escapes-root"
        except OSError:
            return None
        if cur.is_file():
            return "file"
        if cur.is_dir():
            return "dir"
        return None

    def active_md_files(self) -> list[str]:
        return self._md_files

    def read_text(self, rel_posix: str) -> str | None:
        if rel_posix not in self._text_cache:
            if self._exact_fs_state(rel_posix) != "file":
                self._text_cache[rel_posix] = None
            else:
                try:
                    self._text_cache[rel_posix] = (self.root / rel_posix).read_text(
                        encoding="utf-8"
                    )
                except (OSError, UnicodeDecodeError):
                    self._text_cache[rel_posix] = None
        return self._text_cache[rel_posix]

    def path_exists(self, rel_posix: str) -> tuple[bool, bool, str | None]:
        state = self._exact_fs_state(rel_posix)
        if state == "escapes-root":
            return False, False, "escapes-root"
        if state == "file":
            return True, False, None
        if state == "dir":
            return False, True, None
        return False, False, None


class GitTreeSnapshot(RepoSnapshot):
    """Snapshot backed by a committed git tree via ls-tree + cat-file --batch."""

    def __init__(self, root: Path, commit_sha: str) -> None:
        super().__init__()
        self.root = root.resolve()
        self.commit_sha = commit_sha
        out = _git_bytes(
            self.root, "ls-tree", "-r", "--name-only", "-z", commit_sha
        ).stdout
        all_files = [p.decode("utf-8", errors="replace") for p in out.split(b"\0") if p]
        self._files: set[str] = set(all_files)
        self._dirs: set[str] = {""}
        for rel in all_files:
            parts = rel.split("/")
            for i in range(1, len(parts)):
                self._dirs.add("/".join(parts[:i]))
        self._md_files = sorted(
            p
            for p in all_files
            if p.lower().endswith(".md") and not is_excluded_path(p)
        )
        self._blobs: dict[str, str | None] = {}

    def active_md_files(self) -> list[str]:
        return self._md_files

    def preload_texts(self, rel_paths: list[str]) -> None:
        missing = [
            p
            for p in sorted(set(rel_paths))
            if p in self._files and p not in self._blobs
        ]
        if not missing:
            return
        query = "".join(f"{self.commit_sha}:{p}\n" for p in missing).encode("utf-8")
        proc = subprocess.run(
            ["git", "-C", str(self.root), "cat-file", "--batch"],
            input=query,
            capture_output=True,
            check=True,
        )
        buf = memoryview(proc.stdout)
        offset = 0
        for rel in missing:
            nl = proc.stdout.find(b"\n", offset)
            if nl < 0:
                self._blobs[rel] = None
                break
            header = bytes(buf[offset:nl]).decode("utf-8", errors="replace")
            offset = nl + 1
            if header.endswith(" missing"):
                self._blobs[rel] = None
                continue
            parts = header.rsplit(" ", 2)
            size = int(parts[2])
            data = bytes(buf[offset : offset + size])
            offset += size + 1
            try:
                self._blobs[rel] = data.decode("utf-8")
            except UnicodeDecodeError:
                self._blobs[rel] = None

    def read_text(self, rel_posix: str) -> str | None:
        if rel_posix not in self._files:
            return None
        if rel_posix not in self._blobs:
            self.preload_texts([rel_posix])
        return self._blobs.get(rel_posix)

    def path_exists(self, rel_posix: str) -> tuple[bool, bool, str | None]:
        clean = rel_posix.strip("/")
        if clean in self._files:
            return True, False, None
        if clean in self._dirs:
            return False, True, None
        return False, False, None


def resolve_local_target(
    src_posix: str, file_part_raw: str
) -> tuple[str | None, str | None, str | None]:
    """Resolve raw file part relative to source file."""
    if "\\" in file_part_raw:
        return None, "invalid-path", "use POSIX / instead of backslash in local link"
    decoded = urllib.parse.unquote(file_part_raw)
    if WINDOWS_DRIVE_RE.match(decoded):
        return (
            None,
            "invalid-path",
            "Windows drive-letter path is not a valid repository-relative link",
        )
    if not decoded:
        return src_posix, None, None

    if decoded.startswith("/"):
        base_parts: list[str] = []
        rel = decoded.lstrip("/")
    else:
        src_parent = posixpath.dirname(src_posix)
        base_parts = src_parent.split("/") if src_parent else []
        rel = decoded

    stack = list(base_parts)
    for seg in rel.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not stack:
                return None, "escapes-root", "relative path escapes repository root"
            stack.pop()
        else:
            stack.append(seg)
    return "/".join(stack), None, None


@dataclass
class AuditResult:
    mandatory_findings: list[Finding]
    expanded_findings: list[Finding]
    mandatory_files: int
    mandatory_links: int
    expanded_files: int
    expanded_links: int


def audit_snapshot(snap: RepoSnapshot) -> AuditResult:
    live_md = [p for p in snap.active_md_files() if not is_frozen_source(p)]
    if isinstance(snap, GitTreeSnapshot):
        snap.preload_texts(live_md)

    mandatory_findings: list[Finding] = []
    expanded_findings: list[Finding] = []
    mandatory_files = 0
    mandatory_links = 0
    dox_files = 0
    expanded_links = 0
    incoming_expanded_files: set[str] = set()

    def record(
        tier: str,
        src: str,
        line: int,
        col: int,
        raw_target: str,
        kind: str,
        reason: str,
    ) -> None:
        target_list = mandatory_findings if tier == "mandatory" else expanded_findings
        target_list.append(Finding(tier, src, line, col, raw_target, kind, reason))

    def check_link(
        src: str,
        occ: LinkOccurrence,
        file_part: str,
        has_hash: bool,
        anchor: str,
        tier: str,
    ) -> None:
        nonlocal mandatory_links, expanded_links
        if tier == "mandatory":
            mandatory_links += 1
        else:
            expanded_links += 1
            if not is_dox_doc(src):
                incoming_expanded_files.add(src)

        dest_posix, err_kind, err_reason = resolve_local_target(src, file_part)
        if err_kind is not None or dest_posix is None:
            record(
                tier,
                src,
                occ.line,
                occ.col,
                occ.raw_target,
                err_kind or "invalid-path",
                err_reason or "invalid local target path",
            )
            return

        is_file, is_dir, fs_err = snap.path_exists(dest_posix)
        if fs_err == "escapes-root":
            record(
                tier,
                src,
                occ.line,
                occ.col,
                occ.raw_target,
                "escapes-root",
                "target resolves outside repository root",
            )
            return

        if not is_file and not is_dir:
            record(
                tier,
                src,
                occ.line,
                occ.col,
                occ.raw_target,
                "missing-file",
                f"missing local target ({dest_posix})",
            )
            return

        if has_hash and anchor:
            anchor_target = dest_posix
            if is_dir:
                readme = f"{dest_posix}/README.md" if dest_posix else "README.md"
                readme_is_file, _, _ = snap.path_exists(readme)
                if not readme_is_file:
                    record(
                        tier,
                        src,
                        occ.line,
                        occ.col,
                        occ.raw_target,
                        "missing-anchor",
                        f"unresolved anchor #{anchor} on directory target ({dest_posix})",
                    )
                    return
                anchor_target = readme

            if anchor_target.lower().endswith(".md") and not snap.has_anchor(
                anchor_target, anchor
            ):
                record(
                    tier,
                    src,
                    occ.line,
                    occ.col,
                    occ.raw_target,
                    "missing-anchor",
                    f"unresolved heading anchor #{anchor} in {anchor_target}",
                )

    for src in live_md:
        hot = is_hot_doc(src)
        dox = is_dox_doc(src)
        text = snap.read_text(src)
        if text is None:
            record(
                "mandatory",
                src,
                1,
                1,
                src,
                "unreadable",
                "could not read UTF-8 Markdown file",
            )
            continue

        if hot:
            mandatory_files += 1
        elif dox:
            dox_files += 1

        for occ in extract_links(text):
            target = occ.parsed_target
            if is_external_uri(target):
                continue
            file_and_query, has_hash, anchor = target.partition("#")
            file_part = file_and_query.partition("?")[0]
            decoded_file = urllib.parse.unquote(file_part)
            role = classify_target_role(decoded_file)

            if hot:
                check_link(src, occ, file_part, bool(has_hash), anchor, "mandatory")
            elif dox:
                if role == "agents" and has_hash and anchor:
                    check_link(src, occ, file_part, True, anchor, "mandatory")
                else:
                    check_link(src, occ, file_part, bool(has_hash), anchor, "expanded")
            elif role == "agents":
                tier = "mandatory" if (has_hash and anchor) else "expanded"
                check_link(src, occ, file_part, bool(has_hash), anchor, tier)
            elif role == "dox":
                check_link(src, occ, file_part, bool(has_hash), anchor, "expanded")

    return AuditResult(
        mandatory_findings=mandatory_findings,
        expanded_findings=expanded_findings,
        mandatory_files=mandatory_files,
        mandatory_links=mandatory_links,
        expanded_files=dox_files + len(incoming_expanded_files),
        expanded_links=expanded_links,
    )


def resolve_base_commit(
    root: Path,
    explicit_base: str | None,
    no_base: bool,
    env: Mapping[str, str] | None = None,
) -> tuple[str | None, str]:
    """Resolve comparison commit SHA, or raise ValueError if baseline is required but missing."""
    if no_base:
        return None, "none (--no-base)"

    environ = os.environ if env is None else env
    explicit = (explicit_base or environ.get("CHECK_AGENT_DOCS_BASE", "")).strip()
    if explicit:
        res = _git_bytes(
            root, "rev-parse", "--verify", f"{explicit}^{{commit}}", check=False
        )
        if res.returncode != 0:
            raise ValueError(
                f"missing comparison base '{explicit}' (not a valid git commit)"
            )
        sha = res.stdout.decode("utf-8", errors="replace").strip()
        return sha, f"{explicit} ({sha[:12]})"

    head_res = _git_bytes(root, "rev-parse", "--verify", "HEAD^{commit}", check=False)
    if head_res.returncode != 0:
        raise ValueError(
            "missing comparison base (HEAD has no commit; pass --base <rev> or --no-base)"
        )

    candidates: list[str] = []
    for env_key, prefix in (
        ("LANE_QC_BASE", ""),
        ("GITHUB_BASE_REF", "origin/"),
        ("GITHUB_BASE_REF", ""),
    ):
        val = environ.get(env_key, "").strip()
        if val:
            cand = f"{prefix}{val}"
            if cand not in candidates:
                candidates.append(cand)
    for default_ref in ("origin/main", "main"):
        if default_ref not in candidates:
            candidates.append(default_ref)

    for cand in candidates:
        res = _git_bytes(root, "merge-base", cand, "HEAD", check=False)
        if res.returncode == 0:
            sha = res.stdout.decode("utf-8", errors="replace").strip()
            if sha:
                return sha, f"merge-base({cand}, HEAD)={sha[:12]}"

    tried = ", ".join(candidates)
    raise ValueError(
        f"missing comparison base (tried: {tried}; fetch main history, "
        "pass --base <rev>, or pass --no-base)"
    )


def compare_expanded(
    current: list[Finding], baseline: list[Finding]
) -> tuple[list[Finding], list[Finding], int]:
    """Return (new_findings, preexisting_findings, fixed_count) using multiset keys."""
    cur_counter = Counter(f.key for f in current)
    base_counter = Counter(f.key for f in baseline)
    excess_counter = cur_counter - base_counter
    fixed_count = sum((base_counter - cur_counter).values())

    remaining_excess = Counter(excess_counter)
    new_findings: list[Finding] = []
    preexisting_findings: list[Finding] = []
    for finding in reversed(current):
        if remaining_excess[finding.key] > 0:
            new_findings.append(finding)
            remaining_excess[finding.key] -= 1
        else:
            preexisting_findings.append(finding)
    new_findings.reverse()
    preexisting_findings.reverse()
    return new_findings, preexisting_findings, fixed_count


def run_check(
    root: Path,
    base_rev: str | None = None,
    no_base: bool = False,
    show_preexisting: bool = False,
    env: Mapping[str, str] | None = None,
) -> int:
    try:
        base_sha, base_label = resolve_base_commit(root, base_rev, no_base, env=env)
    except ValueError as exc:
        print(f"AGENT-DOCS-FAIL: {exc}", file=sys.stderr)
        return 1

    cur_res = audit_snapshot(WorkingTreeSnapshot(root))
    if base_sha is not None:
        base_res = audit_snapshot(GitTreeSnapshot(root, base_sha))
        new_expanded, preexisting, fixed_count = compare_expanded(
            cur_res.expanded_findings, base_res.expanded_findings
        )
    else:
        new_expanded = list(cur_res.expanded_findings)
        preexisting = []
        fixed_count = 0

    if show_preexisting:
        for f in preexisting:
            print(
                f"AGENT-DOCS-PREEXISTING: [{f.tier}] {f.source}:{f.line}:{f.col}: "
                f"{f.reason} '{f.raw_target}'",
                file=sys.stderr,
            )

    failures = cur_res.mandatory_findings + new_expanded
    for f in failures:
        print(
            f"AGENT-DOCS-FAIL: [{f.tier}] {f.source}:{f.line}:{f.col}: "
            f"{f.reason} '{f.raw_target}'",
            file=sys.stderr,
        )

    print(
        f"agent-docs: mandatory {cur_res.mandatory_files} file(s) "
        f"({cur_res.mandatory_links} link(s)), expanded {cur_res.expanded_files} file(s) "
        f"({cur_res.expanded_links} link(s)); base={base_label}; "
        f"preexisting={len(preexisting)}, fixed={fixed_count}, failed={len(failures)}"
    )
    return 1 if failures else 0


def _write_files(repo: Path, files: dict[str, str | bytes]) -> None:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_bytes(content.replace("\r\n", "\n").encode("utf-8"))


def _git_init_and_commit(
    repo: Path, files: dict[str, str | bytes], message: str = "commit"
) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "core.autocrlf", "false"], check=True
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "test@example.invalid"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "Test"], check=True
        )
        subprocess.run(
            ["git", "-C", str(repo), "checkout", "-b", "main"],
            capture_output=True,
            check=False,
        )
    _write_files(repo, files)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-q", "--allow-empty", "-m", message],
        check=True,
    )
    return _git_bytes(repo, "rev-parse", "HEAD").stdout.decode().strip()


def _assert_check(
    repo: Path,
    *,
    expect_rc: int,
    base_rev: str | None = None,
    no_base: bool = False,
    env: Mapping[str, str] | None = None,
    must_contain: tuple[str, ...] = (),
    must_not_contain: tuple[str, ...] = (),
) -> tuple[str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    iso_env: Mapping[str, str] = {} if env is None else env
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = run_check(
            repo,
            base_rev=base_rev,
            no_base=no_base,
            show_preexisting=True,
            env=iso_env,
        )
    stdout_s, stderr_s = out_buf.getvalue(), err_buf.getvalue()
    combined = stdout_s + "\n" + stderr_s
    if rc != expect_rc:
        raise AssertionError(
            f"expected rc={expect_rc}, got {rc}\nSTDOUT:\n{stdout_s}\nSTDERR:\n{stderr_s}"
        )
    for needle in must_contain:
        if needle not in combined:
            raise AssertionError(f"missing expected {needle!r} in output:\n{combined}")
    for needle in must_not_contain:
        if needle in combined:
            raise AssertionError(f"unexpected {needle!r} in output:\n{combined}")
    return stdout_s, stderr_s


def self_test() -> int:
    cases = 0

    def ok() -> None:
        nonlocal cases
        cases += 1

    with tempfile.TemporaryDirectory(prefix="sj-agent-docs-selftest-") as tmp:
        root = Path(tmp)

        # 1. Original mandatory AGENTS.md smoke tests + recovery.
        r1 = root / "01-mandatory"
        _git_init_and_commit(
            r1,
            {
                "AGENTS.md": "# Root\n\n## Section one\n\n- [child](sub/AGENTS.md)\n",
                "sub/AGENTS.md": "# Child\n\n- [root](../AGENTS.md#section-one)\n",
            },
        )
        _assert_check(
            r1, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        _write_files(
            r1, {"AGENTS.md": "# Root\n\n## Section one\n\n- [gone](sub/MISSING.md)\n"}
        )
        _assert_check(
            r1,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "AGENT-DOCS-FAIL: [mandatory] AGENTS.md:5:3:",
                "sub/MISSING.md",
            ),
        )
        ok()

        _write_files(
            r1,
            {
                "AGENTS.md": "# Root\n\n## Section one\n\n- [child](sub/AGENTS.md)\n",
                "sub/AGENTS.md": "# Child\n\n- [root](../AGENTS.md#renamed-section)\n",
            },
        )
        _assert_check(
            r1,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "AGENT-DOCS-FAIL: [mandatory] sub/AGENTS.md:3:3:",
                "../AGENTS.md#renamed-section",
            ),
        )
        ok()

        # 2. Clean DOX -> missing local target -> missing fragments -> fixed restores PASS.
        r2 = root / "02-dox-basic"
        _git_init_and_commit(
            r2,
            {
                "AGENTS.md": "# Root\n\n- [dox](DOX.md)\n",
                "DOX.md": (
                    "# Root DOX\n\n## Overview\n\n"
                    "- [self](#overview)\n- [sub](sub/DOX.md#detail)\n"
                ),
                "sub/DOX.md": "# Sub DOX\n\n## Detail\n",
            },
        )
        _assert_check(
            r2, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        _write_files(
            r2, {"DOX.md": "# Root DOX\n\n## Overview\n\n- [bad](sub/MISSING.md)\n"}
        )
        _assert_check(
            r2,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "AGENT-DOCS-FAIL: [expanded] DOX.md:5:3:",
                "sub/MISSING.md",
                "missing local target",
            ),
        )
        ok()

        _write_files(
            r2,
            {
                "DOX.md": (
                    "# Root DOX\n\n## Overview\n\n"
                    "- [self](#nope)\n- [sub](sub/DOX.md#bad-frag)\n"
                )
            },
        )
        _assert_check(
            r2,
            expect_rc=1,
            no_base=True,
            must_contain=("DOX.md:5:3:", "#nope", "DOX.md:6:3:", "sub/DOX.md#bad-frag"),
        )
        ok()

        _write_files(
            r2,
            {
                "DOX.md": (
                    "# Root DOX\n\n## Overview\n\n"
                    "- [self](#overview)\n- [sub](sub/DOX.md#detail)\n"
                )
            },
        )
        _assert_check(
            r2, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        # 3. Destination moved / deleted / heading renamed while referrers stay UNTOUCHED.
        r3 = root / "03-untouched-referrer"
        _git_init_and_commit(
            r3,
            {
                "AGENTS.md": "# Root\n",
                "DOX.md": "# Root DOX\n\n- [target](docs/target.md#stable-heading)\n",
                "docs/guide.md": "# Guide\n\n- [target-dox](../sub/DOX.md#sub-heading)\n",
                "docs/target.md": "# Target\n\n## Stable heading\n",
                "sub/DOX.md": "# Sub DOX\n\n## Sub heading\n",
            },
        )
        _assert_check(
            r3, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        _write_files(r3, {"docs/target.md": "# Target\n\n## Renamed heading\n"})
        _assert_check(
            r3,
            expect_rc=1,
            no_base=True,
            must_contain=("DOX.md:3:3:", "docs/target.md#stable-heading"),
        )
        ok()

        _write_files(r3, {"docs/target.md": "# Target\n\n## Stable heading\n"})
        _assert_check(
            r3, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        (r3 / "docs/target.md").rename(r3 / "docs/moved.md")
        (r3 / "sub/DOX.md").unlink()
        _assert_check(
            r3,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "DOX.md:3:3:",
                "docs/target.md#stable-heading",
                "docs/guide.md:3:3:",
                "../sub/DOX.md#sub-heading",
            ),
        )
        ok()

        _write_files(
            r3,
            {
                "DOX.md": "# Root DOX\n\n- [target](docs/moved.md#stable-heading)\n",
                "docs/guide.md": "# Guide\n\n- [target-dox](../DOX.md)\n",
            },
        )
        _assert_check(
            r3, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        # 4. Path & GitHub anchor matrix (strict no_base=True on positives + #setup-99 proof).
        r4 = root / "04-matrix"
        uni_pct = (
            "a/b/c/deep.md#"
            "%E4%B8%AD%E6%96%87%E6%A0%87%E9%A2%98%E9%85%8D%E7%BD%AE--%E8%AF%B4%E6%98%8E"
        )
        matrix_dox_valid = (
            "# Matrix Valid\n\n"
            "## Local Same\n\n"
            "- [same](#local-same)\n"
            "- [nested](a/b/c/deep.md#features--capabilities-v10-ab--c)\n"
            "- [underscore](a/b/c/deep.md#p_mailbox_id-scope)\n"
            "- [vec](a/b/c/deep.md#vect)\n"
            "- [dunder](a/b/c/deep.md#__init__)\n"
            "- [unicode](a/b/c/deep.md#中文标题配置--说明)\n"
            f"- [unicode-pct]({uni_pct})\n"
            "- [dup-0](a/b/c/deep.md#setup)\n"
            "- [dup-1](a/b/c/deep.md#setup-1)\n"
            "- [dup-2](a/b/c/deep.md#setup-2)\n"
            "- [collide-0](a/b/c/deep.md#foo)\n"
            "- [collide-1](a/b/c/deep.md#foo-1)\n"
            "- [collide-2](a/b/c/deep.md#foo-2)\n"
            "- [bz083](a/b/c/deep.md#bz083-bz083)\n"
            "- [heading-link](a/b/c/deep.md#api)\n"
            "- [line](a/b/c/deep.md#L1-L3)\n"
            "- [pct-space](dir/my%20doc.md#spaced-heading)\n"
            "- [angle-space](<dir/my doc.md#spaced-heading>)\n"
            "- [escaped-paren](dir/a\\(b\\).md#ok)\n"
            "- [uni-file](dir/中文文档.md#节一)\n"
            "- [wrapped\nlabel](sub/sibling.DOX.md)\n"
            "- [code-label `x`](sub/sibling.DOX.md)\n"
        )
        _git_init_and_commit(
            r4,
            {
                "AGENTS.md": (
                    "# Root\n\n"
                    "- [hr-setup](guide.md#setup)\n"
                    "- [hr-double](guide2.md#setup)\n"
                    "- [yaml-setup](yaml_guide.md#setup)\n"
                ),
                "guide.md": "---\n\n## Setup\n",
                "guide2.md": "---\n\n## Setup\n\n---\n",
                "yaml_guide.md": "---\ntitle: Guide\n---\n\n## Setup\n",
                "a/b/c/deep.md": (
                    "# Deep\n\n"
                    "## Features & Capabilities (v1.0): A/B — C\n\n"
                    "## `p_mailbox_id` scope\n\n"
                    "## `Vec<T>`\n\n"
                    "## `__init__`\n\n"
                    "## 中文标题：配置 & 说明\n\n"
                    "## Setup\n\n"
                    "## Setup\n\n"
                    "## Setup\n\n"
                    "## Foo\n\n"
                    "## Foo 1\n\n"
                    "## Foo\n\n"
                    "### BZ083 {#BZ083}\n\n"
                    "## [API](../../../dir/a\\(b\\).md)\n"
                ),
                "dir/my doc.md": "# Spaced Doc\n\n## Spaced heading\n",
                "dir/中文文档.md": "# Unicode Doc\n\n## 节一\n",
                "dir/a(b).md": "# Paren Doc\n\n## Ok\n",
                "sub/sibling.DOX.md": "# Sibling\n\n- [up](../dir/my%20doc.md#spaced-heading)\n",
                "README.md": (
                    "# Readme\n\n"
                    "- [dox](DOX.md#local-same)\n"
                    "- [ref-full][sib]\n"
                    "- [sib-collapsed][]\n"
                    "- [sub/sibling.DOX.md]\n"
                    "- [ml-ref][ml]\n\n"
                    "[sib]: sub/sibling.DOX.md\n"
                    "[sib-collapsed]: sub/sibling.DOX.md\n"
                    "[sub/sibling.DOX.md]: sub/sibling.DOX.md\n"
                    "[ml]:\n"
                    "  sub/sibling.DOX.md\n"
                ),
                "DOX.md": matrix_dox_valid,
            },
        )
        _assert_check(
            r4, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        # Mutate #setup-2 -> #setup-99: strict check MUST fail, restoring passes.
        _write_files(r4, {"DOX.md": matrix_dox_valid.replace("#setup-2", "#setup-99")})
        _assert_check(r4, expect_rc=1, no_base=True, must_contain=("#setup-99",))
        _write_files(r4, {"DOX.md": matrix_dox_valid})
        _assert_check(
            r4, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        _write_files(
            r4,
            {
                "README.md": (
                    "# Readme\n\n"
                    "- [bad-case-agents](AGENTS.md#missing)\n"
                    "- [bad-incoming-casing](sub/sibling.dox.md)\n"
                    "- [bad-incoming-slash](sub\\AGENTS.md#missing)\n"
                    "- [bad-ref][dead]\n"
                    "- [bad-ml-ref][ml-dead]\n\n"
                    "[dead]: DOX.md#no-such\n"
                    "[ml-dead]:\n"
                    "  DOX.md#no-such-ml\n"
                ),
                "DOX.md": (
                    "# Matrix Broken\n\n"
                    "> [bq-1](missing-bq1.md)\n"
                    "> > [bq-2](missing-bq2.md)\n"
                    "- [bad-same](#missing-local)\n"
                    "- [bad-punct](a/b/c/deep.md#features-capabilities-v10-ab-c)\n"
                    "- [bad-vec](a/b/c/deep.md#vec)\n"
                    "- [bad-dunder](a/b/c/deep.md#init)\n"
                    "- [bad-unicode](a/b/c/deep.md#中文缺失)\n"
                    "- [bad-dup](a/b/c/deep.md#setup-3)\n"
                    "- [bad-pandoc](a/b/c/deep.md#BZ083)\n"
                    "- [bad-heading-link](a/b/c/deep.md#apimd)\n"
                    "- [bad-space](dir/my%20missing.md)\n"
                    "- [bad-case](a/b/c/DEEP.md)\n"
                    "- [bad-escape](../../../outside.md)\n"
                    "- [bad-slash](dir\\my.md)\n"
                    "- [bad-slash-space](<dir\\my doc.md>)\n"
                    "- [bad-drive](C:/docs/missing.md)\n"
                    "- [bad-drive-bs](C:\\docs\\missing.md)\n"
                    "- [bad-escaped-paren](dir/missing\\(b\\).md)\n"
                    "- [bad-wrapped\nlabel](sub/missing-wrapped.md)\n"
                ),
            },
        )
        _assert_check(
            r4,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "README.md:3:3:",
                "README.md:4:3:",
                "sub/sibling.dox.md",
                "README.md:5:3:",
                "sub\\AGENTS.md#missing",
                "README.md:6:3:",
                "DOX.md#no-such",
                "README.md:7:3:",
                "DOX.md#no-such-ml",
                "DOX.md:3:3: missing local target (missing-bq1.md)",
                "DOX.md:4:5: missing local target (missing-bq2.md)",
                "#missing-local",
                "#features-capabilities-v10-ab-c",
                "a/b/c/deep.md#vec",
                "a/b/c/deep.md#init",
                "#中文缺失",
                "#setup-3",
                "#BZ083",
                "a/b/c/deep.md#apimd",
                "dir/my%20missing.md",
                "a/b/c/DEEP.md",
                "../../../outside.md",
                "dir\\my.md",
                "dir\\my doc.md",
                "C:/docs/missing.md",
                "C:\\docs\\missing.md",
                "dir/missing\\(b\\).md",
                "sub/missing-wrapped.md",
            ),
        )
        ok()

        # 5. Exclusions: list fences, nested quotes, 4-space R3-P1, images, URLs, archive.
        r5 = root / "05-exclusions"
        _git_init_and_commit(
            r5,
            {
                "AGENTS.md": (
                    "# Root\n\n"
                    "Literal `[a](nope.md)`, `![img](missing.png)`, and `` `[b](nope2.md)` ``.\n\n"
                    "Multiline `code\n"
                    "[nope-multiline](missing-ml.md)` end.\n\n"
                    "Example `start\n"
                    "[ref]: missing-code-def.md\n"
                    "end`\n\n"
                    "[ref]\n\n"
                    "[ref]: DOX.md\n\n"
                    "- ~~~md\n"
                    "  [list-example](sample.md)\n"
                    "  ![list-img](missing-in-fence.png)\n"
                    "  ~~~\n\n"
                    "1. ```markdown\n"
                    "   [ol-example](ol-sample.md)\n"
                    "   ```\n\n"
                    "~~~markdown\n"
                    "> ~~~\n"
                    "    ~~~\n"
                    "[fake](missing-example.md)\n"
                    "## Fake Heading\n"
                    "~~~\n\n"
                    "```markdown\n"
                    "    ```\n"
                    "[fake-bt](missing-bt-example.md)\n"
                    "## Fake BT Heading\n"
                    "```\n\n"
                    "> ~~~\n"
                    "> [bq-fenced](missing-bq.md)\n"
                    "> ~~~\n\n"
                    "- ![ok-img](diagram.png)\n"
                    "- ![ext-img](https://example.invalid/logo.png)\n"
                    "- ![data-img](data:image/png;base64,AAAA)\n"
                    "- [ext](https://example.invalid/missing)\n"
                    "- [mail](mailto:ops@example.invalid)\n"
                    "- [file](file:///C:/external/missing.md)\n"
                    "- [proto](//cdn.example.invalid/doc)\n"
                    "- [retired](retired-docs:superpowers/specs/old.md)\n"
                ),
                "diagram.png": b"PNG",
                "DOX.md": "# DOX\n\nUnused `[ref]: missing.md` and `example [x](missing.md)`.\n",
                "docs/archive/old.md": (
                    "# Archived\n\n- [broken-in-archive](missing.md)\n"
                    "- [broken-dox](../DOX.md#gone)\n"
                ),
                "handover/note.md": "# Handover\n\n- [broken-dox](../DOX.md#gone)\n",
                "node_modules/pkg/AGENTS.md": "# Dep\n\n- [broken](missing.md)\n",
                "build/DOX.md": "# Build\n\n- [broken](missing.md)\n",
                ".codex/worktrees/other/AGENTS.md": "# WT\n\n- [broken](missing.md)\n",
            },
        )
        _assert_check(
            r5, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        # 5b. List-nested fence with BOTH example inside & real broken link after: only real fails!
        _write_files(
            r5,
            {
                "AGENTS.md": (
                    "# Root\n\n"
                    "- ~~~md\n"
                    "  [example](fake.md)\n"
                    "  ~~~\n\n"
                    "[real](gone.md)\n"
                )
            },
        )
        _assert_check(
            r5,
            expect_rc=1,
            no_base=True,
            must_contain=("AGENTS.md:7:1: missing local target (gone.md)",),
            must_not_contain=("fake.md",),
        )
        ok()

        # 5c. List fence closed by dedent (no closing ~~~) still checks following real link!
        _write_files(
            r5,
            {
                "AGENTS.md": (
                    "# Root\n\n"
                    "- ~~~md\n"
                    "  [example](fake-dedent.md)\n\n"
                    "[real](gone-dedent.md)\n"
                )
            },
        )
        _assert_check(
            r5,
            expect_rc=1,
            no_base=True,
            must_contain=("AGENTS.md:6:1: missing local target (gone-dedent.md)",),
            must_not_contain=("fake-dedent.md",),
        )
        ok()

        # 5d. R3-P1 4-space-indented pseudo-closer (both top-level & list) + heading isolation.
        _write_files(
            r5,
            {
                "AGENTS.md": (
                    "# Root\n\n"
                    "- ~~~md\n"
                    "      ~~~\n"
                    "  [fake-list](fake-r3.md)\n"
                    "  ~~~\n\n"
                    "~~~markdown\n> ~~~\n    ~~~\n[fake](missing-example.md)\n~~~\n"
                    "```markdown\n    ```\n[fake-bt](missing-bt.md)\n```\n"
                    "- [real-after-fence](DOX.md#real-heading)\n"
                    "- [broken-after-fence](missing-real.md)\n"
                ),
                "DOX.md": (
                    "# DOX\n\n"
                    "~~~markdown\n    ~~~\n## Fake Heading\n~~~\n\n"
                    "## Real Heading\n"
                ),
            },
        )
        _assert_check(
            r5,
            expect_rc=1,
            no_base=True,
            must_contain=("AGENTS.md:18:3:", "missing-real.md"),
            must_not_contain=(
                "fake-r3.md",
                "missing-example.md",
                "missing-bt.md",
                "#real-heading",
            ),
        )
        ok()

        # 5e. Heading from inside 4-space-indented fence must NOT resolve as a real anchor.
        _write_files(
            r5,
            {"AGENTS.md": "# Root\n\n- [fake-anchor](DOX.md#fake-heading)\n"},
        )
        _assert_check(
            r5,
            expect_rc=1,
            no_base=True,
            must_contain=("AGENTS.md:3:3:", "DOX.md#fake-heading"),
        )
        ok()

        # 5f. Mandatory local missing image & embedded image inside link label; non-UTF-8 README fails.
        _write_files(
            r5,
            {
                "AGENTS.md": (
                    "# Root\n\n"
                    "- ![bad-img](missing.png)\n"
                    "- [![badge](missing-badge.png)](DOX.md)\n"
                ),
                "README.md": b"\xff\n[to root](AGENTS.md#root)\n",
            },
        )
        _assert_check(
            r5,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "AGENTS.md:3:3: missing local target (missing.png)",
                "AGENTS.md:4:4: missing local target (missing-badge.png)",
                "AGENT-DOCS-FAIL: [mandatory] README.md:1:1: could not read UTF-8 Markdown file",
            ),
        )
        ok()

        # 6. Baseline separation (including committed incoming README.md debt!).
        r6 = root / "06-baseline"
        _git_init_and_commit(
            r6,
            {
                "AGENTS.md": "# Root\n",
                "README.md": "# Readme\n\n- [old-incoming](sub/DOX.md#missing-in-base)\n",
                "sub/DOX.md": "# Sub DOX\n\n## Exists\n",
                "DOX.md": (
                    "# Root DOX\n\n- [old-1](missing-1.md)\n- [old-2](missing-2.md)\n"
                ),
            },
            message="base-with-debt",
        )
        _assert_check(
            r6, expect_rc=0, base_rev="main", must_contain=("preexisting=3", "failed=0")
        )
        ok()

        _write_files(
            r6,
            {
                "README.md": (
                    "# Readme\n\nInserted intro line.\n\n"
                    "- [old-incoming](sub/DOX.md#missing-in-base)\n"
                ),
                "DOX.md": (
                    "# Root DOX\n\n"
                    "Added paragraph line 1.\n\n"
                    "Added paragraph line 2.\n\n"
                    "- [old-1](missing-1.md)\n"
                    "- [old-2](missing-2.md)\n"
                ),
            },
        )
        _assert_check(
            r6, expect_rc=0, base_rev="main", must_contain=("preexisting=3", "failed=0")
        )
        ok()

        _write_files(
            r6,
            {
                "README.md": "# Readme\n\n- [old-incoming](sub/DOX.md#missing-in-base)\n",
                "DOX.md": (
                    "# Root DOX\n\n- [old-2](missing-2.md)\n- [new-1](missing-new.md)\n"
                ),
            },
        )
        _assert_check(
            r6,
            expect_rc=1,
            base_rev="main",
            must_contain=("missing-new.md", "preexisting=2", "fixed=1", "failed=1"),
            must_not_contain=(
                "AGENT-DOCS-FAIL: [expanded] DOX.md:3:3: missing local target (missing-2.md)",
            ),
        )
        ok()

        _write_files(
            r6,
            {
                "README.md": (
                    "# Readme\n\n"
                    "- [old-incoming](sub/DOX.md#missing-in-base)\n"
                    "- [dup-incoming](sub/DOX.md#missing-in-base)\n"
                ),
                "DOX.md": (
                    "# Root DOX\n\n- [old-1](missing-1.md)\n- [old-2](missing-2.md)\n"
                ),
            },
        )
        _assert_check(
            r6,
            expect_rc=1,
            base_rev="main",
            must_contain=(
                "README.md:4:3:",
                "sub/DOX.md#missing-in-base",
                "preexisting=3",
                "failed=1",
            ),
        )
        ok()

        _write_files(
            r6,
            {
                "README.md": "# Readme\n\n- [fixed-incoming](sub/DOX.md#exists)\n",
                "DOX.md": (
                    "# Root DOX\n\n- [old-1](missing-1.md)\n- [old-2](missing-2.md)\n"
                ),
            },
        )
        _assert_check(
            r6,
            expect_rc=0,
            base_rev="main",
            must_contain=("preexisting=2", "fixed=1", "failed=0"),
        )
        ok()

        _assert_check(
            r6,
            expect_rc=1,
            base_rev="refs/heads/no-such-base",
            must_contain=("missing comparison base", "refs/heads/no-such-base"),
        )
        ok()

        r6_nobase = root / "06b-no-main"
        _git_init_and_commit(
            r6_nobase,
            {"AGENTS.md": "# Root\n", "DOX.md": "# DOX\n"},
        )
        subprocess.run(
            ["git", "-C", str(r6_nobase), "checkout", "-q", "-b", "feature"], check=True
        )
        subprocess.run(
            ["git", "-C", str(r6_nobase), "branch", "-D", "main"],
            capture_output=True,
            check=True,
        )
        _assert_check(
            r6_nobase,
            expect_rc=1,
            base_rev=None,
            must_contain=("missing comparison base", "origin/main", "main"),
        )
        ok()

        # 7. Mandatory rail broken in base commit STILL FAILS under baseline comparison.
        r7 = root / "07-mandatory-not-baselined"
        _git_init_and_commit(
            r7,
            {
                "AGENTS.md": "# Root\n\n- [broken-hot](missing-hot.md)\n",
                "DOX.md": "# DOX\n",
            },
        )
        _assert_check(
            r7,
            expect_rc=1,
            base_rev="main",
            must_contain=(
                "AGENT-DOCS-FAIL: [mandatory] AGENTS.md:3:3:",
                "missing-hot.md",
            ),
        )
        ok()

        # 8. Isolated baseline selection branches: auto merge-base, env overrides, missing, no-base.
        r8 = root / "08-env-base-selection"
        old_base_sha = _git_init_and_commit(
            r8,
            {"AGENTS.md": "# Root\n", "DOX.md": "# Base DOX\n\n## Intro\n"},
            message="old-base",
        )
        subprocess.run(["git", "-C", str(r8), "branch", "old-base"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(r8),
                "update-ref",
                "refs/remotes/origin/gh-base",
                old_base_sha,
            ],
            check=True,
        )
        main_sha = _git_init_and_commit(
            r8,
            {
                "AGENTS.md": "# Root\n",
                "DOX.md": (
                    "# Base DOX\n\n## Intro\n\n- [old-gap](missing-in-main.md)\n"
                ),
            },
            message="main-with-preexisting-gap",
        )
        subprocess.run(
            ["git", "-C", str(r8), "checkout", "-q", "-b", "feat-849"], check=True
        )
        _git_init_and_commit(
            r8,
            {
                "AGENTS.md": "# Root\n",
                "DOX.md": (
                    "# Base DOX\n\n## Intro\n\n"
                    "- [old-gap](missing-in-main.md)\n- [ok](#intro)\n"
                ),
            },
            message="feat-commit",
        )
        # Auto-selects merge-base(main, HEAD), absorbing missing-in-main.md as preexisting.
        _assert_check(
            r8,
            expect_rc=0,
            base_rev=None,
            env={},
            must_contain=(
                f"merge-base(main, HEAD)={main_sha[:12]}",
                "preexisting=1",
                "failed=0",
            ),
        )
        # Distinct old-base exposes missing-in-main.md as new debt under each env selector.
        _assert_check(
            r8,
            expect_rc=1,
            base_rev=None,
            env={"CHECK_AGENT_DOCS_BASE": old_base_sha},
            must_contain=(
                f"{old_base_sha} ({old_base_sha[:12]})",
                "missing-in-main.md",
                "failed=1",
            ),
        )
        _assert_check(
            r8,
            expect_rc=1,
            base_rev=None,
            env={"LANE_QC_BASE": "old-base"},
            must_contain=(
                f"merge-base(old-base, HEAD)={old_base_sha[:12]}",
                "missing-in-main.md",
                "failed=1",
            ),
        )
        _assert_check(
            r8,
            expect_rc=1,
            base_rev=None,
            env={"GITHUB_BASE_REF": "old-base"},
            must_contain=(
                f"merge-base(old-base, HEAD)={old_base_sha[:12]}",
                "missing-in-main.md",
                "failed=1",
            ),
        )
        _assert_check(
            r8,
            expect_rc=1,
            base_rev=None,
            env={"GITHUB_BASE_REF": "gh-base"},
            must_contain=(
                f"merge-base(origin/gh-base, HEAD)={old_base_sha[:12]}",
                "missing-in-main.md",
                "failed=1",
            ),
        )
        # Precedence: CHECK_AGENT_DOCS_BASE > LANE_QC_BASE > GITHUB_BASE_REF.
        _assert_check(
            r8,
            expect_rc=0,
            base_rev=None,
            env={"CHECK_AGENT_DOCS_BASE": "main", "LANE_QC_BASE": "old-base"},
            must_contain=(f"main ({main_sha[:12]})", "preexisting=1", "failed=0"),
        )
        _assert_check(
            r8,
            expect_rc=0,
            base_rev=None,
            env={"LANE_QC_BASE": "main", "GITHUB_BASE_REF": "old-base"},
            must_contain=(
                f"merge-base(main, HEAD)={main_sha[:12]}",
                "preexisting=1",
                "failed=0",
            ),
        )
        _assert_check(
            r8,
            expect_rc=1,
            base_rev=None,
            env={"CHECK_AGENT_DOCS_BASE": "refs/heads/nonexistent-env-base"},
            must_contain=("missing comparison base", "refs/heads/nonexistent-env-base"),
        )
        _assert_check(
            r8,
            expect_rc=1,
            base_rev=None,
            no_base=True,
            env={"CHECK_AGENT_DOCS_BASE": "refs/heads/nonexistent-env-base"},
            must_contain=("base=none (--no-base)", "missing-in-main.md", "failed=1"),
        )
        ok()

        # 9. CommonMark list-nested fences, ref-def validation, nested links, heading refs, unreadable DOX.
        r9 = root / "09-delta-parser-and-unreadable"
        _git_init_and_commit(
            r9,
            {
                "AGENTS.md": "# Root\n\n- [dox](DOX.md)\n",
                "guide.md": "# Guide\n\n## Details\n",
                "DOX.md": (
                    "# DOX\n\n"
                    "- - ~~~md\n"
                    "    [ignored](fake-inside-nested-fence.md)\n"
                    "    ~~~\n\n"
                    "- - [ok-after](guide.md#details)\n"
                    "## [API][v2]\n\n"
                    "- [lit](#apiv2)\n\n"
                    "## [Defined][okref]\n\n"
                    "- [def](#defined)\n\n"
                    '[okref]: guide.md "Valid Title"\n'
                ),
            },
        )
        _assert_check(
            r9, expect_rc=0, no_base=True, must_contain=("preexisting=0", "failed=0")
        )
        ok()

        # A real link after the nested fence must be checked. A defined
        # reference contributes its label only, never its reference name.
        positive = (r9 / "DOX.md").read_text(encoding="utf-8")
        broken = positive.replace("guide.md#details", "gone-after-fence.md").replace(
            "[def](#defined)", "[def](#definedokref)"
        )
        _write_files(r9, {"DOX.md": broken})
        _assert_check(
            r9,
            expect_rc=1,
            no_base=True,
            must_contain=(
                "gone-after-fence.md",
                "unresolved heading anchor #definedokref in DOX.md",
                "failed=2",
            ),
            must_not_contain=("fake-inside-nested-fence.md",),
        )
        ok()

        _write_files(
            r9,
            {
                "DOX.md": (
                    "# DOX\n\n"
                    "[Note]: see [guide](prose-gone.md)\n\n"
                    "[See [inner](nested-gone.md)](guide.md)\n\n"
                    "## [API][v2]\n\n"
                    "- [wrong-slug](#api)\n"
                ),
            },
        )
        _assert_check(
            r9,
            expect_rc=1,
            base_rev="main",
            must_contain=(
                "prose-gone.md",
                "nested-gone.md",
                "unresolved heading anchor #api in DOX.md",
                "failed=3",
            ),
        )
        ok()

        r9_bad_utf8 = root / "09b-unreadable-dox-same-base"
        _git_init_and_commit(r9_bad_utf8, {"AGENTS.md": "# Root\n"})
        (r9_bad_utf8 / "DOX.md").write_bytes(b"\xff\xfeinvalid\n")
        subprocess.run(
            ["git", "-C", str(r9_bad_utf8), "add", "DOX.md"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(r9_bad_utf8), "commit", "-q", "-m", "bad-utf8"],
            check=True,
        )
        _assert_check(
            r9_bad_utf8,
            expect_rc=1,
            base_rev="main",
            must_contain=(
                "AGENT-DOCS-FAIL: [mandatory] DOX.md:1:1:",
                "could not read UTF-8 Markdown file",
            ),
        )
        ok()

    print(f"check-agent-docs self-test: PASS ({cases} cases)")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify Setjoin hot agent rails and active DOX links/anchors offline."
    )
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[2]
    )
    parser.add_argument(
        "--base", default=None, help="Git comparison revision for expanded DOX debt"
    )
    parser.add_argument(
        "--no-base", action="store_true", help="Fail on all expanded DOX errors too"
    )
    parser.add_argument(
        "--show-preexisting",
        action="store_true",
        help="Print unchanged pre-existing expanded DOX errors to stderr",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run isolated fixture self-tests"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.self_test:
        return self_test()
    return run_check(
        root=args.root,
        base_rev=args.base,
        no_base=args.no_base,
        show_preexisting=args.show_preexisting,
    )


if __name__ == "__main__":
    sys.exit(main())
