#!/usr/bin/env python3
"""Exact-occurrence multiset ratchet for non-test .unwrap(), .expect(), and panic!().

Scans `server/{bins,crates}/**/*.rs`, excluding test-only files (`tests/`,
`benches/`, `examples/`, `*_test.rs`, `tests.rs`), comments, string/char
literals, and `#[cfg(test)]` items/modules.

Enforces exact per-file multiset equality `(unwrap, expect, panic)` against
`config/rust-unwrap-ratchet-baseline.json`:
  - Any increase (added `.unwrap()`, `.expect()`, or `panic!()`) fails red.
  - Any decrease or deleted/excluded file with a non-zero baseline entry fails
    red as a stale baseline (ratchet-down required).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import NamedTuple

EXCLUDED_DIRS = frozenset({"tests", "benches", "examples", "target"})
UNWRAP_RE = re.compile(r"\.\s*unwrap\s*\(")
EXPECT_RE = re.compile(r"\.\s*expect\s*\(")
PANIC_RE = re.compile(r"\bpanic\s*!\s*[\(\[\{]")
CFG_TEST_INNER_RE = re.compile(r"^\s*cfg\s*\(\s*test\s*\)\s*$")


class Counts(NamedTuple):
    unwrap: int
    expect: int
    panic: int

    def is_zero(self) -> bool:
        return self.unwrap == 0 and self.expect == 0 and self.panic == 0


def is_excluded_path(rel_parts: tuple[str, ...]) -> bool:
    if any(part in EXCLUDED_DIRS for part in rel_parts[:-1]):
        return True
    name = rel_parts[-1]
    return name == "tests.rs" or name.endswith("_test.rs")


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def strip_comments_and_literals(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces, keeping code tokens."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]

        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Nested block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(" ")
            continue

        # Raw string literal: r#"..."#, br#"..."#, cr#"..."#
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
                i = n if end == -1 else end + len(closing)
                out.append(" ")
                continue

        # Normal string / byte string / C-string literal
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
            j = str_quote + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            i = j
            out.append(" ")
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
                while j < n and src[j] != "'":
                    j += 1
                if j < n:
                    j += 1
            elif j + 1 < n and src[j + 1] == "'":
                j += 2
            i = j
            out.append(" ")
            continue

        # Char literal vs lifetime ('a)
        if ch == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 3
                while j < n and src[j] != "'" and src[j] != "\n":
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
    """Given index of `[` in `#[...]` or `#![...]`, return index right after matching `]`."""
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
    # Also handle #[cfg(all(..., test, ...))] without `not(`
    stripped = re.sub(r"\s+", "", inside)
    if stripped.startswith("cfg(all(") and "not(" not in stripped:
        return bool(re.search(r"(?:^|[,(])test(?:[,)]|$)", stripped))
    return False


def _skip_attached_item(code: str, start: int) -> int:
    """Skip any chained `#[...]` attributes and the Rust item/stmt/field that follows."""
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
                    if code[nxt : nxt + 4] == "else" and (
                        nxt + 4 == n or not _is_ident_char(code[nxt + 4])
                    ):
                        seen_brace = False
                        i = nxt + 4
                        continue
                    return i + 1
            elif parens == 0 and brackets == 0:
                # Trailing struct field without comma before closing `}`
                return i
        elif ch in (";", ",") and parens == 0 and brackets == 0 and braces == 0:
            return i + 1
        i += 1
    return n


def strip_cfg_test(code: str) -> str:
    """Remove `#![cfg(test)]` files and `#[cfg(test)]` items/modules/fields."""
    out: list[str] = []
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
                        return ""
            elif j < n and code[j] == "[":
                end = _parse_attr_bracket(code, j)
                if _is_cfg_test_inner(code[j + 1 : end - 1]):
                    out.append(" ")
                    i = _skip_attached_item(code, end)
                    continue
        out.append(code[i])
        i += 1
    return "".join(out)


def count_file(path: pathlib.Path) -> Counts:
    src = path.read_text(encoding="utf-8", errors="replace")
    stripped = strip_comments_and_literals(src)
    prod = strip_cfg_test(stripped)
    if not prod:
        return Counts(0, 0, 0)
    return Counts(
        unwrap=len(UNWRAP_RE.findall(prod)),
        expect=len(EXPECT_RE.findall(prod)),
        panic=len(PANIC_RE.findall(prod)),
    )


def scan_workspace(root: pathlib.Path) -> dict[str, Counts]:
    results: dict[str, Counts] = {}
    for top in ("bins", "crates"):
        base = root / "server" / top
        if not base.is_dir():
            continue
        for rs_path in sorted(base.rglob("*.rs")):
            if not rs_path.is_file():
                continue
            rel = rs_path.relative_to(root)
            if is_excluded_path(rel.parts):
                continue
            counts = count_file(rs_path)
            if not counts.is_zero():
                results[rel.as_posix()] = counts
    return dict(sorted(results.items()))


def load_baseline(path: pathlib.Path) -> dict[str, Counts]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"Invalid baseline root object in {path}")
    if raw.get("schemaVersion") != 1:
        raise ValueError(f"Invalid baseline schemaVersion in {path}")
    files = raw.get("files")
    if not isinstance(files, dict):
        raise TypeError(f"Invalid baseline files map in {path}")
    out: dict[str, Counts] = {}
    for rel, entry in files.items():
        if not isinstance(rel, str) or not isinstance(entry, dict):
            raise TypeError(f"Invalid baseline entry for {rel!r}")
        c = Counts(
            unwrap=int(entry.get("unwrap", 0)),
            expect=int(entry.get("expect", 0)),
            panic=int(entry.get("panic", 0)),
        )
        if c.unwrap < 0 or c.expect < 0 or c.panic < 0:
            raise ValueError(f"Negative count in baseline for {rel}")
        out[rel] = c
    return out


def write_baseline(path: pathlib.Path, counts: dict[str, Counts]) -> None:
    payload = {
        "schemaVersion": 1,
        "files": {
            rel: {"unwrap": c.unwrap, "expect": c.expect, "panic": c.panic}
            for rel, c in sorted(counts.items())
            if not c.is_zero()
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=None)
    parser.add_argument("--baseline", type=pathlib.Path, default=None)
    parser.add_argument("--update-baseline", action="store_true")
    args = parser.parse_args()

    root = (args.root or pathlib.Path(__file__).resolve().parents[2]).resolve()
    baseline_path = (
        args.baseline or (root / "config" / "rust-unwrap-ratchet-baseline.json")
    ).resolve()

    actual = scan_workspace(root)

    if args.update_baseline:
        write_baseline(baseline_path, actual)
        total_u = sum(c.unwrap for c in actual.values())
        total_e = sum(c.expect for c in actual.values())
        total_p = sum(c.panic for c in actual.values())
        print(
            f"rust-unwrap-ratchet: wrote baseline {baseline_path} "
            f"({len(actual)} files: unwrap={total_u}, expect={total_e}, panic={total_p})"
        )
        return 0

    if not baseline_path.is_file():
        print(
            f"rust-unwrap-ratchet FAIL: baseline missing: {baseline_path}",
            file=sys.stderr,
        )
        return 1

    baseline = load_baseline(baseline_path)
    additions: list[str] = []
    stale: list[str] = []

    all_files = sorted(set(actual.keys()) | set(baseline.keys()))
    for rel in all_files:
        act = actual.get(rel, Counts(0, 0, 0))
        exp = baseline.get(rel, Counts(0, 0, 0))
        if act == exp:
            continue
        if rel in baseline and baseline[rel].is_zero():
            stale.append(f"  {rel}: zero-count entry should be removed from baseline")
        if act.unwrap > exp.unwrap or act.expect > exp.expect or act.panic > exp.panic:
            additions.append(
                f"  {rel}: actual=(unwrap={act.unwrap}, expect={act.expect}, panic={act.panic}) "
                f"> baseline=(unwrap={exp.unwrap}, expect={exp.expect}, panic={exp.panic})"
            )
        if act.unwrap < exp.unwrap or act.expect < exp.expect or act.panic < exp.panic:
            stale.append(
                f"  {rel}: actual=(unwrap={act.unwrap}, expect={act.expect}, panic={act.panic}) "
                f"< baseline=(unwrap={exp.unwrap}, expect={exp.expect}, panic={exp.panic})"
            )

    if additions or stale:
        if additions:
            print(
                "rust-unwrap-ratchet FAIL: new non-test .unwrap()/.expect()/panic!() detected:",
                file=sys.stderr,
            )
            for line in additions:
                print(line, file=sys.stderr)
        if stale:
            print(
                "rust-unwrap-ratchet FAIL: stale baseline entries (ratchet down required):",
                file=sys.stderr,
            )
            for line in stale:
                print(line, file=sys.stderr)
        return 1

    total_u = sum(c.unwrap for c in actual.values())
    total_e = sum(c.expect for c in actual.values())
    total_p = sum(c.panic for c in actual.values())
    print(
        f"rust-unwrap-ratchet: PASS ({len(actual)} files: "
        f"unwrap={total_u}, expect={total_e}, panic={total_p})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
