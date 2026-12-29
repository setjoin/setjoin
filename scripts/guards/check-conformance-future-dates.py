#!/usr/bin/env python3
"""Fail on hard-coded near-future dates in conformance and Rust integration tests.

Prevents date-validation and expiry assertions from rotting silently (#335).
Use relative dates or safe far-future dates such as 2100. Keep pre-existing
exceptions in conformance-future-dates-allowlist.txt.
"""

from __future__ import annotations

import argparse
import calendar
import datetime as dt
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFORMANCE_ROOT = Path("server/tests/conformance")
ALLOWLIST_PATH = Path("scripts/guards/conformance-future-dates-allowlist.txt")
RUST_TEST_ROOT_GLOBS = ("server/bins/*/tests", "server/crates/*/tests")

ISO_RE = re.compile(
    r"(?<![0-9A-Za-z-])([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])(?![0-9A-Fa-f-])"
)
ICAL_TS_RE = re.compile(
    r"(?<![0-9A-Za-z])(\d{4})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])T\d{6}",
    re.ASCII | re.IGNORECASE,
)
ICAL_PROP_RE = re.compile(
    r"(?:(?<![0-9A-Za-z-])|\\n)(?:DTSTART|DTEND|EXDATE|RDATE|DUE|RECURRENCE-ID|DTSTAMP|REV)"
    r"(?:;[^:\r\n\\\"]*)?:([^\r\n\\\"]*)",
    re.ASCII | re.IGNORECASE,
)
ICAL_DATE_RE = re.compile(
    r"(?<![0-9])([0-9]{4})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?![0-9])"
)
RFC2822_RE = re.compile(
    r"(?<![0-9A-Za-z])([0-3]?\d)\s+"
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(\d{4})(?![0-9A-Za-z])",
    re.ASCII | re.IGNORECASE,
)
RFC2822_MONTHS = {
    name: number
    for number, name in enumerate(
        [
            "Jan",
            "Feb",
            "Mar",
            "Apr",
            "May",
            "Jun",
            "Jul",
            "Aug",
            "Sep",
            "Oct",
            "Nov",
            "Dec",
        ],
        1,
    )
}


def find_near_future_dates(text: str, start: dt.date, deadline: dt.date) -> list[str]:
    """Return distinct snippets with valid calendar dates in the inclusive window."""
    hits: dict[str, None] = {}

    def record(year: int, month: int, day: int, snippet: str) -> None:
        try:
            parsed_date = dt.date(year, month, day)
        except ValueError:
            return
        if start <= parsed_date <= deadline:
            hits[snippet] = None

    for pattern in (ISO_RE, ICAL_TS_RE):
        for match in pattern.finditer(text):
            record(*map(int, match.groups()), match.group(0))
    for prop in ICAL_PROP_RE.finditer(text):
        for match in ICAL_DATE_RE.finditer(prop.group(1)):
            record(*map(int, match.groups()), match.group(0))
    for match in RFC2822_RE.finditer(text):
        day, month, year = match.groups()
        record(int(year), RFC2822_MONTHS[month.title()], int(day), match.group(0))
    return list(hits)


def load_allowlist(path: Path) -> tuple[dict[str, dt.date | None], list[str]]:
    """Load entries sorted by path, with an optional exact ISO date pin."""
    if not path.is_file():
        return {}, [f"allowlist file not found: {path}"]

    errors: list[str] = []
    entries: dict[str, dt.date | None] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw != stripped or "\\" in stripped:
            errors.append(
                f"{path}:{lineno}: invalid whitespace or backslash in entry {raw!r}"
            )
            continue
        key, separator, token = stripped.partition(" @ ")
        pinned = None
        if separator:
            try:
                pinned = dt.date.fromisoformat(token)
                if pinned.isoformat() != token or key != key.strip():
                    raise ValueError
            except ValueError:
                errors.append(f"{path}:{lineno}: invalid date pin in {stripped!r}")
                continue
        if key in entries:
            errors.append(f"{path}:{lineno}: duplicate allowlist entry {key!r}")
            continue
        entries[key] = pinned

    if list(entries) != sorted(entries):
        errors.append(f"{path}: allowlist entries must be sorted lexicographically")
    return entries, errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root for default scan and allowlist paths",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=os.environ.get("CONFORMANCE_FUTURE_DATES_ROOT"),
        help="Scan only this conformance root instead of the default test directories",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=os.environ.get("CONFORMANCE_FUTURE_DATES_ALLOWLIST"),
        help="Ratchet allowlist file path",
    )
    parser.add_argument(
        "--today",
        default=os.environ.get(
            "CONFORMANCE_FUTURE_DATES_TODAY",
            dt.datetime.now(dt.timezone.utc).date().isoformat(),
        ),
        help="Override current date (YYYY-MM-DD) for deterministic tests",
    )
    parser.add_argument(
        "--horizon",
        type=int,
        default=10,
        help="Flag dates from today through the same calendar day N years later",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        today = dt.date.fromisoformat(args.today)
    except ValueError as exc:
        print(f"invalid --today date {args.today!r}: {exc}", file=sys.stderr)
        return 2

    root = args.root or args.repo_root / CONFORMANCE_ROOT
    if not root.is_dir():
        print(f"conformance root not found: {root}", file=sys.stderr)
        return 2

    end_year = today.year + args.horizon
    if args.horizon < 0 or end_year > dt.MAXYEAR:
        print(f"invalid --horizon {args.horizon!r}", file=sys.stderr)
        return 2
    # A horizon ending in a non-leap year clamps February 29 to February 28.
    end_day = min(today.day, calendar.monthrange(end_year, today.month)[1])
    deadline = today.replace(year=end_year, day=end_day)
    window = f"{today}..{deadline}"

    allowlist, errors = load_allowlist(
        args.allowlist or args.repo_root / ALLOWLIST_PATH
    )

    # Preserve the existing conformance keys. Rust test keys are repo-relative.
    scan_roots = [(root, root)]
    if args.root is None:
        scan_roots.extend(
            (test_root, args.repo_root)
            for pattern in RUST_TEST_ROOT_GLOBS
            for test_root in sorted(args.repo_root.glob(pattern))
        )

    flagged: dict[str, list[str]] = {}
    matched_pins: set[str] = set()
    scanned = 0
    for scan_root, key_root in scan_roots:
        for path in sorted(scan_root.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in {".md", ".pyc"}:
                continue
            scanned += 1
            rel = path.relative_to(key_root).as_posix()
            contents = path.read_text(encoding="utf-8", errors="ignore")
            hits = find_near_future_dates(contents, today, deadline)
            if hits:
                flagged[rel] = hits
            pinned = allowlist.get(rel)
            if pinned is not None and pinned.isoformat() in find_near_future_dates(
                contents, pinned, pinned
            ):
                matched_pins.add(rel)

    unallowlisted = sorted(flagged.keys() - allowlist.keys())
    stale = sorted(
        rel
        for rel, pinned in allowlist.items()
        if rel not in (flagged if pinned is None else matched_pins)
    )

    for rel in unallowlisted:
        samples = ", ".join(flagged[rel][:4])
        errors.append(f"near-future date ({window}) in {rel}: {samples}")
    for rel in stale:
        pinned = allowlist[rel]
        date = f"pinned date {pinned}" if pinned is not None else "near-future date"
        errors.append(f"stale allowlist entry (missing file or {date}): {rel}")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"conformance-future-dates: PASS ({scanned} files scanned; "
        f"{len(allowlist)} allowlisted; horizon {window})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
