#!/usr/bin/env python3
"""Fail if conformance fixtures contain hard-coded dates within the near-future horizon.

Prevents recorded conformance fixtures from rotting silently (#335): dates in
(today.year, today.year + horizon] (default horizon: 10 years) will become past dates
within a decade, flipping date-validation or expiry assertions. Move fixtures to safe
far-future years such as 2100, or ratchet pre-existing non-2031 exceptions in
conformance-future-dates-allowlist.txt.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ROOT = REPO_ROOT / "server" / "tests" / "conformance"
DEFAULT_ALLOWLIST = (
    REPO_ROOT / "scripts" / "guards" / "conformance-future-dates-allowlist.txt"
)

ISO_RE = re.compile(
    r"(?<![0-9A-Za-z-])(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])(?![0-9A-Fa-f-])"
)
ICAL_TS_RE = re.compile(
    r"(?<![0-9A-Za-z])(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])T\d{6}"
)
ICAL_PROP_RE = re.compile(
    r"(?:DTSTART|DTEND|EXDATE|RDATE|DUE|RECURRENCE-ID|DTSTAMP|REV)"
    r"(?:;[^:\r\n\\\"]*)*:([^\r\n\\\"]*)"
)
ICAL_DATE_RE = re.compile(
    r"(?<![0-9])(20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?![0-9])"
)
RFC2822_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-3]?\d)\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(20\d{2})(?![0-9A-Za-z])"
)


def find_near_future_dates(
    text: str, min_year: int, max_year: int
) -> list[tuple[int, str]]:
    """Return (year, snippet) pairs for dates with min_year < year <= max_year."""
    hits: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def record(year_str: str, snippet: str) -> None:
        year = int(year_str)
        if min_year < year <= max_year and (year, snippet) not in seen:
            seen.add((year, snippet))
            hits.append((year, snippet))

    for m in ISO_RE.finditer(text):
        record(m.group(1), m.group(0))
    for m in ICAL_TS_RE.finditer(text):
        record(m.group(1), m.group(0))
    for prop in ICAL_PROP_RE.finditer(text):
        for dm in ICAL_DATE_RE.finditer(prop.group(1)):
            record(dm.group(1), dm.group(0))
    for m in RFC2822_RE.finditer(text):
        record(m.group(1), m.group(0))
    return hits


def load_allowlist(path: Path) -> tuple[list[str], list[str]]:
    """Load allowlist entries and validate formatting, uniqueness, and sort order."""
    if not path.is_file():
        return [], [f"allowlist file not found: {path}"]

    errors: list[str] = []
    entries: list[str] = []
    seen: set[str] = set()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw != stripped or "\\" in stripped:
            errors.append(
                f"{path}:{lineno}: invalid whitespace or backslash in entry {raw!r}"
            )
            continue
        if stripped in seen:
            errors.append(f"{path}:{lineno}: duplicate allowlist entry {stripped!r}")
            continue
        seen.add(stripped)
        entries.append(stripped)

    if entries != sorted(entries):
        errors.append(f"{path}: allowlist entries must be sorted lexicographically")
    return entries, errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(
            os.environ.get("CONFORMANCE_FUTURE_DATES_ROOT", str(DEFAULT_ROOT))
        ),
        help="Conformance root directory to scan",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path(
            os.environ.get("CONFORMANCE_FUTURE_DATES_ALLOWLIST", str(DEFAULT_ALLOWLIST))
        ),
        help="Ratchet allowlist file path",
    )
    parser.add_argument(
        "--today",
        default=os.environ.get(
            "CONFORMANCE_FUTURE_DATES_TODAY", dt.date.today().isoformat()
        ),
        help="Override current date (YYYY-MM-DD) for deterministic tests",
    )
    parser.add_argument(
        "--horizon",
        type=int,
        default=10,
        help="Future-year horizon N (flags today.year < year <= today.year + N)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        today = dt.date.fromisoformat(args.today)
    except ValueError as exc:
        print(f"invalid --today date {args.today!r}: {exc}", file=sys.stderr)
        return 2

    root: Path = args.root
    if not root.is_dir():
        print(f"conformance root not found: {root}", file=sys.stderr)
        return 2

    min_year = today.year
    max_year = today.year + args.horizon

    allowlist, errors = load_allowlist(args.allowlist)
    allow_set = set(allowlist)

    flagged: dict[str, list[tuple[int, str]]] = {}
    scanned = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if "__pycache__" in path.parts or path.suffix in {".md", ".pyc"}:
            continue
        if path.name == "divergences.json":
            continue
        scanned += 1
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        hits = find_near_future_dates(text, min_year, max_year)
        if hits:
            flagged[rel] = hits

    unallowlisted = sorted(rel for rel in flagged if rel not in allow_set)
    stale = sorted(rel for rel in allowlist if rel not in flagged)

    for rel in unallowlisted:
        samples = ", ".join(s for _, s in flagged[rel][:4])
        errors.append(
            f"near-future date ({min_year + 1}..{max_year}) in {rel}: {samples}"
        )
    for rel in stale:
        errors.append(f"stale allowlist entry (no near-future date found): {rel}")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"conformance-future-dates: PASS ({scanned} files scanned; "
        f"{len(allowlist)} allowlisted; horizon {min_year + 1}..{max_year})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
