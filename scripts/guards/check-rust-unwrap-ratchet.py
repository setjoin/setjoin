#!/usr/bin/env python3
"""Exact-occurrence multiset ratchet for non-test .unwrap(), .expect(), and panic!().

Scans `server/{bins,crates}/**/*.rs`, excluding test-only files (`tests/`,
`benches/`, `examples/`, `*_test.rs`, `*_tests.rs`, `tests.rs`), comments, string/char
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

_CI_DIR = str(pathlib.Path(__file__).resolve().parents[1] / "ci")
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from rust_source_scanner import strip_cfg_test, strip_comments_and_literals

EXCLUDED_DIRS = frozenset({"tests", "benches", "examples", "target"})
UNWRAP_RE = re.compile(r"\.\s*unwrap\s*\(")
EXPECT_RE = re.compile(r"\.\s*expect\s*\(")
PANIC_RE = re.compile(r"\bpanic\s*!\s*[\(\[\{]")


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
    return name == "tests.rs" or name.endswith(("_test.rs", "_tests.rs"))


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
