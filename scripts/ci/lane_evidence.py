"""Verify the passing test multiset from the nextest lane profile's JUnit report."""

import argparse
import re
import shutil
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from lane_selection import Selector, filter_toml, read_json, read_list, shard_tests


def require_exact(actual: Counter[Selector], expected: set[Selector]):
    if not actual:
        raise ValueError("empty JUnit report")
    for key, count in actual.items():
        if count != 1:
            raise ValueError(f"duplicate test {key!r}")
    planned = Counter(expected)
    for label, difference in (
        ("missing", planned - actual),
        ("unexpected", actual - planned),
    ):
        if difference:
            raise ValueError(
                f"{len(difference)} {label} test(s): {sorted(difference)[:5]}"
            )


def validate_children(node, tags: set[str]):
    for child in node:
        if child.tag not in tags:
            raise ValueError(f"unexpected <{child.tag}> in <{node.tag}>")
    for key in node.attrib:
        if re.search(
            r"status|retr|rerun|flak|ignor|result|attempt", key, re.IGNORECASE
        ):
            raise ValueError(f"unexpected {key} on <{node.tag}>")


def validate_counts(node, count: int):
    if not count:
        raise ValueError(f"empty JUnit {node.tag}")
    for key, expected in (
        ("tests", count),
        ("skipped", 0),
        ("failures", 0),
        ("errors", 0),
    ):
        if node.get(key) != str(expected):
            raise ValueError(
                f"{node.tag} {node.get('name')} has {key}={node.get(key)!r}, expected {expected}"
            )


SUCCESS = re.compile(
    r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s"
)


SKIP = re.compile(r"[A-Z][A-Z0-9-]*-SKIP \(reason=")
RUN = re.compile(
    r"^\s*Nextest run ID ([a-f0-9-]{36}) with nextest profile: lane\s*$", re.MULTILINE
)


def read_log(path: Path) -> str:
    text = path.read_text(errors="replace")
    if not text.strip():
        raise ValueError(f"{path}: empty log")
    if SKIP.search(text):
        raise ValueError(f"{path}: DB skip marker")
    return text


def validate_case(binary: str, case) -> Selector:
    validate_children(case, {"system-out", "system-err"})
    name = case.get("name", "")
    if not name.strip() or case.get("classname") != binary:
        raise ValueError(f"{binary}::{name}: missing name or mismatched classname")
    if (
        len(case.findall("system-out")) != 1
        or len(case.findall("system-err")) > 1
        or any(len(c) for c in case)
    ):
        raise ValueError(f"{binary}::{name}: missing or ambiguous libtest output")
    if any(SKIP.search(c.text or "") for c in case):
        raise ValueError(f"{binary}::{name}: DB skip marker in JUnit")
    lines = case.findtext("system-out").splitlines()
    results = [line for line in lines if line.startswith("test result:")]
    if (
        len(results) != 1
        or not SUCCESS.fullmatch(results[0])
        or lines.count("running 1 test") != 1
        or not any(
            line.endswith((f"test {name} ... ok", f"test {name} - should panic ... ok"))
            for line in lines
        )
    ):
        raise ValueError(f"{binary}::{name}: missing unique passing libtest result")
    return binary, name


def verify_junit(report: Path, log: Path, expected: set[Selector]) -> Counter[Selector]:
    if not report.stat().st_size:
        raise ValueError(f"{report}: empty JUnit file")
    try:
        root = ET.parse(report).getroot()
    except ET.ParseError as error:
        raise ValueError(f"{report}: invalid XML: {error}") from error
    if RUN.findall(read_log(log)) != [root.get("uuid")]:
        raise ValueError(f"{report}: stale or missing nextest run ID")
    if root.tag != "testsuites" or root.get("name") != "nextest-run":
        raise ValueError(f"{report}: expected nextest testsuites")
    validate_children(root, {"testsuite"})
    actual = Counter()
    suites = set()
    for suite in root:
        binary = suite.get("name")
        if not binary or binary in suites:
            raise ValueError(f"{report}: empty or duplicate suite {binary!r}")
        suites.add(binary)
        validate_children(suite, {"testcase"})
        validate_counts(suite, len(suite))
        actual.update(validate_case(binary, case) for case in suite)
    validate_counts(root, actual.total())
    require_exact(actual, expected)
    return actual


def verify_coverage(path: Path) -> int:
    """Validate native llvm-cov export segments before accepting or publishing the shard."""
    try:
        data = read_json(path).get("data")
    except (TypeError, ValueError) as error:
        raise ValueError(f"{path}: invalid coverage JSON: {error}") from error
    if not isinstance(data, list) or not data:
        raise ValueError(f"{path}: missing LLVM coverage data")
    mapped = False
    count = 0
    for unit in data:
        files = unit.get("files") if isinstance(unit, dict) else None
        if not isinstance(files, list) or not files:
            raise ValueError(f"{path}: missing LLVM coverage files")
        count += len(files)
        for file in files:
            name = file.get("filename") if isinstance(file, dict) else None
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"{path}: missing coverage filename")
            segments = file.get("segments")
            if not isinstance(segments, list):
                raise TypeError(f"{name}: missing LLVM segments")
            in_scope = re.search(r"(?:^|/)server/(crates|bins)/.+\.rs$", name)
            for segment in segments:
                if (
                    not isinstance(segment, list)
                    or len(segment) != 6
                    or not all(type(x) is int for x in segment[:3])
                    or not all(type(x) is bool for x in segment[3:])
                    or min(segment[:2]) < 1
                    or segment[2] < 0
                ):
                    raise ValueError(f"{name}: invalid LLVM segment {segment!r}")
                if in_scope and segment[3] and not segment[5]:
                    mapped = True
    if not mapped:
        raise ValueError(f"{path}: no usable in-scope LLVM segments")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--junit", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--filtered", action="store_true")
    parser.add_argument("--shard", metavar="K/N")
    parser.add_argument("--filter", type=Path)
    args = parser.parse_args()
    if bool(args.shard) != bool(args.filter) or (args.shard and args.filtered):
        parser.error("use --shard with --filter for an unfiltered build list")
    tests, _ = read_list(args.list, filtered=args.filtered)
    if args.shard:
        tests = shard_tests(tests, args.shard)
        if args.filter.read_text() != filter_toml(tests):
            raise ValueError("nextest filter differs from the build's shard assignment")
    reports = {path.resolve() for path in args.junit if path.is_file()}
    if len(reports) != 1:
        raise ValueError(f"expected one fresh JUnit file, got {len(reports)}")
    report = reports.pop()
    if args.output and report != args.output.resolve():
        shutil.copyfile(report, args.output)
    verify_junit(report, args.log, tests)
    print(f"nextest: verified {len(tests)} passing selectors")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, OSError, ET.ParseError) as error:
        raise SystemExit(f"nextest evidence: {error}")
