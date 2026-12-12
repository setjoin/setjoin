"""Selector identities shared by the planner, nextest verifier and coverage exporter."""

import hashlib
import json
import re
from pathlib import Path

Selector = tuple[str, str]
REGEX_META = re.compile(r"([\\^$.|?*+()\[\]{}/])")
REGEX_CHUNK_SIZE = 200


def _unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError(f"invalid JSON number {value}")


def read_json(path: Path) -> dict:
    doc = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_invalid_constant,
    )
    if not isinstance(doc, dict):
        raise TypeError(f"{path}: expected a JSON object")
    return doc


def read_list(
    path: Path, *, filtered: bool = False
) -> tuple[set[Selector], dict[str, str]]:
    document = read_json(path)
    suites = document.get("rust-suites")
    if not isinstance(suites, dict):
        raise TypeError(f"{path}: invalid rust-suites")
    tests = set()
    listed = 0
    binaries = {}
    for binary, suite in suites.items():
        if (
            not re.fullmatch(r"[\w.:-]+(?:/[\w.-]+)?", binary)
            or not isinstance(suite, dict)
            or suite.get("binary-id") != binary
        ):
            raise ValueError(f"invalid binary-id for {binary!r}")
        binary_path = suite.get("binary-path")
        if not isinstance(binary_path, str) or not Path(binary_path).is_absolute():
            raise ValueError(f"{binary}: invalid binary-path")
        binaries[binary] = binary_path
        if (
            filtered
            and suite.get("status") in ("skipped", "skipped-default-filter")
            and suite.get("testcases") == {}
        ):
            continue
        if suite.get("status") != "listed":
            raise ValueError(f"{binary}: invalid suite status")
        cases = suite.get("testcases")
        if not isinstance(cases, dict):
            raise TypeError(f"{binary}: invalid testcases")
        listed += len(cases)
        for name, case in cases.items():
            if (
                not name.strip()
                or not name.isprintable()
                or "'" in name
                or not isinstance(case, dict)
            ):
                raise ValueError(f"{binary}: invalid test name or case {name!r}")
            # Filtered listings use --run-ignored all so the expression, not an
            # ignore attribute, decides which cases must appear in the report.
            status = case.get("filter-match")
            if (
                filtered
                and isinstance(status, dict)
                and status.get("status") == "mismatch"
            ):
                if status.get("reason") not in (
                    "expression",
                    "partition",
                    "default-filter",
                ):
                    raise ValueError(
                        f"{binary}::{name}: unexpected filter-match reason"
                    )
                if not isinstance(case.get("ignored"), bool):
                    raise ValueError(f"{binary}::{name}: invalid ignored flag")
                continue
            if case.get("ignored") is not False:
                raise ValueError(f"{binary}::{name}: ignored or missing ignored flag")
            if status != {"status": "matches"}:
                raise ValueError(f"{binary}::{name}: invalid filter-match")
            tests.add((binary, name))
    if not tests:
        raise ValueError(f"{path}: zero runnable tests")
    count = document.get("test-count")
    if type(count) is not int or count != listed:
        raise ValueError(f"{path}: test-count {count!r} does not match {listed} tests")
    return tests, binaries


def parse_shard(text: str) -> tuple[int, int]:
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", text)
    if not match or int(match[1]) > int(match[2]):
        raise ValueError(f"--shard takes K/N with 1 <= K <= N, got {text!r}")
    return int(match[1]), int(match[2])


def partition(tests: set[Selector], count: int) -> list[set[Selector]]:
    """Round-robin the stable hash order so large suites span the available shards."""
    if not 1 <= count <= min(12, len(tests)):
        raise ValueError(
            f"shard count {count} must be in 1..12 with at least one test per shard"
        )
    ordered = sorted(
        tests, key=lambda t: (hashlib.sha256("\0".join(t).encode()).digest(), t)
    )
    shards = [set(ordered[i::count]) for i in range(count)]
    sizes = [len(shard) for shard in shards]
    if (
        sum(sizes) != len(tests)
        or set.union(*shards) != tests
        or max(sizes) - min(sizes) > 1
    ):
        raise ValueError("invalid shard partition")
    return shards


def shard_tests(tests: set[Selector], shard: str) -> set[Selector]:
    k, count = parse_shard(shard)
    return partition(tests, count)[k - 1]


def filter_toml(tests: set[Selector]) -> str:
    by_binary = {}
    for binary, name in sorted(tests):
        by_binary.setdefault(binary, []).append(REGEX_META.sub(r"\\\1", name))
    clauses = []
    for binary, names in by_binary.items():
        chunks = [
            "test(/^(?:" + "|".join(names[start : start + REGEX_CHUNK_SIZE]) + ")$/)"
            for start in range(0, len(names), REGEX_CHUNK_SIZE)
        ]
        expression = chunks[0] if len(chunks) == 1 else "(" + " | ".join(chunks) + ")"
        clauses.append(f"(binary_id(={binary}) & {expression})")
    return "[profile.lane]\ndefault-filter = '''\n" + " |\n".join(clauses) + "\n'''\n"
