#!/usr/bin/env python3
"""Changed-line coverage reporter and gate for Rust server code (llvm-cov JSON / LCOV).

Maps merged `llvm-cov export --format=text` JSON (or LCOV `lcov.info`) against
`git diff --find-renames` vs base ref plus untracked `.rs` files in scope, applies
narrow mechanical exclusions (`config/rust-coverage-exclusions.json`), and enforces
90% standard / 95% critical-path changed-line coverage.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = "config/rust-coverage-exclusions.json"
DEFAULT_OUTPUT = "test-results/rust-changed-coverage.json"
HUNK_RE = re.compile(r"\+(\d+)(?:,(\d+))?")
ZERO_SHA_RE = re.compile(r"^0+$")
CFG_TEST_RE = re.compile(r"^\s*#\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--base", default=os.environ.get("COVERAGE_BASE", ""))
    parser.add_argument("--diff-file", type=Path, default=None)
    parser.add_argument("--coverage", action="extend", nargs="+", default=[], metavar="FILE")
    parser.add_argument("--config", type=Path, default=Path(DEFAULT_CONFIG))
    parser.add_argument("--threshold", type=float, default=90.0)
    parser.add_argument("--critical-threshold", type=float, default=95.0)
    parser.add_argument("--mode", choices=("report", "enforce"), default="report")
    parser.add_argument("--fail-missing", action="store_true")
    parser.add_argument("--no-include-untracked", action="store_true")
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    args = parser.parse_args(argv)
    if not (0 <= args.threshold <= 100):
        parser.error("--threshold must be between 0 and 100")
    if not (0 <= args.critical_threshold <= 100):
        parser.error("--critical-threshold must be between 0 and 100")
    args.root = args.root.resolve()
    if args.diff_file is not None:
        args.diff_file = (args.root / args.diff_file).resolve()
    args.config = (args.root / args.config).resolve()
    args.coverage = [(args.root / c).resolve() for c in args.coverage]
    if args.output is not None:
        args.output = (args.root / args.output).resolve()
    return args


def run_git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def resolve_base(root: Path, requested: str) -> str:
    req = (requested or "").strip()
    if req and not ZERO_SHA_RE.match(req):
        res = run_git(root, "merge-base", req, "HEAD")
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
        raise ValueError(f"cannot determine merge-base for requested coverage base {req}")
    for args in (("merge-base", "origin/main", "HEAD"), ("merge-base", "main", "HEAD"), ("rev-parse", "HEAD^")):
        res = run_git(root, *args)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    raise ValueError("cannot determine coverage base; pass --base REF")


def load_diff(root: Path, diff_file: Path | None, requested_base: str, scopes: list[str]) -> tuple[str, str | None]:
    if diff_file is not None:
        if not diff_file.is_file():
            raise ValueError(f"diff file does not exist: {diff_file}")
        return diff_file.read_text(encoding="utf-8"), None
    base = resolve_base(root, requested_base)
    cmd = ["diff", "--find-renames", "--unified=0", "--no-color", base, "--", *scopes]
    res = run_git(root, *cmd)
    if res.returncode != 0:
        raise ValueError(f"git diff failed: {res.stderr.strip() or res.stdout.strip()}")
    return res.stdout, base


def list_untracked_files(root: Path, scopes: list[str], extensions: list[str]) -> dict[str, set[int]]:
    res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "-z", "--", *scopes],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise ValueError(f"git ls-files failed: {res.stderr.decode('utf-8', errors='replace').strip()}")
    untracked: dict[str, set[int]] = {}
    for raw_entry in res.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        rel = raw_entry.decode("utf-8", errors="strict").replace("\\", "/")
        if not any(rel.endswith(ext) for ext in extensions):
            continue
        path = root / rel
        if not path.is_file():
            continue
        line_count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
        if line_count > 0:
            untracked[rel] = set(range(1, line_count + 1))
    return untracked


def normalize_repo_path(root: Path, filename: str, scopes: list[str]) -> str:
    raw = filename.replace("\\", "/")
    candidate = Path(raw)
    if candidate.is_absolute():
        resolved = candidate.resolve()
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError:
            for scope in scopes:
                marker = "/" + scope.lstrip("/")
                idx = raw.find(marker)
                if idx != -1:
                    return raw[idx + 1 :]
            return raw.lstrip("/")
    return PurePosixPath(raw).as_posix().lstrip("./")


def load_config(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if (
        data.get("schemaVersion") != 1
        or not isinstance(data.get("scope"), list)
        or not isinstance(data.get("extensions"), list)
        or not isinstance(data.get("exclude"), list)
        or not isinstance(data.get("critical"), list)
    ):
        raise ValueError("invalid rust-coverage config schema")
    return data


def glob_regex(pattern: str) -> re.Pattern[str]:
    out = ["^"]
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*" and i + 1 < len(pattern) and pattern[i + 1] == "*":
            if i + 2 < len(pattern) and pattern[i + 2] == "/":
                out.append("(?:.*/)?")
                i += 3
                continue
            out.append(".*")
            i += 2
            continue
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    out.append("$")
    return re.compile("".join(out))


def parse_changed_lines(diff_text: str) -> dict[str, set[int]]:
    files: dict[str, set[int]] = {}
    current = ""
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            val = line[4:].strip()
            if val.startswith('"') and val.endswith('"'):
                val = val[1:-1]
            if val == "/dev/null":
                current = ""
            else:
                current = val.removeprefix("b/")
                files.setdefault(current, set())
            continue
        if not current or not line.startswith("@@ "):
            continue
        match = HUNK_RE.search(line)
        if not match:
            continue
        start = int(match.group(1))
        count = 1 if match.group(2) is None else int(match.group(2))
        for num in range(start, start + count):
            files[current].add(num)
    return files


def find_cfg_test_lines(source_text: str) -> set[int]:
    """Return 1-based line numbers belonging to #[cfg(test)] items in a Rust source file."""
    lines = source_text.splitlines()
    if not any("#" in line and "cfg" in line and "test" in line for line in lines):
        return set()

    excluded: set[int] = set()
    n = len(source_text)
    line_starts = [0]
    for idx, ch in enumerate(source_text):
        if ch == "\n":
            line_starts.append(idx + 1)

    def line_of(pos: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if line_starts[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1

    i = 0
    block_comment_depth = 0
    in_line_comment = False
    in_cfg_test = False
    cfg_start_line = 0
    brace_depth = 0
    saw_open_brace = False
    bracket_depth = 0

    while i < n:
        ch = source_text[i]
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if block_comment_depth > 0:
            if source_text.startswith("/*", i):
                block_comment_depth += 1
                i += 2
                continue
            if source_text.startswith("*/", i):
                block_comment_depth -= 1
                i += 2
                continue
            i += 1
            continue
        if source_text.startswith("//", i):
            in_line_comment = True
            i += 2
            continue
        if source_text.startswith("/*", i):
            block_comment_depth = 1
            i += 2
            continue
        # Raw string literal: r"..." / r#"..."# / br#"..."#
        raw_match = re.match(r"b?r(#*)\"", source_text[i:])
        if raw_match:
            hashes = raw_match.group(1)
            i += len(raw_match.group(0))
            end_tok = '"' + hashes
            end_pos = source_text.find(end_tok, i)
            i = n if end_pos == -1 else end_pos + len(end_tok)
            continue
        # Normal / byte string literal
        if ch == '"' or (ch == "b" and i + 1 < n and source_text[i + 1] == '"'):
            i += 2 if ch == "b" else 1
            while i < n:
                if source_text[i] == "\\":
                    i += 2
                    continue
                if source_text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char literal (distinguished from lifetimes like 'a or 'static)
        if ch == "'" or (ch == "b" and i + 1 < n and source_text[i + 1] == "'"):
            start_q = i + 1 if ch == "b" else i
            if start_q + 2 < n and source_text[start_q + 1] == "\\":
                end_q = source_text.find("'", start_q + 2)
                if end_q != -1 and end_q - start_q <= 10 and "\n" not in source_text[start_q:end_q]:
                    i = end_q + 1
                    continue
            elif start_q + 2 < n and source_text[start_q + 2] == "'" and source_text[start_q + 1] != "\n":
                i = start_q + 3
                continue

        if not in_cfg_test and (i == 0 or source_text[i - 1] == "\n"):
            line_end = source_text.find("\n", i)
            cur_line = source_text[i:] if line_end == -1 else source_text[i:line_end]
            if CFG_TEST_RE.match(cur_line):
                in_cfg_test = True
                cfg_start_line = line_of(i)
                brace_depth = 0
                saw_open_brace = False
                bracket_depth = 0

        if in_cfg_test:
            if ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                brace_depth += 1
                saw_open_brace = True
            elif ch == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    if saw_open_brace and brace_depth == 0:
                        end_line = line_of(i)
                        excluded.update(range(cfg_start_line, end_line + 1))
                        in_cfg_test = False
            elif ch == ";" and not saw_open_brace and bracket_depth == 0:
                end_line = line_of(i)
                excluded.update(range(cfg_start_line, end_line + 1))
                in_cfg_test = False
        i += 1

    return excluded


def llvm_segments_to_line_hits(segments: list) -> dict[int, int]:
    hits: dict[int, int] = {}
    if not segments:
        return hits
    for idx, seg in enumerate(segments):
        if not isinstance(seg, list) or len(seg) < 6:
            raise ValueError("malformed llvm-cov segment entry")
        line, _col, count, has_count, _is_entry, is_gap = seg[:6]
        if not has_count or is_gap:
            continue
        if idx + 1 < len(segments):
            next_line, next_col = segments[idx + 1][0], segments[idx + 1][1]
            end_line = next_line - 1 if next_col == 1 else next_line
        else:
            end_line = line
        end_line = max(end_line, line)
        for ln in range(line, end_line + 1):
            prev = hits.get(ln)
            hits[ln] = count if prev is None else max(prev, count)
    return hits


def parse_llvm_cov_json(doc: dict, root: Path, scopes: list[str], out: dict[str, dict[int, int]]) -> None:
    data = doc.get("data")
    if not isinstance(data, list) or not data:
        raise ValueError("invalid llvm-cov JSON: missing data array")
    for group in data:
        files = group.get("files")
        if not isinstance(files, list):
            raise TypeError("invalid llvm-cov JSON: missing files list")
        for rec in files:
            filename = rec.get("filename")
            if not isinstance(filename, str):
                raise TypeError("invalid llvm-cov JSON: file missing filename")
            if "segments" not in rec:
                raise ValueError(f"llvm-cov JSON missing segments for {filename} (export without --summary-only)")
            rel = normalize_repo_path(root, filename, scopes)
            line_hits = llvm_segments_to_line_hits(rec["segments"])
            target = out.setdefault(rel, {})
            for ln, count in line_hits.items():
                target[ln] = max(target.get(ln, 0), count)


def parse_lcov(raw: str, root: Path, scopes: list[str], out: dict[str, dict[int, int]]) -> None:
    current: str | None = None
    saw_record = False
    for line in raw.splitlines():
        if line.startswith("SF:"):
            current = normalize_repo_path(root, line[3:].strip(), scopes)
            out.setdefault(current, {})
            saw_record = True
        elif line.startswith("DA:") and current is not None:
            parts = line[3:].split(",")
            if len(parts) < 2:
                raise ValueError(f"malformed LCOV DA record: {line}")
            ln = int(parts[0])
            count = int(parts[1])
            target = out[current]
            target[ln] = max(target.get(ln, 0), count)
        elif line == "end_of_record":
            current = None
    if not saw_record:
        raise ValueError("invalid LCOV file: no SF records found")


def load_coverage_files(paths: list[Path], root: Path, scopes: list[str]) -> dict[str, dict[int, int]]:
    if not paths:
        raise ValueError("no coverage input file supplied (--coverage)")
    merged: dict[str, dict[int, int]] = {}
    for path in paths:
        if not path.is_file():
            raise ValueError(f"coverage file does not exist: {path}")
        raw = path.read_text(encoding="utf-8")
        if not raw.strip():
            raise ValueError(f"coverage file is empty: {path}")
        stripped = raw.lstrip()
        if path.suffix in (".info", ".lcov") or stripped.startswith(("SF:", "TN:")):
            parse_lcov(raw, root, scopes, merged)
        else:
            doc = json.loads(raw)
            parse_llvm_cov_json(doc, root, scopes, merged)
    return merged


def write_report(path: Path | None, report: dict) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    resolved_base: str | None = args.base or None
    try:
        config = load_config(args.config)
        scopes = config["scope"]
        extensions = config["extensions"]
        exclusions = [glob_regex(e["pattern"] if isinstance(e, dict) else e) for e in config["exclude"]]
        critical_patterns = [glob_regex(p) for p in config["critical"]]
        coverage_by_file = load_coverage_files(args.coverage, args.root, scopes)
        diff_text, resolved_base = load_diff(args.root, args.diff_file, args.base, scopes)
        changed = parse_changed_lines(diff_text)
        if args.diff_file is None and not args.no_include_untracked:
            for ufile, ulines in list_untracked_files(args.root, scopes, extensions).items():
                changed.setdefault(ufile, set()).update(ulines)
    except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError) as err:
        report = {
            "schemaVersion": 1,
            "mode": args.mode,
            "status": "not-ready",
            "detail": str(err),
            "threshold": args.threshold,
            "criticalThreshold": args.critical_threshold,
        }
        write_report(args.output, report)
        print(f"rust-changed-coverage: NOT-READY — {err}")
        return 1 if (args.mode == "enforce" or args.fail_missing) else 0

    excluded_files: list[str] = []
    unattributed_files: list[str] = []
    file_results: list[dict] = []
    exec_lines = 0
    cov_lines = 0
    crit_exec = 0
    crit_cov = 0

    for filename in sorted(changed):
        if not (any(filename.startswith(s) for s in scopes) and any(filename.endswith(e) for e in extensions)):
            continue
        if any(rx.match(filename) for rx in exclusions):
            excluded_files.append(filename)
            continue
        lines = set(changed[filename])
        disk_path = args.root / filename
        if disk_path.is_file():
            cfg_test_lines = find_cfg_test_lines(disk_path.read_text(encoding="utf-8", errors="replace"))
            if cfg_test_lines:
                lines -= cfg_test_lines
        if not lines:
            continue
        hits = coverage_by_file.get(filename)
        if hits is None:
            unattributed_files.append(filename)
            continue
        executable = sorted(ln for ln in lines if ln in hits)
        covered = [ln for ln in executable if hits[ln] > 0]
        missed = [ln for ln in executable if hits[ln] == 0]
        exec_lines += len(executable)
        cov_lines += len(covered)
        is_crit = any(rx.match(filename) for rx in critical_patterns)
        if is_crit:
            crit_exec += len(executable)
            crit_cov += len(covered)
        file_results.append({
            "file": filename,
            "critical": is_crit,
            "changedLines": len(lines),
            "executableLines": len(executable),
            "coveredLines": len(covered),
            "missedLines": missed,
        })

    percent = 100.0 if exec_lines == 0 else round((cov_lines / exec_lines) * 100.0, 2)
    crit_percent = None if crit_exec == 0 else round((crit_cov / crit_exec) * 100.0, 2)
    status = "pass"
    if unattributed_files:
        status = "not-ready"
    elif exec_lines > 0 and percent < args.threshold:
        status = "below-threshold"
    elif crit_percent is not None and crit_percent < args.critical_threshold:
        status = "critical-below-threshold"

    report = {
        "schemaVersion": 1,
        "generatedAt": datetime.now(UTC).isoformat(),
        "mode": args.mode,
        "base": resolved_base,
        "threshold": args.threshold,
        "criticalThreshold": args.critical_threshold,
        "status": status,
        "noExecutableChanges": exec_lines == 0 and not unattributed_files,
        "percent": percent,
        "executableLines": exec_lines,
        "coveredLines": cov_lines,
        "criticalPercent": crit_percent,
        "criticalExecutableLines": crit_exec,
        "criticalCoveredLines": crit_cov,
        "files": file_results,
        "excludedFiles": sorted(excluded_files),
        "unattributedFiles": sorted(unattributed_files),
    }
    write_report(args.output, report)
    print(
        f"rust-changed-coverage: {status.upper()} — {cov_lines}/{exec_lines} executable changed line(s) covered "
        f"({percent}%, target {args.threshold}%)"
    )
    if crit_percent is not None:
        print(
            f"rust-changed-coverage: critical paths {crit_cov}/{crit_exec} covered "
            f"({crit_percent}%, target {args.critical_threshold}%)"
        )
    if status in ("below-threshold", "critical-below-threshold"):
        for entry in file_results:
            if entry["missedLines"]:
                crit_tag = " [critical]" if entry["critical"] else ""
                missed_s = ", ".join(str(x) for x in entry["missedLines"])
                print(
                    f"rust-changed-coverage: missed {entry['file']}{crit_tag} "
                    f"({entry['coveredLines']}/{entry['executableLines']}, lines: {missed_s})"
                )
    if excluded_files:
        print(f"rust-changed-coverage: excluded {len(excluded_files)} mechanically classified file(s)")
    if unattributed_files:
        print(f"rust-changed-coverage: unattributed coverage: {', '.join(unattributed_files)}")
    if args.mode == "enforce" and status != "pass":
        return 1
    if args.fail_missing and status == "not-ready":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())