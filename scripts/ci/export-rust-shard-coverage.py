#!/usr/bin/env python3
"""Merge a single shard's sparse `.profdata` files and export `llvm-cov` JSON."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from lane_evidence import verify_coverage
from lane_selection import read_json, read_list, shard_tests

DEFAULT_INCLUDE_REGEX = r"server/(crates|bins)/.*\.rs$"


def find_llvm_tool(tool_name: str, env_var: str) -> Path:
    override = os.environ.get(env_var)
    if override:
        path = Path(override)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"{env_var} is not a file: {override}")
        return path
    rustc = shutil.which("rustc")
    if rustc:
        vv = subprocess.run(
            [rustc, "-vV"], capture_output=True, text=True, check=True
        ).stdout
        host = next(
            line.split(": ", 1)[1]
            for line in vv.splitlines()
            if line.startswith("host: ")
        )
        sysroot = subprocess.run(
            [rustc, "--print", "sysroot"], capture_output=True, text=True, check=True
        ).stdout.strip()
        cand = Path(sysroot) / "lib/rustlib" / host / "bin" / tool_name
        if cand.is_file():
            return cand
    raise ValueError(
        f"Rust llvm-tools component ({tool_name}) is required for coverage export"
    )


def collect_objects(listing, binaries, extract_root):
    paths = [Path(path) for path in binaries.values()]
    # Include the actual archived child programs started by integration tests.
    # A directory scan would silently omit a missing child or add stale binaries.
    meta = read_json(listing).get("rust-build-meta", {})
    for entries in meta.get("non-test-binaries", {}).values():
        for item in entries:
            if item.get("kind") != "bin-exe":
                continue
            relative = Path(item["path"])
            if not extract_root or relative.is_absolute() or ".." in relative.parts:
                raise ValueError(
                    f"invalid archive path or missing --extract-root for {relative}"
                )
            paths.append(extract_root / "target" / relative)
    for path in paths:
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"missing executable {path}")
    return sorted({p.resolve() for p in paths})


def profiles_for(prof_dir, selectors):
    names = {
        hashlib.sha256(f"{binary}|{name}".encode()).hexdigest()[:32] + ".profdata"
        for binary, name in selectors
    }
    if len(names) != len(selectors):
        raise ValueError("coverage profile name collision")
    actual = {p.name for p in prof_dir.iterdir()}
    for label, diff in (("missing", names - actual), ("unexpected", actual - names)):
        if diff:
            raise ValueError(f"{len(diff)} {label} profile(s): {sorted(diff)[:3]}")
    profiles = sorted(prof_dir / name for name in names)
    for p in profiles:
        if p.is_symlink() or not p.is_file() or not p.stat().st_size:
            raise ValueError(f"empty or invalid profile {p}")
    return profiles


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prof-dir", type=Path, required=True)
    parser.add_argument("--lane-list", type=Path, required=True)
    parser.add_argument("--shard", required=True)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--extract-root", type=Path, default=None)
    parser.add_argument("--include-regex", default=DEFAULT_INCLUDE_REGEX)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--clean", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    prof_dir = args.prof_dir.resolve()
    if not prof_dir.is_dir():
        raise ValueError(f"shard profile directory does not exist: {prof_dir}")
    tests, binaries = read_list(args.lane_list)
    if read_json(args.binaries) != binaries:
        raise ValueError("binary map differs from the build list")
    profdata_files = profiles_for(prof_dir, shard_tests(tests, args.shard))
    objects = collect_objects(args.lane_list, binaries, args.extract_root)
    llvm_profdata = find_llvm_tool("llvm-profdata", "LANE_LLVM_PROFDATA")
    llvm_cov = find_llvm_tool("llvm-cov", "LANE_LLVM_COV")

    with tempfile.TemporaryDirectory(prefix="rust-shard-cov-") as tmp_str:
        tmp = Path(tmp_str)
        if len(profdata_files) == 1:
            merged_prof = profdata_files[0]
        else:
            list_file = tmp / "profdata-list.txt"
            list_file.write_text(
                "\n".join(str(p) for p in profdata_files) + "\n", encoding="utf-8"
            )
            merged_prof = tmp / "shard.profdata"
            merge_res = subprocess.run(
                [
                    str(llvm_profdata),
                    "merge",
                    "--sparse",
                    f"--input-files={list_file}",
                    "-o",
                    str(merged_prof),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if (
                merge_res.returncode != 0
                or not merged_prof.is_file()
                or merged_prof.stat().st_size == 0
            ):
                raise ValueError(
                    f"llvm-profdata merge failed:\n{merge_res.stdout}{merge_res.stderr}"
                )

        cov_cmd = [
            str(llvm_cov),
            "export",
            "--format=text",
            "--skip-functions",
            "--skip-expansions",
            f"--include-filename-regex={args.include_regex}",
            f"--instr-profile={merged_prof}",
            str(objects[0]),
        ]
        for extra in objects[1:]:
            cov_cmd.extend(["--object", str(extra)])
        out_path = args.output.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=out_path.parent, prefix=".rust-coverage.", delete=False
        ) as export:
            tmp_out = Path(export.name)
            try:
                result = subprocess.run(
                    cov_cmd,
                    stdout=export,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if result.returncode:
                    raise ValueError(f"llvm-cov export failed:\n{result.stderr}")
                file_count = verify_coverage(tmp_out)
                tmp_out.replace(out_path)
            finally:
                tmp_out.unlink(missing_ok=True)

    if args.clean:
        for profile in profdata_files:
            profile.unlink()
        prof_dir.rmdir()

    print(
        f"rust-shard-coverage: exported {file_count} source file(s) from {len(profdata_files)} profile(s) -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        subprocess.CalledProcessError,
    ) as err:
        raise SystemExit(f"rust-shard-coverage: FAIL — {err}")
