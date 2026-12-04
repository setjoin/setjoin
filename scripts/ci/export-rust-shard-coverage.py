#!/usr/bin/env python3
"""Merge a single shard's sparse `.profdata` files and export `llvm-cov` JSON."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_INCLUDE_REGEX = r"server/(crates|bins)/.*\.rs$"


def find_llvm_tool(tool_name: str, env_var: str) -> Path:
    override = os.environ.get(env_var)
    if override:
        path = Path(override)
        if not path.is_file():
            raise ValueError(f"{env_var} is not a file: {override}")
        return path
    rustc = shutil.which("rustc")
    if rustc:
        vv = subprocess.run([rustc, "-vV"], capture_output=True, text=True, check=True).stdout
        host = next(line.split(": ", 1)[1] for line in vv.splitlines() if line.startswith("host: "))
        sysroot = subprocess.run([rustc, "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
        cand = Path(sysroot) / "lib/rustlib" / host / "bin" / tool_name
        if cand.is_file():
            return cand
    found = shutil.which(tool_name)
    if found:
        return Path(found)
    raise ValueError(f"Rust llvm-tools component ({tool_name}) is required for coverage export")


def collect_objects(binaries_json: Path, extract_root: Path | None) -> list[Path]:
    mapping = json.loads(binaries_json.read_text(encoding="utf-8"))
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError(f"binaries manifest is empty or invalid: {binaries_json}")
    objects: list[Path] = []
    seen: set[Path] = set()
    for path_str in sorted(mapping.values()):
        p = Path(path_str)
        if p.is_file() and os.access(p, os.X_OK):
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                objects.append(rp)
    if not objects:
        raise ValueError(f"no executable test binaries found on disk from {binaries_json}")
    if extract_root is not None:
        debug_dir = extract_root / "target" / "debug"
        if debug_dir.is_dir():
            for entry in sorted(debug_dir.iterdir()):
                if not entry.is_file() or not os.access(entry, os.X_OK):
                    continue
                if entry.suffix in (".d", ".so", ".rlib", ".rmeta", ".a"):
                    continue
                rp = entry.resolve()
                if rp not in seen:
                    seen.add(rp)
                    objects.append(rp)
    return objects


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prof-dir", type=Path, required=True)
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
    profdata_files = sorted(p for p in prof_dir.glob("*.profdata") if p.is_file() and p.stat().st_size > 0)
    if not profdata_files:
        raise ValueError(f"no shard coverage .profdata files found in {prof_dir}")

    objects = collect_objects(args.binaries.resolve(), args.extract_root.resolve() if args.extract_root else None)
    llvm_profdata = find_llvm_tool("llvm-profdata", "LANE_LLVM_PROFDATA")
    llvm_cov = find_llvm_tool("llvm-cov", "LANE_LLVM_COV")

    with tempfile.TemporaryDirectory(prefix="rust-shard-cov-") as tmp_str:
        tmp = Path(tmp_str)
        if len(profdata_files) == 1:
            merged_prof = profdata_files[0]
        else:
            list_file = tmp / "profdata-list.txt"
            list_file.write_text("\n".join(str(p) for p in profdata_files) + "\n", encoding="utf-8")
            merged_prof = tmp / "shard.profdata"
            merge_res = subprocess.run(
                [str(llvm_profdata), "merge", "--sparse", f"--input-files={list_file}", "-o", str(merged_prof)],
                capture_output=True,
                text=True,
                check=False,
            )
            if merge_res.returncode != 0 or not merged_prof.is_file() or merged_prof.stat().st_size == 0:
                raise ValueError(f"llvm-profdata merge failed:\n{merge_res.stdout}{merge_res.stderr}")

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
        cov_res = subprocess.run(cov_cmd, capture_output=True, text=True, check=False)
        if cov_res.returncode != 0:
            raise ValueError(f"llvm-cov export failed:\n{cov_res.stdout}{cov_res.stderr}")
        doc = json.loads(cov_res.stdout)
        data = doc.get("data")
        if not isinstance(data, list) or not data or not isinstance(data[0].get("files"), list):
            raise ValueError("llvm-cov export returned unexpected JSON shape")
        file_count = len(data[0]["files"])

        out_path = args.output.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_out = out_path.with_name(f".{out_path.name}.tmp.{os.getpid()}")
        tmp_out.write_text(cov_res.stdout, encoding="utf-8")
        tmp_out.replace(out_path)

    if args.clean:
        shutil.rmtree(prof_dir, ignore_errors=True)

    print(f"rust-shard-coverage: exported {file_count} source file(s) from {len(profdata_files)} profile(s) -> {args.output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as err:
        raise SystemExit(f"rust-shard-coverage: FAIL — {err}")