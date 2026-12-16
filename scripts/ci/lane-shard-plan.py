#!/usr/bin/env python3
"""Plan the hosted nextest shards from the build job's unfiltered list."""

import argparse
from pathlib import Path

from lane_selection import filter_toml, parse_shard, partition, read_list

CATALOG_PROBE = (
    "setjoin-schema::migration_catalog",
    "external_manifest_rescans_backdated_checkouts_with_a_shared_target",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane-list", type=Path, required=True)
    parser.add_argument("--shard", metavar="K/N")
    parser.add_argument("--shards", type=int, default=8)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--validate", action="store_true")
    args = parser.parse_args()
    if bool(args.out_dir) != bool(args.shard) or not (args.validate or args.out_dir):
        parser.error(
            "specify --validate with --shards N or --shard K/N with --out-dir DIR"
        )
    k, count = parse_shard(args.shard) if args.shard else (None, args.shards)
    tests, _ = read_list(args.lane_list)
    plan = partition(tests, count)
    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        selected = plan[k - 1]
        (args.out_dir / "shard-filter.toml").write_text(filter_toml(selected))
        # The archive has compiled tests but no registry for nested offline builds.
        cargo = "catalog-probe" if CATALOG_PROBE in selected else "none"
        (args.out_dir / "shard-cargo.txt").write_text(cargo + "\n")
        print(f"lane-shard-plan: shard {args.shard}: {len(selected)} tests")
    if args.validate:
        counts = [len(shard) for shard in plan]
        print(
            f"lane-shard-plan validate OK: {len(tests)} tests over {count} shards {counts}, spread={max(counts) - min(counts)}"
        )


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, OSError, KeyError) as error:
        raise SystemExit(f"lane-shard-plan: {error}")
