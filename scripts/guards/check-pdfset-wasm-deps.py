#!/usr/bin/env python3
"""Check a resolved PdfSet WASM inventory against an independent reviewed list.

--allowlist takes a JSON array of crate names. --graph takes the complete JSON
array of resolved packages, including transitive dependencies. Each package is
{"name": "pdf-core", "spdx": "MIT", "classes": ["render"]}.
See server/crates/domains/office/src/pdf_wasm_viewport/dependencies.rs.
"""

import argparse
import json
import re
import sys
from pathlib import Path

EXCLUDED_AGPL_APPS = {"tokencraft"}
EXCLUDED_NON_APP_REPOS = {
    "artcraft",
    "autocraft",
    "craft-launcher",
    "craft-repo-status-app",
    "artcraft-services",
    "craft-wiki",
    "craft-skills",
    "craft-pr-review-tool",
    "craft-libs",
}
FORBIDDEN_DEP_CLASSES = {
    "egui",
    "eframe",
    "winit",
    "cloud",
    "artcraft-account",
    "suite-account",
    "http-server",
}
ALLOWED_LICENSES = {"mit", "mit or apache-2.0", "apache-2.0 or mit"}


def bounded_text(value: object, limit: int) -> bool:
    # Python strip/split also treat these four controls as whitespace. Rust doesn't.
    return (
        isinstance(value, str)
        and len(value.encode("utf-8")) <= limit
        and not re.search(r"[\x1c-\x1f]", value)
    )


def normalized(label: str) -> str:
    if not bounded_text(label, 128):
        raise ValueError("invalid label")
    name = label.strip().replace("_", "-")
    if not re.fullmatch(r"[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*", name):
        raise ValueError(f"invalid label {label!r}")
    name = name.lower()
    if name in EXCLUDED_AGPL_APPS or name in EXCLUDED_NON_APP_REPOS:
        raise ValueError(f"excluded repository {name}")
    # Match whole segments or adjacent pairs, including within a longer name.
    if any(f"-{family}-" in f"-{name}-" for family in FORBIDDEN_DEP_CLASSES):
        raise ValueError(f"forbidden dependency or class {name}")
    return name


def validate_dependencies(allowlist: list, graph: list) -> None:
    for field, entries in (("allowlist", allowlist), ("graph", graph)):
        if not isinstance(entries, list) or not 1 <= len(entries) <= 512:
            raise ValueError(f"{field} must contain 1 to 512 entries")
    approved = {normalized(name) for name in allowlist}
    for index, dep in enumerate(graph):
        if not isinstance(dep, dict) or dep.keys() != {"name", "classes", "spdx"}:
            raise ValueError(f"invalid graph entry {index}")
        name = normalized(dep["name"])
        classes = dep["classes"]
        if not isinstance(classes, list) or len(classes) > 16:
            raise ValueError(f"invalid classes for {name}")
        for label in classes:
            normalized(label)
        if name not in approved:
            raise ValueError(f"unlisted dependency {name}")
        spdx = dep["spdx"]
        if (
            not bounded_text(spdx, 256)
            or " ".join(spdx.lower().split()) not in ALLOWED_LICENSES
        ):
            raise ValueError(f"disallowed SPDX expression for {name}")


def unique_fields(pairs: list) -> dict:
    entry = {}
    for key, value in pairs:
        if key in entry:
            raise ValueError(f"duplicate field {key!r}")
        entry[key] = value
    return entry


def read_json(path: Path) -> list:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)


def self_test() -> None:
    approved = [" PDF_CORE "]
    dep = {"name": "pdf-core", "classes": ["render"], "spdx": "MIT"}

    def reject(names, graph, reason):
        try:
            validate_dependencies(names, graph)
        except ValueError as error:
            if str(error).startswith(reason):
                return
            raise
        raise AssertionError(f"expected rejection for {reason}")

    for spdx in ("MIT", " miT\tOr  Apache-2.0 ", "APACHE-2.0 or mit"):
        validate_dependencies(approved, [dict(dep, spdx=spdx)])
    for name in (
        "pdf2_cloudless",
        "egui2-eframe2-winit2",
        "http-client-server",
        "suite-local-account",
        "artcraft-accounting",
        "craft-libs-extra",
    ):
        validate_dependencies([name], [dict(dep, name=name, classes=[name])])

    def reject_label(label, reason):
        reject([*approved, label], [dep], reason)
        reject(approved, [dep, dict(dep, name=label)], reason)
        reject(approved, [dict(dep, classes=["render", label])], reason)

    for label in EXCLUDED_AGPL_APPS | EXCLUDED_NON_APP_REPOS:
        reject_label(label.upper().replace("-", "_"), "excluded")
    for label in FORBIDDEN_DEP_CLASSES:
        reject_label(label, "forbidden")
        reject_label(f" PDF_{label.upper().replace('-', '_')}-core ", "forbidden")
    for label in (
        "",
        "_cloud",
        "eframe-",
        "http--server",
        "suite-_account",
        "artcraft__account",
        "cloud_-sync",
        "e gui",
        "pdf.core",
        "pdf-core\x1f",
        "pdf-\u00e9",
        "x" * 129,
    ):
        reject_label(label, "invalid label")
    for spdx in (
        "",
        "Apache-2.0",
        "AGPL-3.0-only",
        "MIT OR AGPL-3.0-or-later",
        "MIT OR Apache-2.0 OR AGPL-3.0",
        "MIT AND Apache-2.0",
        "MIT\x1cOR Apache-2.0",
        "MIT" + " " * 254,
        None,
    ):
        reject(approved, [dict(dep, spdx=spdx)], "disallowed SPDX")
    reject(["other"], [dep], "unlisted")
    reject(approved, [dict(dep, classes=["render"] * 17)], "invalid classes")
    reject(approved, [{"name": "pdf-core", "spdx": "MIT"}], "invalid graph")
    for size in (0, 513):
        reject(approved * size, [dep], "allowlist")
        reject(approved, [dep] * size, "graph")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowlist", type=Path)
    parser.add_argument("--graph", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        if args.allowlist or args.graph:
            parser.error("--self-test cannot be combined with inventory files")
        self_test()
        print("PdfSet WASM dependency self-test passed")
        return 0
    if not args.allowlist or not args.graph:
        parser.error("supply both --allowlist and --graph")
    try:
        validate_dependencies(read_json(args.allowlist), read_json(args.graph))
    except (OSError, ValueError, RecursionError) as error:
        print(f"PdfSet WASM dependency check failed: {error}", file=sys.stderr)
        return 1
    print("PdfSet WASM dependencies approved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
