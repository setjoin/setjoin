#!/usr/bin/env python3
"""Check a resolved PdfSet WASM inventory against an independent reviewed list.

--allowlist takes a JSON array of crate names. --graph takes the complete JSON
array of resolved packages, including transitive dependencies. Each package is
{"name": "pdf-core", "spdx": "MIT", "classes": ["render"]}.
See server/crates/domains/office/src/pdf_wasm_viewport/dependencies.rs.
"""

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

MAX_JSON_BYTES = 1024 * 1024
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
# Exact near-matches admitted by the viewport dependency policy tests.
NON_APP_EXCEPTIONS = {"artcraft-accounting", "craft-libs-extra"}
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
    # Match complete segments anywhere, including in prefixed sub-crate names.
    padded = f"-{name}-"
    if any(f"-{family}-" in padded for family in FORBIDDEN_DEP_CLASSES):
        raise ValueError(f"forbidden dependency or class {name}")
    if any(f"-{app}-" in padded for app in EXCLUDED_AGPL_APPS) or (
        name not in NON_APP_EXCEPTIONS
        and any(f"-{repo}-" in padded for repo in EXCLUDED_NON_APP_REPOS)
    ):
        raise ValueError(f"excluded repository {name}")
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
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("expected a regular file")
    if info.st_size > MAX_JSON_BYTES:
        raise ValueError("inventory exceeds 1 MiB")

    def open_inventory(name, flags):
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        return os.open(name, flags)

    with open(path, "rb", opener=open_inventory) as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("inventory changed while opening")
        data = stream.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise ValueError("inventory exceeds 1 MiB")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)


def self_test() -> None:
    approved = [" PDF_CORE "]
    dep = {"name": "pdf-core", "classes": ["render"], "spdx": "MIT"}

    def expect_rejection(reason, operation, *args):
        try:
            operation(*args)
        except ValueError as error:
            if str(error).startswith(reason):
                return
            raise
        raise AssertionError(f"expected rejection for {reason}")

    def reject(names, graph, reason):
        expect_rejection(reason, validate_dependencies, names, graph)

    # Share the Office policy cases with pdf_wasm_phase_b_e2e.rs. The literal
    # Apache-only reading of #1521 is a separate diagnostic pending a decision.
    cases = read_json(
        Path(__file__).resolve().parents[2]
        / "server/crates/domains/office/tests/pdf_wasm_license_cases.json"
    )
    if {outcome for outcome, _ in cases} != {"office_only", "ticket_only", "neither"}:
        raise AssertionError("incomplete PdfSet license cases")
    names = ["pdf-core", "pdf-font", "PDF_FONT"]
    for outcome, licenses in cases:
        # Both resolutions of the same normalized transitive name must pass.
        graph = [
            dict(dep, name=name, spdx=spdx)
            for name, spdx in zip(names, licenses, strict=True)
        ]
        if outcome == "office_only":
            validate_dependencies(names[:2], graph)
        else:
            reject(names[:2], graph, "disallowed SPDX")
        apache_only = all(entry["spdx"] == "Apache-2.0" for entry in graph)
        if apache_only != (outcome == "ticket_only"):
            raise AssertionError(f"unexpected #1521 diagnostic for {licenses!r}")

    for spdx in ("MIT", " miT\tOr  Apache-2.0 ", "APACHE-2.0 or mit"):
        validate_dependencies(approved, [dict(dep, spdx=spdx)])
    for name in (
        "pdf2_cloudless",
        "tokencraft2-core",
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
        reject_label(f"{label}-core", "excluded")
        reject_label(f" PDF_{label.upper().replace('-', '_')}_core ", "excluded")
    for label in ("pdf-tokencraft", "craft-libs-account", "pdf-craft-libs-account"):
        reject_label(label, "excluded")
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

    with TemporaryDirectory() as directory:
        path = Path(directory) / "inventory.json"
        expect_rejection("expected a regular file", read_json, path.parent)
        path.write_bytes(b'[{"name":"tokencraft","name":"pdf-core"}]')
        expect_rejection("duplicate field 'name'", read_json, path)
        path.write_bytes(b"[]" + b" " * (MAX_JSON_BYTES - 2))
        if read_json(path) != []:
            raise AssertionError("expected valid JSON at the size limit")
        if os.name == "posix":
            link = path.with_name("link.json")
            link.symlink_to(path)
            expect_rejection("expected a regular file", read_json, link)
        path.write_bytes(b"[]" + b" " * (MAX_JSON_BYTES - 1))
        expect_rejection("inventory exceeds 1 MiB", read_json, path)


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
