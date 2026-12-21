"""Read the compiled Rust route table without Cargo, network access or a second route list."""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
CATALOG = pathlib.Path("server/crates/edge-contract/src/route_catalog.rs")
FIELDS = (
    "method",
    "path",
    "listener",
    "outer",
    "scope",
    "family",
    "target",
    "mount",
    "middleware",
)


def _git_file(root: pathlib.Path, commit: str, path: pathlib.Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(root), "show", f"{commit}:{path.as_posix()}"],
            encoding="utf-8",
            stderr=subprocess.DEVNULL,
        )
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"cannot read {path} at {commit}") from exc


def load_routes(
    root: pathlib.Path,
    *,
    catalog: pathlib.Path | None = None,
    commit: str | None = None,
) -> list[dict[str, str]]:
    source = (
        _git_file(root, commit, CATALOG)
        if commit
        else (catalog or root / CATALOG).read_text(encoding="utf-8")
    )
    driver = (HERE / "edge-routes.rs").read_text(encoding="utf-8")
    options = []
    # Older diff bases defined the group types in routes.rs, before its
    # re-exports. Use the definitions at that revision, including listener/outer.
    if commit and "use crate::routes::" in source:
        routes = _git_file(root, commit, CATALOG.with_name("routes.rs"))
        types = routes[
            routes.index("#[derive(") : routes.index("pub use crate::route_catalog")
        ]
        driver += "\nmod routes {\n" + types + "\n}\n"
        if "pub listener:" in types:
            options = ["--cfg", "listener_groups"]
    with tempfile.TemporaryDirectory(prefix="setjoin-routes-") as name:
        temp = pathlib.Path(name)
        executable = temp / ("routes.exe" if os.name == "nt" else "routes")
        (temp / "route_catalog.rs").write_text(source, encoding="utf-8")
        (temp / "main.rs").write_text(driver, encoding="utf-8")
        subprocess.run(
            ["rustc", "--edition=2021", *options, "main.rs", "-o", str(executable)],
            cwd=temp,
            check=True,
        )
        output = subprocess.check_output([str(executable)], cwd=temp, encoding="utf-8")
    entries = []
    seen = set()
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) != len(FIELDS) or not all(parts) or not parts[1].startswith("/"):
            raise ValueError(f"malformed EdgeContract registration: {line!r}")
        entry = dict(zip(FIELDS, parts))
        key = (entry["listener"], entry["scope"], entry["method"], entry["path"])
        if key in seen:
            raise ValueError(f"duplicate registration: {key}")
        seen.add(key)
        entries.append(entry)
    if not entries:
        raise ValueError("no EdgeContract registrations")
    return entries


if __name__ == "__main__":
    for route in load_routes(HERE.parents[1]):
        if route["mount"] != "Api" and route["scope"] != "DirectAuth":
            print(route["method"], route["path"])
