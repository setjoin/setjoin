#!/usr/bin/env python3
"""Fail if Cargo dependencies are deleted while owning server Markdown still cites them.

In addition to checking `server/AGENTS.md` path bullets on disk, when a base git
ref is available (or uncommitted `Cargo.toml` edits exist) this guard compares
`server/**/Cargo.toml` dependencies against the base and flags removed crates
whose backticked name still appears in `server/**/*.md` without an explicit
retirement/historical cue on the modified file.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]

REPO_ROOT = Path(__file__).resolve().parents[2]
RETIREMENT_RE = re.compile(
    r"\b(?:replaced|replacing|retired|removed|dropped|migrated|formerly|archived|deleted|superseded)\b",
    re.IGNORECASE,
)
LAYOUT_BULLET_RE = re.compile(r"^\s*-\s+`((?:crates|bins)/[^`]+)`", re.MULTILINE)


def norm_pkg(name: str) -> str:
    return name.strip().replace("_", "-").lower()


def run_git(
    root: Path, *args: str, check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        text=True,
        capture_output=True,
        check=check,
    )


def detect_base_ref(root: Path, explicit: str | None) -> str | None:
    if explicit:
        return explicit
    env_base = os.environ.get("CHECK_DOX_DELETED_CRATES_BASE", "").strip()
    if env_base:
        return env_base
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    candidates = ([f"origin/{gh_base}", gh_base] if gh_base else []) + [
        "origin/main",
        "main",
    ]
    head = run_git(root, "rev-parse", "--verify", "HEAD", check=False)
    if head.returncode != 0:
        return None
    head_sha = head.stdout.strip()
    for cand in candidates:
        res = run_git(root, "merge-base", cand, "HEAD", check=False)
        if res.returncode == 0 and res.stdout.strip():
            mb = res.stdout.strip()
            if mb != head_sha:
                return mb
            dirty = run_git(
                root,
                "diff",
                "--name-only",
                head_sha,
                "--",
                ":(glob)server/**/Cargo.toml",
                "server/Cargo.toml",
                check=False,
            )
            if dirty.returncode == 0 and dirty.stdout.strip():
                return head_sha
    return None


def extract_deps_from_toml(text: str) -> set[str]:
    data = tomllib.loads(text)
    deps: set[str] = set()
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = data.get(section)
        if isinstance(table, dict):
            for k, v in table.items():
                pkg = v.get("package", k) if isinstance(v, dict) else k
                deps.add(norm_pkg(pkg))
    ws = data.get("workspace")
    if isinstance(ws, dict):
        table = ws.get("dependencies")
        if isinstance(table, dict):
            for k, v in table.items():
                pkg = v.get("package", k) if isinstance(v, dict) else k
                deps.add(norm_pkg(pkg))
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_cfg in targets.values():
            if not isinstance(target_cfg, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                table = target_cfg.get(section)
                if isinstance(table, dict):
                    for k, v in table.items():
                        pkg = v.get("package", k) if isinstance(v, dict) else k
                        deps.add(norm_pkg(pkg))
    return deps


def load_lock_packages(root: Path) -> set[str]:
    lock_path = root / "server" / "Cargo.lock"
    if not lock_path.is_file():
        return set()
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    pkgs = data.get("package")
    if not isinstance(pkgs, list):
        return set()
    return {
        norm_pkg(p["name"])
        for p in pkgs
        if isinstance(p, dict) and isinstance(p.get("name"), str)
    }


def list_server_files(root: Path, git_glob: str, rglob_pat: str) -> list[Path]:
    res = run_git(
        root,
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
        git_glob,
        check=False,
    )
    if res.returncode != 0:
        return sorted((root / "server").rglob(rglob_pat))
    out: list[Path] = []
    for line in res.stdout.splitlines():
        rel = line.strip()
        if rel and (root / rel).is_file():
            out.append(root / rel)
    return sorted(out)


def changed_files_since(root: Path, base: str) -> set[str]:
    res = run_git(root, "diff", "--name-only", base, check=False)
    if res.returncode != 0:
        return set()
    changed = {line.strip() for line in res.stdout.splitlines() if line.strip()}
    untracked = run_git(root, "ls-files", "--others", "--exclude-standard", check=False)
    if untracked.returncode == 0:
        changed.update(
            line.strip() for line in untracked.stdout.splitlines() if line.strip()
        )
    return changed


def check_repo(root: Path, base_arg: str | None) -> list[str]:
    errors: list[str] = []

    server_agents = root / "server" / "AGENTS.md"
    if server_agents.is_file():
        sa_text = server_agents.read_text(encoding="utf-8")
        for rel in LAYOUT_BULLET_RE.findall(sa_text):
            if not (root / "server" / rel).exists():
                errors.append(f"server/AGENTS.md references missing path `{rel}`")

    base = detect_base_ref(root, base_arg)
    if not base:
        return errors

    diff_tomls = run_git(
        root,
        "diff",
        "--no-renames",
        "--name-only",
        base,
        "--",
        ":(glob)server/**/Cargo.toml",
        "server/Cargo.toml",
        check=False,
    )
    if diff_tomls.returncode != 0 or not diff_tomls.stdout.strip():
        return errors

    removed_candidates: set[str] = set()
    for rel in diff_tomls.stdout.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        old_res = run_git(root, "show", f"{base}:{rel}", check=False)
        if old_res.returncode != 0:
            continue
        old_deps = extract_deps_from_toml(old_res.stdout)
        cur_path = root / rel
        new_deps = (
            extract_deps_from_toml(cur_path.read_text(encoding="utf-8"))
            if cur_path.is_file()
            else set()
        )
        removed_candidates.update(old_deps - new_deps)

    if not removed_candidates:
        return errors

    surviving_deps: set[str] = set()
    for toml_path in list_server_files(
        root, ":(glob)server/**/Cargo.toml", "Cargo.toml"
    ):
        surviving_deps.update(
            extract_deps_from_toml(toml_path.read_text(encoding="utf-8"))
        )
    surviving_deps.update(load_lock_packages(root))

    truly_removed = sorted(removed_candidates - surviving_deps)
    if not truly_removed:
        return errors

    modified_md = changed_files_since(root, base)
    md_files = list_server_files(root, ":(glob)server/**/*.md", "*.md")

    for crate in truly_removed:
        crate_pat = "[-_]".join(re.escape(part) for part in crate.split("-"))
        token_re = re.compile(rf"`{crate_pat}`")
        for md in md_files:
            rel_md = md.relative_to(root).as_posix()
            lines = md.read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines, 1):
                if not token_re.search(line):
                    continue
                if rel_md in modified_md and RETIREMENT_RE.search(line):
                    continue
                errors.append(
                    f"{rel_md}:{idx}: stale reference to deleted crate `{crate}` "
                    "(remove it or update this doc to note replacement/removal)"
                )

    return errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root")
    parser.add_argument(
        "--base", default=None, help="Base git ref/commit for Cargo.toml diff"
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    errors = check_repo(args.root.resolve(), args.base)
    if errors:
        for err in errors:
            print(f"DOX-DELETED-CRATES-FAIL: {err}", file=sys.stderr)
        return 1
    print("dox-deleted-crates: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
