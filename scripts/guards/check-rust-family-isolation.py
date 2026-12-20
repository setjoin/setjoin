#!/usr/bin/env python3
"""Reject cross-family deps, non-workspace paths, and capability boundary leaks."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
from collections.abc import Callable, Iterator

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

# These host adapters receive capabilities from setjoind. Never link an
# adapter back into a domain, including through an intermediate crate.
HOST_ADAPTERS = {
    "setjoin-worker-adapters": "crates/worker-adapters",
    "setjoin-http-adapters": "crates/http-adapters",
    "setjoin-admin-adapters": "crates/admin-adapters",
}
ADAPTER_CONSUMERS = {
    "setjoin-worker-adapters": {
        "setjoind",
        "setjoin-http-adapters",
        "setjoin-admin-adapters",
    },
    "setjoin-http-adapters": {"setjoind", "setjoin-admin-adapters"},
    "setjoin-admin-adapters": {"setjoind"},
}

# Authorized crates that may enable privileged `setjoin-pg` Cargo features.
MINT_FEATURE_ALLOWLIST = {
    "setjoin-authz",
    "setjoin-pg",
}
WORKER_POOL_FEATURE_ALLOWLIST = {
    "setjoin-boot",
    *HOST_ADAPTERS,
    "setjoin-auth",
    "setjoind",
    "setjoin-pg",
    "setjoin-threat",
    "setjoin-workqueue",
    "setjoin-backup",
    "setjoin-smtp",
    "setjoin-federation",
}
WORKQUEUE_WORKER_ALLOWLIST = {
    "setjoin-worker-adapters",
    "setjoind",
    "setjoin-workqueue",
}
IN_PROCESS_AUTH_ALLOWLIST = {
    "setjoin-auth",
    "setjoind",
}
IN_PROCESS_BANNED_PATTERNS = [
    (
        "ClientProof::in_process",
        re.compile(r"\bClientProof\s*::\s*in_process\b"),
    ),
    ("in_process", re.compile(r"\bin_process\b")),
]

# Hard-banned symbols in all `crates/domains/*` Rust files (src/ and tests/).
HARD_BANNED_PATTERNS = [
    (
        "setjoin_pg::mint",
        re.compile(r"\bsetjoin_pg\s*::\s*(?:mint\b|\{[^}]*\bmint\b)"),
    ),
    (
        "capability::mint",
        re.compile(r"\bcapability\s*::\s*(?:mint\b|\{[^}]*\bmint\b)"),
    ),
    ("::mint", re.compile(r"::\s*(?:mint\b|\{[^}]*\bmint\b)")),
    ("AppPool", re.compile(r"\bAppPool\b")),
    ("AdminWorkerPool", re.compile(r"\bAdminWorkerPool\b")),
    ("PreAuthReadTx", re.compile(r"\bPreAuthReadTx\b")),
    ("begin_pre_auth_read", re.compile(r"\bbegin_pre_auth_read\b")),
    ("run_pre_auth_read_contract", re.compile(r"\brun_pre_auth_read_contract\b")),
    ("run_pre_auth_read_pipelined", re.compile(r"\brun_pre_auth_read_pipelined\b")),
    ("WorkerPool", re.compile(r"\bWorkerPool\b")),
    ("WorkerTx", re.compile(r"\bWorkerTx\b")),
    ("WorkerDatabase", re.compile(r"\bWorkerDatabase\b")),
    ("ScopedExecutor", re.compile(r"\bScopedExecutor\b")),
    ("from_authenticated_session", re.compile(r"\bfrom_authenticated_session\b")),
    ("from_authenticated_user", re.compile(r"\bfrom_authenticated_user\b")),
    ("deadpool_postgres", re.compile(r"\bdeadpool_postgres\b")),
]

# Legacy pre-Wave-1.2 entrypoints frozen to a shrinking Wave 1.8 allowlist
# inside `crates/domains/*/src/**/*.rs`. Adding any new file/symbol fails CI.
LEGACY_PATTERNS = [
    ("WorkerDatabase", re.compile(r"\bWorkerDatabase\b")),
    (
        "ScopedExecutor::from_dsn",
        re.compile(r"\bScopedExecutor\s*::\s*from_dsn(?:_with)?\b"),
    ),
    ("ScopedExecutor::new", re.compile(r"\bScopedExecutor\s*::\s*new\b")),
    ("from_authenticated_session", re.compile(r"\bfrom_authenticated_session\b")),
    ("from_authenticated_user", re.compile(r"\bfrom_authenticated_user\b")),
]

WAVE_1_8_LEGACY_ALLOWLIST: dict[str, set[str]] = {}
EDGE_CONTRACT_BANNED_DEPS = {
    "http-body",
    "hyper",
    "setjoin-pg",
    "sqlx",
    "tokio",
    "tokio-postgres",
}
CFG_TOKEN = re.compile(r'r#\w+|\w+|"(?:[^"\\]|\\.)*"|[=(),]')


def strip_rust_comments(text: str) -> str:
    """Strip /* ... */ and // ... comments while preserving line structure."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def scan_in_process_sources(root: pathlib.Path, errors: list[str]) -> None:
    targets = [root / "crates/domains", root / "bins/setjoind"]
    targets.extend(root / directory for directory in HOST_ADAPTERS.values())
    for base in targets:
        if not base.is_dir():
            continue
        for rs_path in sorted(base.rglob("*.rs")):
            rel = rs_path.relative_to(root).as_posix()
            if rel == "crates/domains/identity/src/issuance.rs":
                continue
            parts = rs_path.relative_to(base).parts
            if base.name == "domains":
                if len(parts) < 2 or parts[1] not in ("src", "tests"):
                    continue
            elif not parts or parts[0] not in ("src", "tests"):
                continue
            code = strip_rust_comments(
                rs_path.read_text(encoding="utf-8", errors="ignore")
            )
            for label, pattern in IN_PROCESS_BANNED_PATTERNS:
                if pattern.search(code):
                    errors.append(f"forbidden in-process auth symbol {label} in {rel}")
                    break


def scan_mint_exports(root: pathlib.Path, errors: list[str]) -> None:
    for crate in ("authz", "pg"):
        for source in (root / "crates" / crate / "src").rglob("*.rs"):
            code = strip_rust_comments(source.read_text(encoding="utf-8"))
            if re.search(
                r"\bpub\s+(?:use|extern\s+crate)\s+[^;]*\bsetjoin_pg_mint\b", code
            ):
                errors.append(
                    f"forbidden pg mint witness reexport in {source.relative_to(root)}"
                )


def scan_domain_sources(root: pathlib.Path, errors: list[str]) -> None:
    domains_dir = root / "crates/domains"
    if not domains_dir.is_dir():
        return
    for rs_path in sorted(domains_dir.rglob("*.rs")):
        rel = rs_path.relative_to(root).as_posix()
        parts = rs_path.relative_to(domains_dir).parts
        if len(parts) < 2 or parts[1] not in ("src", "tests"):
            continue
        code = strip_rust_comments(rs_path.read_text(encoding="utf-8", errors="ignore"))
        for label, pattern in HARD_BANNED_PATTERNS:
            if pattern.search(code):
                errors.append(f"forbidden capability token {label} in {rel}")
        if parts[1] == "src":
            allowed = WAVE_1_8_LEGACY_ALLOWLIST.get(rel, set())
            for label, pattern in LEGACY_PATTERNS:
                if pattern.search(code) and label not in allowed:
                    errors.append(
                        f"new legacy pg entrypoint {label} in {rel} "
                        "(not in Wave 1.8 allowlist)"
                    )


def parse_target_cfg(selector: str) -> Callable[[set[str]], bool]:
    """Parse a Cargo cfg selector into a test over rustc's cfg flags."""
    tokens = iter(CFG_TOKEN.findall(selector))
    current = next(tokens, "")

    def take() -> str:
        nonlocal current
        token = current
        current = next(tokens, "")
        return token

    def predicate() -> Callable[[set[str]], bool]:
        name = take().removeprefix("r#")
        if not name or name in "=(),":
            raise ValueError(f"invalid Cargo target selector: {selector}")
        if current == "=":
            take()
            atom = f"{name}={take()}"
            return lambda flags: atom in flags
        if current != "(":
            return lambda flags: name in flags

        take()
        terms = []
        while current != ")":
            terms.append(predicate())
            if current != ",":
                break
            take()
        if take() != ")":
            raise ValueError(f"invalid Cargo target selector: {selector}")
        if name == "all":
            return lambda flags: all(term(flags) for term in terms)
        if name == "any":
            return lambda flags: any(term(flags) for term in terms)
        if name == "not" and len(terms) == 1:
            return lambda flags: not terms[0](flags)
        if name == "cfg" and len(terms) == 1:
            return terms[0]
        raise ValueError(f"invalid Cargo target selector: {selector}")

    matches = predicate()
    if current:
        raise ValueError(f"invalid Cargo target selector: {selector}")
    return matches


def target_configurations(
    selectors: set[str], root: pathlib.Path, allowed_triples: set[str] | None = None
) -> Iterator[frozenset[str]]:
    """Yield distinct sets of selectors satisfied by a single target."""
    predicates = {
        selector: parse_target_cfg(selector)
        for selector in selectors
        if selector.startswith("cfg(")
    }
    triples = selectors - predicates.keys()
    rustc = os.environ.get("RUSTC", "rustc")
    if allowed_triples is not None:
        targets = sorted(allowed_triples)
    elif predicates:
        available = subprocess.check_output(
            [rustc, "--print", "target-list"], cwd=root, text=True
        ).splitlines()
        targets = list(dict.fromkeys([*sorted(triples), *available]))
    else:
        yield frozenset()
        for triple in sorted(triples):
            yield frozenset({triple})
        return

    seen: set[frozenset[str]] = set()
    for triple in targets:
        flags: set[str] = set()
        if predicates:
            cfg = subprocess.check_output(
                [rustc, "--print", "cfg", "--target", triple], cwd=root, text=True
            )
            flags.update(cfg.splitlines())
        active = frozenset(
            selector for selector, matches in predicates.items() if matches(flags)
        ) | (triples & {triple})
        if active not in seen:
            seen.add(active)
            yield active


def compiler_host_triples(root: pathlib.Path) -> set[str]:
    """Read compiler distributions from the installed toolchain's release manifest."""
    rustc = os.environ.get("RUSTC", "rustc")
    if tomllib is not None:
        sysroot = subprocess.check_output(
            [rustc, "--print", "sysroot"], cwd=root, text=True
        ).strip()
        manifest = pathlib.Path(sysroot) / "lib/rustlib/multirust-channel-manifest.toml"
        if manifest.is_file():
            with manifest.open("rb") as source:
                packages = tomllib.load(source)["pkg"]
            hosts = {
                triple
                for triple, distribution in packages["rustc"]["target"].items()
                if distribution["available"]
            }
            if hosts:
                return hosts
    # A standalone compiler establishes support for its own host.
    return {
        subprocess.check_output(
            [rustc, "--print", "host-tuple"], cwd=root, text=True
        ).strip()
    }


def compilation_configurations(
    target_selectors: set[str], host_selectors: set[str], root: pathlib.Path
) -> Iterator[tuple[frozenset[str], frozenset[str]]]:
    """Pair target and host configurations independently for cross-compilation."""
    hosts = (
        tuple(target_configurations(host_selectors, root, compiler_host_triples(root)))
        if host_selectors
        else (frozenset(),)
    )
    for target in target_configurations(target_selectors, root):
        for host in hosts:
            yield target, host


def walk_edge_contract(
    origin: str,
    nodes: dict,
    packages: dict,
    target_platforms: frozenset[str] | None,
    host_platforms: frozenset[str] | None,
) -> tuple[set[str], set[str], set[str]]:
    """Walk normal dependencies and collect their target and host selectors."""
    # Workspace metadata unifies features from unrelated members. In particular,
    # setjoin-http-wire's optional transport dependencies are enabled elsewhere.
    # Cargo features are additive. Enabling every edge-contract feature covers
    # every subset, including features requested or forwarded by consumers.
    entry = (origin, False)
    requested = {entry: set(packages[origin]["features"])}
    target_selectors: set[str] = set()
    host_selectors: set[str] = set()
    pending = [entry]
    while pending:
        current, on_host = pending.pop()
        package = packages[current]
        features = requested[current, on_host].copy()
        platforms = host_platforms if on_host else target_platforms
        selectors = host_selectors if on_host else target_selectors
        expand = list(features)
        while expand:
            for feature in package["features"].get(expand.pop(), []):
                if feature not in features:
                    features.add(feature)
                    expand.append(feature)

        enabled_optional = {f[4:] for f in features if f.startswith("dep:")}
        forwarded: dict[str, set[str]] = {}
        for feature in features:
            alias, sep, child_feature = feature.partition("/")
            if sep:
                forwarded.setdefault(alias.removesuffix("?"), set()).add(child_feature)
                if not alias.endswith("?"):
                    enabled_optional.add(alias)

        for edge in nodes[current]["deps"]:
            target = edge["pkg"]
            target_package = packages[target]
            library = next(
                (
                    item
                    for item in target_package["targets"]
                    if {"lib", "proc-macro"}.intersection(item["kind"])
                ),
                None,
            )
            library_name = library["name"] if library else target_package["name"]
            # Cargo runs proc macros and their dependency trees on the host.
            target_context = (
                target,
                on_host or (library is not None and "proc-macro" in library["kind"]),
            )
            normal_targets = {
                kind["target"] for kind in edge["dep_kinds"] if kind["kind"] is None
            }
            for dependency in package["dependencies"]:
                if (
                    dependency["kind"] is not None
                    or dependency["target"] not in normal_targets
                    or dependency["name"] != target_package["name"]
                ):
                    continue
                rename = dependency["rename"]
                crate_name = rename or library_name
                if crate_name.replace("-", "_") != edge["name"].replace("-", "_"):
                    continue
                alias = rename or dependency["name"]
                if dependency["optional"] and alias not in enabled_optional:
                    continue
                platform = dependency["target"]
                if platform is not None:
                    if platforms is not None and platform not in platforms:
                        continue
                    selectors.add(platform)
                target_features = set(dependency["features"]) | forwarded.get(
                    alias, set()
                )
                if dependency["uses_default_features"]:
                    target_features.add("default")
                if (
                    target_context not in requested
                    or not target_features <= requested[target_context]
                ):
                    requested.setdefault(target_context, set()).update(target_features)
                    pending.append(target_context)
    reachable = {package for package, _ in requested} - {origin}
    return reachable, target_selectors, host_selectors


def edge_contract_dependencies(
    origin: str, nodes: dict, packages: dict, forbidden: set[str], root: pathlib.Path
) -> set[str]:
    """Find forbidden dependencies reachable for at least one target and host."""
    reachable, target_selectors, host_selectors = walk_edge_contract(
        origin, nodes, packages, None, None
    )
    candidates = reachable & forbidden
    if not candidates or not (target_selectors or host_selectors):
        return candidates

    confirmed: set[str] = set()
    for target, host in compilation_configurations(
        target_selectors, host_selectors, root
    ):
        reachable, _, _ = walk_edge_contract(origin, nodes, packages, target, host)
        confirmed.update(reachable & candidates)
        if confirmed == candidates:
            break
    return confirmed


root = pathlib.Path(
    sys.argv[1]
    if len(sys.argv) > 1
    else pathlib.Path(__file__).resolve().parents[2] / "server"
).resolve()
try:
    command = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--manifest-path",
        str(root / "Cargo.toml"),
    ]
    if (root / "Cargo.lock").exists():
        command.append("--locked")
    # Run where Cargo itself discovers .cargo/config.toml and inspect the
    # resolved graph: a registry dependency may have been patched to a path.
    metadata = json.loads(subprocess.check_output(command, cwd=root, text=True))
    members = set(metadata["workspace_members"])
    packages = [p for p in metadata["packages"] if p["id"] in members]
    workspace_paths = {
        pathlib.Path(p["manifest_path"]).resolve().parent for p in packages
    }
    domains = {}
    for package in metadata["packages"]:
        manifest = pathlib.Path(package["manifest_path"]).resolve()
        if package["id"] in members and manifest.parent.is_relative_to(
            root / "crates/domains"
        ):
            domains[manifest.parent] = package
    errors: list[str] = []
    for package in metadata["packages"]:
        if package["source"] is None and package["id"] not in members:
            errors.append(f"non-workspace path: {package['name']}")
    if tomllib is not None:
        with (root / "Cargo.toml").open("rb") as manifest_file:
            manifest = tomllib.load(manifest_file)
        overrides = list(manifest.get("patch", {}).values()) + [
            manifest.get("replace", {})
        ]
        for group in overrides:
            for name, override in group.items():
                if isinstance(override, dict) and "path" in override:
                    errors.append(f"path override forbidden: {name}")
    else:
        # Minimal Python <3.11 fallback for [patch.*] and [replace] path overrides.
        in_override = False
        for raw_line in (root / "Cargo.toml").read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if line.startswith("[") and line.endswith("]"):
                header = line[1:-1].strip()
                in_override = header == "replace" or header.startswith("patch.")
            elif in_override and "=" in line:
                name, rhs = [part.strip() for part in line.split("=", 1)]
                if re.search(r"\bpath\s*=", rhs):
                    cleaned = name.strip("\"'")
                    errors.append(f"path override forbidden: {cleaned}")
    for package in packages:
        pkg_name = package["name"]
        pkg_manifest_dir = pathlib.Path(package["manifest_path"]).resolve().parent
        if pkg_name == "setjoin-gateway" or pkg_manifest_dir == root / "bins/gateway":
            errors.append(f"retired front door: {pkg_name}")
        for adapter, directory in HOST_ADAPTERS.items():
            if (pkg_name == adapter) != (pkg_manifest_dir == root / directory):
                errors.append(
                    f"adapter location mismatch: {adapter} belongs in {directory}"
                )
        is_domain = pkg_manifest_dir.is_relative_to(root / "crates/domains")
        pg_keys = {
            dep.get("rename") or dep["name"]
            for dep in package["dependencies"]
            if dep["name"] == "setjoin-pg"
        }
        identity_keys = {
            dep.get("rename") or dep["name"]
            for dep in package["dependencies"]
            if dep["name"] == "setjoin-identity"
        }
        workqueue_keys = {
            dep.get("rename") or dep["name"]
            for dep in package["dependencies"]
            if dep["name"] == "setjoin-workqueue"
        }
        for dependency in package["dependencies"]:
            path = dependency.get("path")
            if path and pathlib.Path(path).resolve() not in workspace_paths:
                errors.append(f"non-workspace path: {pkg_name} -> {dependency['name']}")
            dep_name = dependency["name"]
            if (
                dep_name in ADAPTER_CONSUMERS
                and pkg_name not in ADAPTER_CONSUMERS[dep_name]
            ):
                if not (pkg_name == "setjoin-auth" and dependency["kind"] == "dev"):
                    errors.append(
                        f"host adapter dependency forbidden: {pkg_name} -> {dep_name}"
                    )
            if is_domain and dep_name in ("deadpool-postgres", "deadpool"):
                errors.append(
                    "forbidden pool dependency in domain crate: "
                    f"{pkg_name} -> {dep_name}"
                )
            if dep_name == "setjoin-pg-mint" and pkg_name not in MINT_FEATURE_ALLOWLIST:
                errors.append(f"forbidden pg mint witness dependency in {pkg_name}")
            if dep_name == "setjoin-pg":
                declared_features = set(dependency.get("features") or [])
                if "mint" in declared_features and not (
                    pkg_name == "setjoin-authz"
                    or (pkg_name == "setjoin-pg" and dependency.get("kind") == "dev")
                ):
                    errors.append(f'forbidden setjoin-pg feature "mint" in {pkg_name}')
                if "operator" in declared_features and pkg_name != "setjoin-mailctl":
                    errors.append(
                        f'forbidden setjoin-pg feature "operator" in {pkg_name}'
                    )
                if (
                    "worker-pool" in declared_features
                    and pkg_name not in WORKER_POOL_FEATURE_ALLOWLIST
                ):
                    errors.append(
                        f'forbidden setjoin-pg feature "worker-pool" in {pkg_name}'
                    )
            if dep_name == "setjoin-identity":
                declared_features = set(dependency.get("features") or [])
                if (
                    "in-process-authority" in declared_features
                    and pkg_name not in IN_PROCESS_AUTH_ALLOWLIST
                ):
                    errors.append(
                        'forbidden setjoin-identity feature "in-process-authority" '
                        f"in {pkg_name}"
                    )
            if dep_name == "setjoin-workqueue":
                declared_features = set(dependency.get("features") or [])
                if "operator" in declared_features and not (
                    pkg_name == "setjoin-mailctl"
                    or (
                        pkg_name == "setjoin-workqueue"
                        and dependency.get("kind") == "dev"
                    )
                ):
                    errors.append(
                        f'forbidden setjoin-workqueue feature "operator" in {pkg_name}'
                    )
                if (
                    "worker" in declared_features
                    and pkg_name not in WORKQUEUE_WORKER_ALLOWLIST
                ):
                    errors.append(
                        f'forbidden setjoin-workqueue feature "worker" in {pkg_name}'
                    )
        if pkg_name == "setjoin-pg":
            features = package.get("features") or {}
            pending = list(features.get("default") or [])
            seen = set()
            while pending:
                feature = pending.pop()
                if feature in ("mint", "operator"):
                    errors.append(
                        f'forbidden default feature "{feature}" in setjoin-pg'
                    )
                if feature not in seen:
                    seen.add(feature)
                    pending.extend(features.get(feature, []))
        # Never allow setjoin-identity to enable in-process-authority by default.
        if pkg_name == "setjoin-identity":
            features_map = package.get("features") or {}
            seen_feats: set[str] = set()
            pending_feats = list(features_map.get("default") or [])
            while pending_feats:
                feat = pending_feats.pop()
                if feat == "in-process-authority":
                    errors.append(
                        'forbidden default feature "in-process-authority" '
                        "in setjoin-identity"
                    )
                    break
                if feat not in seen_feats and feat in features_map:
                    seen_feats.add(feat)
                    pending_feats.extend(features_map[feat])
        # Never allow setjoin-workqueue to enable worker by default.
        if pkg_name == "setjoin-workqueue":
            features_map = package.get("features") or {}
            seen_feats = set()
            pending_feats = list(features_map.get("default") or [])
            while pending_feats:
                feat = pending_feats.pop()
                if feat in ("worker", "operator"):
                    errors.append(
                        f'forbidden default feature "{feat}" in setjoin-workqueue'
                    )
                    break
                if feat not in seen_feats and feat in features_map:
                    seen_feats.add(feat)
                    pending_feats.extend(features_map[feat])
        # Also reject local feature forwarding (including renamed deps).
        for feat_name, feat_deps in (package.get("features") or {}).items():
            for dep_spec in feat_deps:
                for pg_key in pg_keys:
                    if dep_spec in (
                        f"{pg_key}/operator",
                        f"{pg_key}?/operator",
                    ) and not (
                        pkg_name == "setjoin-workqueue" and feat_name == "operator"
                    ):
                        errors.append(
                            f'forbidden setjoin-pg feature "operator" forwarded by {pkg_name}'
                        )
                    if (
                        dep_spec in (f"{pg_key}/mint", f"{pg_key}?/mint")
                        and pkg_name != "setjoin-authz"
                    ):
                        errors.append(
                            'forbidden setjoin-pg feature "mint" '
                            f"forwarded by {pkg_name} ({feat_name})"
                        )
                    if (
                        dep_spec in (f"{pg_key}/worker-pool", f"{pg_key}?/worker-pool")
                        and pkg_name not in WORKER_POOL_FEATURE_ALLOWLIST
                    ):
                        errors.append(
                            'forbidden setjoin-pg feature "worker-pool" '
                            f"forwarded by {pkg_name} ({feat_name})"
                        )
                for id_key in identity_keys:
                    if (
                        dep_spec
                        in (
                            f"{id_key}/in-process-authority",
                            f"{id_key}?/in-process-authority",
                        )
                        and pkg_name not in IN_PROCESS_AUTH_ALLOWLIST
                    ):
                        errors.append(
                            "forbidden setjoin-identity feature "
                            '"in-process-authority" '
                            f"forwarded by {pkg_name} ({feat_name})"
                        )
                for wq_key in workqueue_keys:
                    if dep_spec in (f"{wq_key}/operator", f"{wq_key}?/operator"):
                        errors.append(
                            f'forbidden setjoin-workqueue feature "operator" forwarded by {pkg_name}'
                        )
                    if (
                        dep_spec
                        in (
                            f"{wq_key}/worker",
                            f"{wq_key}?/worker",
                        )
                        and pkg_name not in WORKQUEUE_WORKER_ALLOWLIST
                    ):
                        errors.append(
                            'forbidden setjoin-workqueue feature "worker" '
                            f"forwarded by {pkg_name} ({feat_name})"
                        )

    families = {package["id"]: package for package in domains.values()}
    package_names = {package["id"]: package["name"] for package in packages}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    edge_contract = next(
        (package for package in packages if package["name"] == "setjoin-edge-contract"),
        None,
    )
    if edge_contract is not None:
        edge_nodes = nodes
        edge_packages = {package["id"]: package for package in metadata["packages"]}
        if set(edge_contract["features"]) - {"default"}:
            # Resolve optional edges absent from the default graph. Keep the
            # existing family checks on their original resolution.
            edge_metadata = json.loads(
                subprocess.check_output(
                    [*command, "--all-features"], cwd=root, text=True
                )
            )
            edge_nodes = {
                node["id"]: node for node in edge_metadata["resolve"]["nodes"]
            }
            edge_packages = {
                package["id"]: package for package in edge_metadata["packages"]
            }
        forbidden = {
            key
            for key, package in edge_packages.items()
            if package["name"] in EDGE_CONTRACT_BANNED_DEPS or key in families
        }
        for target in edge_contract_dependencies(
            edge_contract["id"], edge_nodes, edge_packages, forbidden, root
        ):
            errors.append(
                f"forbidden edge-contract dependency: {edge_packages[target]['name']}"
            )
    for origin in families:
        seen, pending = {origin}, [origin]
        while pending:
            current = pending.pop()
            for dependency in nodes[current]["deps"]:
                # Dev dependencies of dependencies are not compiled by Cargo.
                # The family's own dev dependencies still count.
                if current != origin and all(
                    kind["kind"] == "dev" for kind in dependency["dep_kinds"]
                ):
                    continue
                target = dependency["pkg"]
                if (name := package_names.get(target)) in HOST_ADAPTERS:
                    errors.append(f"{families[origin]['name']} -> {name}")
                if target in families and target != origin:
                    errors.append(
                        f"{families[origin]['name']} -> {families[target]['name']}"
                    )
                if target not in seen:
                    seen.add(target)
                    pending.append(target)

    scan_domain_sources(root, errors)
    scan_mint_exports(root, errors)
    scan_in_process_sources(root, errors)

    if errors:
        print(
            "family dependencies forbidden: " + ", ".join(sorted(set(errors))),
            file=sys.stderr,
        )
        sys.exit(1)
    print("family isolation: ok")
except (OSError, subprocess.CalledProcessError, ValueError, KeyError) as exc:
    print(f"family isolation check failed: {exc}", file=sys.stderr)
    sys.exit(1)
