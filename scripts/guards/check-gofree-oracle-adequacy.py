#!/usr/bin/env python3
"""Reject Rust route transfers whose recorded parity corpus is incomplete."""

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
import sys
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python <3.11; only required by preflight/serial-groups
    tomllib = None
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLOOR = {"success", "cross-tenant", "invalid-input"}
# V311 froze these switches after Go retirement. Keep recorded cases wherever the
# frozen corpus has the shipped behavior. The remaining obligations run a named,
# receipt-producing Rust control under the same coverage and sharding gates.
SENDER_REFUSALS = {("gateway", "POST", path, "F06", "") for path in
                   ("/report", "/settings/senders/never-block")}
V311_NATIVE_CASES = {
    **{key: {"cross-tenant", "invalid-input", "repeat"} for key in SENDER_REFUSALS},
    ("gateway", "GET", "/settings/senders", "F06", ""): {"invalid-input"},
    ("gateway", "POST", "/jmap", "F18", "Email/recoveryReceipt"): {"success"},
}
FAMILY_MUTANTS = {"no-audit", "no-notify", "no-tenant-filter", "double-bump"}
FRAGMENT_NAME = re.compile(r"jmap-[0-9]+\.json")
JMAP_ROUTE = ("gateway", "POST", "/jmap", "F18")
DENIAL_KINDS = {"cross-tenant", "delegate-insufficient", "delegate-personal", "delegate-revoked",
                "entitlement-denied", "suspended", "foreign-object"}
DENIAL_ERROR = {"cross-tenant": {"accountNotFound"}, "delegate-revoked": {"accountNotFound"},
                "delegate-insufficient": {"forbidden"}, "delegate-personal": {"forbidden"},
                "entitlement-denied": {"forbidden"}, "suspended": {"forbidden"}}
ERROR_TYPE = re.compile(r'"methodResponses":\[\["error",\{"type":"urn:ietf:params:jmap:error:([A-Za-z]+)"')
# A family may carry one mutant of these kinds per route: each route's notification
# (or the like) is a separate effect, so one route's mutant says nothing about another's.
PER_ROUTE_FAMILY_MUTANTS = {"no-notify"}
SELECTOR_NAME = re.compile(r"[A-Za-z0-9_-]+")
TEST_SELECTOR = re.compile(r"[A-Za-z0-9_-]+(?:::[A-Za-z0-9_-]+)*")


def valid_selector(selector):
    return (isinstance(selector, dict)
            and isinstance(selector.get("package"), str) and bool(SELECTOR_NAME.fullmatch(selector["package"]))
            and isinstance(selector.get("target"), str) and bool(SELECTOR_NAME.fullmatch(selector["target"]))
            and isinstance(selector.get("test"), str) and bool(TEST_SELECTOR.fullmatch(selector["test"])))


def route_key(row):
    return tuple(row[field] for field in ("listener", "method", "path", "family"))


ASRBOT_FLOOR = {("GET", "/healthz"): {200}, ("GET", "/status"): {200, 401}, ("POST", "/start"): {200, 400, 401, 409},
                ("POST", "/stop"): {200, 400, 401}}


def check_asrbot_route(root, route, executable):
    """The captions bot is its own listener: its oracle is the crate's byte-for-byte replay of
    goldens recorded from frozen Go, so the DB observation catalog does not apply."""
    key = route_key(route)
    if route["upstream"] != "rust-asrbot" or route["state"] != "ON":
        return  # still owned by Go: nothing to qualify
    goldens = route.get("oracle_goldens")
    if not isinstance(goldens, list) or not goldens or len(set(goldens)) != len(goldens):
        raise ValueError(f"{key}: missing asrbot goldens")
    statuses = set()
    for name in goldens:
        path = (root / name).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError(f"{key}: missing asrbot golden {name}")
        stem = path.stem
        document = json.loads(path.read_text())
        if document.get("scenario") != stem.removeprefix("control-") or not document.get("steps"):
            raise ValueError(f"{key}: invalid asrbot golden {name}")
        for step in document["steps"]:
            request, response = step.get("request", {}), step.get("response", {})
            if request.get("method") == route["method"] and request.get("path") == route["path"]:
                statuses.add(response.get("status"))
        test = stem.replace("-", "_") + "_matches_recorded_go"
        executable.append(({"package": "setjoin-asrbot", "target": "control_oracle", "test": test},
                           f"GOLDEN-REPLAY: asrbot control :: {stem}"))
    missing = sorted(ASRBOT_FLOOR[(route["method"], route["path"])] - statuses)
    if missing:
        raise ValueError(f"{key}: asrbot goldens lack recorded statuses {missing}")
    mutant = f"status_mutant_{route['method'].lower()}_{route['path'].strip('/')}"
    executable.append(({"package": "setjoin-asrbot", "target": "control_oracle", "test": mutant},
                       f"MUTANT-REJECTED: {route['method']} {route['path']} :: status"))


# Platform's non-HTTP listener (#305): the unix setup control socket is a separate listener
# the gateway never mounts. Like the captions bot, its oracle is a byte-for-byte replay of
# goldens recorded from frozen Go, not the DB observation catalog.
PLATFORM_LISTENER_FLOOR = {"control": {200, 400, 403, 409}}
PLATFORM_LISTENER_TESTS = {
    "control": [("setup_control_recorded", "control_socket_matches_recorded_go"),
                ("setup_control_recorded", "socket_hardening")],
}


def check_platform_listener_route(root, route, executable):
    key = route_key(route)
    if route["state"] != "ON":
        return  # still owned by Go: nothing to qualify
    goldens = route.get("oracle_goldens")
    if not isinstance(goldens, list) or not goldens or len(set(goldens)) != len(goldens):
        raise ValueError(f"{key}: missing {route['listener']} goldens")
    statuses = set()
    first = None
    for name in goldens:
        path = (root / name).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError(f"{key}: missing {route['listener']} golden {name}")
        document = json.loads(path.read_text())
        if document.get("format") != 1 or not re.fullmatch(r"[0-9a-f]{40}", document.get("go_source", "")):
            raise ValueError(f"{key}: invalid Go recording {name}")
        observation = document.get("observation")
        if route["listener"] == "control":
            if observation["request"]["path"] != route["path"]:
                raise ValueError(f"{key}: golden {name} records another path")
            statuses.add(observation["response"]["status"])
            first = first or (observation["request"]["method"], document["case"])
        else:
            for row in observation:
                statuses.add(row["status"])
    missing = sorted(PLATFORM_LISTENER_FLOOR[route["listener"]] - statuses)
    if missing:
        raise ValueError(f"{key}: {route['listener']} goldens lack recorded statuses {missing}")
    for target, test in PLATFORM_LISTENER_TESTS[route["listener"]]:
        receipt = (f"GOLDEN-REPLAY: {first[0]} {route['path']} :: {first[1]}"
                   if test == "control_socket_matches_recorded_go"
                   else "GOLDEN-REPLAY: control socket :: hardening")
        item = ({"package": "setjoin-gateway", "target": target, "test": test}, receipt)
        if item not in executable:
            executable.append(item)


def merge_fragments(root, inventory, catalog):
    """Per-family JMAP fragments (#369-#377). They may only extend the POST /jmap
    command and mutator lists and add suites for exactly those commands."""
    owners = [r for r in inventory["routes"] if route_key(r) == JMAP_ROUTE]
    for path in sorted((Path(root) / "server/tests/conformance/route-catalog.d").glob("*.json")):
        if not FRAGMENT_NAME.fullmatch(path.name):
            raise ValueError(f"{path}: fragment names are jmap-<issue>.json")
        fragment = json.loads(path.read_text())
        if set(fragment) != {"version", "inventory", "routes"} or fragment["version"] != 1:
            raise ValueError(f"{path}: invalid catalog fragment")
        extras = fragment["inventory"]
        if (len(owners) != 1 or len(extras) != 1 or route_key(extras[0]) != JMAP_ROUTE
                or set(extras[0]) != {"listener", "method", "path", "family", "oracle_commands", "oracle_mutators"}):
            raise ValueError(f"{path}: fragments may only extend {JMAP_ROUTE}")
        commands = extras[0]["oracle_commands"]
        for suite in fragment["routes"]:
            if (route_key(suite) != JMAP_ROUTE or suite.get("command") not in commands
                    or suite.get("gate") not in {"personal", "read", "mutate", "submit", "collaborate"}
                    or not isinstance(suite.get("app"), str) or not isinstance(suite.get("state"), bool)
                    or not isinstance(suite.get("account"), bool)):
                raise ValueError(f"{path}: invalid fragment suite {suite.get('command')}")
            suite["fragment"] = path.name
        for field in ("oracle_commands", "oracle_mutators"):
            overlap = set(owners[0].get(field, [])) & set(extras[0][field])
            if overlap:
                raise ValueError(f"{path}: {field} already declared: {sorted(overlap)}")
            owners[0][field] = owners[0].get(field, []) + extras[0][field]
        catalog["routes"].extend(fragment["routes"])
    for name in sorted({s["fragment"] for s in catalog["routes"] if s.get("fragment")}):
        held = [m.get("name") for s in catalog["routes"] if s.get("fragment") == name
                for m in s.get("family_mutants", [])]
        if held != ["no-tenant-filter"]:
            raise ValueError(f"{name}: needs exactly one no-tenant-filter family mutant")


def check_rust_native_route(root, route, catalog_keys):
    """Post-Go routes written natively in Rust have no frozen-Go predecessor corpus,
    but must prove non-empty Rust handler sources under server/ defining real functions
    and never spoof Go-parity routes or Go files."""
    key = route_key(route)
    origin = route.get("origin")
    if origin != "rust-native":
        raise ValueError(f"{key}: unsupported route origin {origin!r}")
    if route.get("state") != "ON" or route.get("upstream") not in ("local-rust", "rust-auth"):
        raise ValueError(f"{key}: rust-native route must have state='ON' and Rust upstream")
    if key in catalog_keys:
        raise ValueError(f"{key}: route with oracle catalog entries cannot be marked rust-native")
    sources = route.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError(f"{key}: rust-native route must declare non-empty Rust handler sources")
    resolved_root = root.resolve()
    for source in sources:
        if not isinstance(source, str) or not source:
            raise ValueError(f"{key}: invalid handler source {source!r}")
        norm = source.replace("\\", "/")
        if (
            norm.startswith(("mailserver/", "authserver/"))
            or "/testdata/" in norm
            or not norm.startswith("server/")
            or not norm.endswith(".rs")
        ):
            raise ValueError(f"{key}: rust-native source must be under server/ ending in .rs: {source}")
        path = (resolved_root / norm).resolve()
        if not path.is_relative_to(resolved_root) or not path.is_file():
            raise ValueError(f"{key}: missing rust-native handler source: {source}")
        if not FN_ITEM.search(path.read_text(errors="replace")):
            raise ValueError(f"{key}: rust-native handler source defines no fn: {source}")


def check(root, inventory, catalog):
    if inventory.get("version") != 1 or catalog.get("version") != 1:
        raise ValueError("unsupported inventory or oracle catalog version")
    merge_fragments(root, inventory, catalog)
    suites = {}
    for suite in catalog["routes"]:
        suites.setdefault(route_key(suite), []).append(suite)
    keys = [route_key(route) for route in inventory["routes"]]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate route inventory entry")
    if suites.keys() - set(keys):
        raise ValueError(f"oracle catalog routes are absent from inventory: {sorted(suites.keys() - set(keys))}")
    executable = []
    coverage_suites = []
    family_mutants = {}
    fragment_tenant_filters = set()  # families whose no-tenant-filter comes from a JMAP fragment
    family_effects = {}
    rust_native_count = 0
    for route in inventory["routes"]:
        if route["state"] not in ("ON", "OFF"):
            raise ValueError(f"invalid route state for {route_key(route)}")
        if route["listener"] == "asrbot":
            check_asrbot_route(root, route, executable)
            continue
        if route["listener"] in PLATFORM_LISTENER_FLOOR:
            check_platform_listener_route(root, route, executable)
            continue
        if "origin" in route:
            check_rust_native_route(root, route, suites.keys())
            if "native_contract" in route:
                case = route["native_contract"]
                if (not isinstance(case, dict) or set(case) != {"kind", "replay"}
                        or not isinstance(case["kind"], str) or not SELECTOR_NAME.fullmatch(case["kind"])
                        or not valid_selector(case["replay"])):
                    raise ValueError(f"{route_key(route)}: invalid native contract")
                name = f"{route['method']} {route['path']}"
                executable.append((case["replay"], f"RUST-CONTRACT: {name} :: {case['kind']}"))
                coverage_suites.append((name, {**route, "handler_sources": route["sources"], "cases": [case]}))
            rust_native_count += 1
            continue
        on = route["state"] == "ON"
        key = route_key(route)
        candidates = suites.get(key, [{}] if on else [])
        if not candidates:
            continue
        if on and "oracle_commands" in route:
            required = route["oracle_commands"]
            if (not isinstance(required, list) or not required
                    or any(not isinstance(command, str) for command in required)
                    or ("" in required and required != [""])
                    or len(set(required)) != len(required)):
                raise ValueError(f"{key}: invalid oracle command inventory")
            declared = [suite.get("command", "") for suite in candidates]
            if len(set(declared)) != len(declared) or set(declared) != set(required):
                raise ValueError(f"{key}: command inventory {required} does not match catalog {declared}")
            mutators = route.get("oracle_mutators", [])
            if (not isinstance(mutators, list) or any(not isinstance(name, str) for name in mutators)
                    or len(set(mutators)) != len(mutators) or not set(mutators).issubset(required)):
                raise ValueError(f"{key}: invalid mutator inventory")
            for suite in candidates:
                if (suite.get("mutator") is True) != (suite.get("command", "") in mutators):
                    raise ValueError(f"{key}: mutator mismatch for {suite.get('command', '')}")
        for suite in candidates:
            check_suite(root, route, suite, on)
            if not suite.get("cases"):
                continue
            route_name = f"{route['method']} {route['path']}"
            if suite.get("command"):
                route_name += f" {suite['command']}"
            for case in suite["cases"]:
                if "native_contract" in case:
                    executable.append((case["replay"], f"RUST-CONTRACT: {route_name} :: {case['kind']}"))
                    continue
                document = json.loads((root / case["golden"]).read_text())
                if on:
                    effects = family_effects.setdefault(route["family"], {"goldens": 0, "notify": 0, "audit": 0, "state": 0})
                    effects["goldens"] += 1
                    notifications = document["observation"]["notify"]
                    if not isinstance(notifications, list):
                        raise ValueError(f"{key}: recorded notifications must be a list")
                    effects["notify"] += len(notifications)
                    audit = document["observation"]["audit"]
                    if not isinstance(audit, list):
                        raise ValueError(f"{key}: recorded audit rows must be a list")
                    effects["audit"] += len(audit)
                    # Persisted snapshots count even when the legitimate state
                    # stays unchanged: an extra bump must still be observable.
                    effects["state"] += bool(document["observation"]["effects"])
                receipt = f"GOLDEN-REPLAY: {document['route']} :: {document['case']}"
                executable.append((case["replay"], receipt))
            if "mutant" in suite:
                executable.append((suite["mutant"],
                                   f"MUTANT-REJECTED: {route_name} :: {suite['mutant'].get('name', 'mutant')}"))
            coverage_suites.append((route_name, suite))
            for mutant in suite.get("family_mutants", []) if on else []:
                if suite.get("fragment"):
                    if not isinstance(mutant, dict) or mutant.get("name") != "no-tenant-filter" or not valid_selector(mutant):
                        raise ValueError(f"{key}: invalid fragment family mutant")
                    executable.append((mutant, f"MUTANT-REJECTED: {route_name} :: no-tenant-filter"))
                    fragment_tenant_filters.add(route["family"])
                    continue
                if not isinstance(mutant, dict) or mutant.get("name") not in FAMILY_MUTANTS or not valid_selector(mutant):
                    raise ValueError(f"{key}: invalid family mutant")
                family = family_mutants.setdefault(route["family"], {})
                held = family.setdefault(mutant["name"], [])
                if held and (mutant["name"] not in PER_ROUTE_FAMILY_MUTANTS
                             or any(owner == key for _, _, owner in held)):
                    raise ValueError(f"{key}: duplicate family mutant {mutant['name']}")
                held.append((mutant, route_name, key))
        if on and "oracle_commands" not in route:
            raise ValueError(f"{key}: missing command inventory")
        if on and "oracle_mutators" not in route:
            raise ValueError(f"{key}: missing mutator inventory")
    enabled_families = {
        route["family"]
        for route in inventory["routes"]
        if route["state"] == "ON"
        and route["listener"] != "asrbot"
        and route["listener"] not in PLATFORM_LISTENER_FLOOR
        and "origin" not in route
    }
    for family in sorted(enabled_families):
        mutants = family_mutants.get(family, {})
        required = set(FAMILY_MUTANTS)
        effects = family_effects[family]
        if effects["notify"] == 0:
            required.remove("no-notify")
            print(f"{family}: no-notify not-applicable (0 recorded notifications in "
                  f"{effects['goldens']} ON-route goldens)")
        if effects["audit"] == 0:
            required.remove("no-audit")
            print(f"{family}: no-audit not-applicable (0 recorded audit rows in "
                  f"{effects['goldens']} ON-route goldens)")
        if effects["state"] == 0:
            required.remove("double-bump")
            print(f"{family}: double-bump not-applicable (0 recorded state snapshots in "
                  f"{effects['goldens']} ON-route goldens)")
        held = set(mutants.keys()) | ({"no-tenant-filter"} if family in fragment_tenant_filters else set())
        missing = sorted(required - held)
        if missing:
            raise ValueError(f"{family}: missing family mutants: {', '.join(missing)}")
        entries = [(name, mutant, route_name) for name, held in sorted(mutants.items())
                   for mutant, route_name, _ in held]
        selectors = [tuple(mutant[field] for field in ("package", "target", "test"))
                     for _, mutant, _ in entries]
        if len(set(selectors)) != len(selectors):
            raise ValueError(f"{family}: duplicate family mutant selector")
        for name, mutant, route_name in entries:
            executable.append((mutant, f"MUTANT-REJECTED: {route_name} :: {name}"))
    if rust_native_count:
        print(f"rust-native routes verified (no Go predecessor): {rust_native_count}")
    return executable, coverage_suites


FN_ITEM = re.compile(r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?(?:default[ \t]+)?(?:const[ \t]+)?(?:async[ \t]+)?"
                     r"(?:unsafe[ \t]+)?(?:extern[ \t]+\"[^\"]*\"[ \t]+)?fn[ \t]+\w+", re.MULTILINE)


def workspace_packages(root):
    """name -> (directory, {test target: source path}) for every Cargo package under server-rust."""
    packages = {}
    base = root / "server"
    for manifest in sorted(base.rglob("Cargo.toml")):
        relative = manifest.relative_to(base).parts
        if "target" in relative or "node_modules" in relative:
            continue
        try:
            document = tomllib.loads(manifest.read_text())
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            continue
        package = document.get("package", {})
        name = package.get("name")
        if not name:
            continue
        directory = manifest.parent
        targets = {}
        tests = directory / "tests"
        if package.get("autotests", True) is not False and tests.is_dir():
            for entry in sorted(tests.iterdir()):
                if entry.suffix == ".rs" and entry.is_file():
                    targets[entry.stem] = entry
                elif entry.is_dir() and (entry / "main.rs").is_file():
                    targets[entry.name] = entry / "main.rs"
        for item in document.get("test", []):
            if item.get("name"):
                targets[item["name"]] = directory / item.get("path", f"tests/{item['name']}.rs")
        packages[name] = (directory, targets)
    return packages


def preflight(root, suites, replays):
    """Static checks of the coverage manifest, in seconds, before anything is built: every
    handler source exists and defines functions, and every replay selector (cases, mutants,
    family mutants) names a real package and test target. A route whose replays sit in
    several test binaries is legitimate (their profiles merge), so it is listed, not rejected.
    Returns the error lines; the gate itself still proves each source maps to executed lines."""
    errors = []
    packages = workspace_packages(root)
    resolved = {}

    def resolve(selector, where):
        key = (selector["package"], selector["target"])
        if key not in resolved:
            package = packages.get(key[0])
            if package is None:
                resolved[key] = f"package {key[0]!r} is not in the workspace"
            elif key[1] not in package[1]:
                resolved[key] = f"package {key[0]} has no test target {key[1]!r}"
            elif not package[1][key[1]].is_file():
                resolved[key] = f"test target {key[0]}::{key[1]} source {package[1][key[1]]} is missing"
            else:
                resolved[key] = None
        if resolved[key]:
            errors.append(f"{where}: {resolved[key]}")

    seen_sources = {}
    for route_name, suite in suites:
        sources = suite.get("handler_sources") or []
        for source in sources:
            path = (root / source).resolve()
            if not path.is_relative_to(root.resolve()):
                errors.append(f"{route_name}: handler source {source} is outside the repository")
                continue
            if path not in seen_sources:
                if not path.is_file():
                    seen_sources[path] = "does not exist (moved or renamed? point at the file that holds the handler)"
                elif not FN_ITEM.search(path.read_text(errors="replace")):
                    seen_sources[path] = ("defines no function (a re-export stub or data-only file has no "
                                          "executable lines; point at the file that holds the handler)")
                else:
                    seen_sources[path] = None
            if seen_sources[path]:
                errors.append(f"{route_name}: handler source {source} {seen_sources[path]}")
        for case in suite.get("cases", []):
            resolve(case["replay"], f"{route_name}: replay {case['replay'].get('test')}")
        binaries = {(case["replay"]["package"], case["replay"]["target"]) for case in suite.get("cases", [])}
        if len(binaries) > 1:
            print(f"preflight: {route_name} spans {len(binaries)} test binaries "
                  f"({', '.join(f'{p}::{t}' for p, t in sorted(binaries))}); coverage merges them")
    for selector, receipt in replays:
        resolve(selector, f"replay/mutant {selector.get('test')} ({receipt})")
    return sorted(set(errors))


_REPLAY_BUILT = set()


def per_replay_clones():
    """True when every test launch gets its own cloned database: the lane's target runner
    (CARGO_TARGET_<triple>_RUNNER = scripts/nextest-db-wrapper.sh) and its clone settings."""
    runner = any(name.startswith("CARGO_TARGET_") and name.endswith("_RUNNER") and value
                 for name, value in os.environ.items())
    return runner and all(os.environ.get(name) for name in ("LANE_ADMIN_DSN", "LANE_TEMPLATE_DB", "LANE_BASE_DB"))


def replay_jobs(jobs=None):
    """Replays and mutants run side by side only on per-replay database clones (on one shared
    database two would see each other's rows): `jobs`, else LANE_ADEQUACY_JOBS, else LANE_JOBS,
    else 5 there. Without clones one at a time, and asking for more is an error."""
    if jobs is None and os.environ.get("LANE_ADEQUACY_JOBS"):
        jobs = int(os.environ["LANE_ADEQUACY_JOBS"])
    if not per_replay_clones():
        if jobs is not None and jobs > 1:
            raise ValueError("parallel replays need per-replay database clones (CARGO_TARGET_<triple>_RUNNER and "
                             "LANE_ADMIN_DSN/LANE_TEMPLATE_DB/LANE_BASE_DB); run with --replay-jobs 1 here")
        return 1
    return max(1, jobs if jobs is not None else int(os.environ.get("LANE_JOBS") or "5"))


def replay_env():
    env = dict(os.environ, REQUIRE_DB="1")
    for name in ("GOFREE_RECORD_UPSTREAM", "GOFREE_RECORD_GO_BINARY", "GOFREE_RECORD_EFFECTS", "GOFREE_GO_SOURCE"):
        env.pop(name, None)
    return env


def replay_label(replay, receipt):
    """'<entry> :: <package>::<target>::<test>': a failure names its route entry and selector."""
    return f"{receipt_entry(receipt)} :: {replay['package']}::{replay['target']}::{replay['test']}"


def parse_shard(text):
    """'K/N' -> (K, N), 1 <= K <= N."""
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", text or "")
    if not match or int(match.group(1)) > int(match.group(2)):
        raise ValueError(f"--shard takes K/N with 1 <= K <= N; got {text!r}")
    return int(match.group(1)), int(match.group(2))


def shard_items(items, shard):
    """Every N-th item from the K-th, in manifest order: serial groups and big binaries spread over
    all shards (each shard is its own machine, so host state never collides across shards)."""
    k, n = shard
    return [item for index, item in enumerate(items) if index % n == k - 1]


_PACKAGE_DIRS = {}


def package_dir(root, package):
    if root not in _PACKAGE_DIRS:
        _PACKAGE_DIRS[root] = {name: directory for name, (directory, _) in workspace_packages(root).items()}
    if package not in _PACKAGE_DIRS[root]:
        raise ValueError(f"package {package} is not in the workspace")
    return _PACKAGE_DIRS[root][package]


def runner_prefix():
    """The lane's per-test clone runner, applied the way `cargo test` applies it."""
    for name, value in sorted(os.environ.items()):
        if name.startswith("CARGO_TARGET_") and name.endswith("_RUNNER") and value:
            return shlex.split(value)
    return []


def build_replay_target(root, cargo, target, env):
    """Compiles one (package, target) once, outside LANE_REPLAY_TIMEOUT: a cold target dir must
    not time out the first replay (the limit is for the run only)."""
    if target in _REPLAY_BUILT:
        return
    built = subprocess.run([cargo, "test", "--locked", "--offline", "-p", target[0], "--test", target[1], "--no-run"],
                           cwd=root / "server", env=env, capture_output=True, text=True, check=False)
    if built.returncode:
        raise ValueError(f"replay target {target[0]}::{target[1]} build failed:\n{(built.stdout + built.stderr)[-4000:]}")
    _REPLAY_BUILT.add(target)


def run_replay(root, cargo, replay, receipt, prebuilt=None):
    env = replay_env()
    name = f"{replay['package']}::{replay['target']}::{replay['test']}"
    timeout = int(os.environ.get("LANE_REPLAY_TIMEOUT", "900"))
    if prebuilt is None:
        args = [cargo, "test", "--locked", "--offline", "-p", replay["package"],
                "--test", replay["target"], replay["test"], "--", "--exact", "--nocapture"]
        cwd = root / "server"
        # execute_replays builds every target first; a direct call builds here (outside the timeout).
        build_replay_target(root, cargo, (replay["package"], replay["target"]), env)
    else:
        # a prebuilt binary (hosted CI's nextest archive) launched like `cargo test` launches it:
        # through the clone runner, from the package directory, with the manifest variables set
        executable = prebuilt.get(f"{replay['package']}::{replay['target']}")
        if not executable:
            raise ValueError(f"replay {name}: no prebuilt test binary for {replay['package']}::{replay['target']} (--binaries)")
        cwd = package_dir(root, replay["package"])
        env.update(CARGO_MANIFEST_DIR=str(cwd), CARGO_PKG_NAME=replay["package"])
        args = [*runner_prefix(), executable, replay["test"], "--exact", "--nocapture"]
    proc = subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # a hung replay would hold the lane until the job timeout: kill its whole process group
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        raise ValueError(f"replay {name} timed out after {timeout}s (LANE_REPLAY_TIMEOUT); "
                         f"last output:\n{(stdout + stderr)[-2000:]}")
    result = subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
    output = result.stdout + result.stderr
    if result.returncode or re.search(r"[A-Z][A-Z0-9-]*-SKIP \(reason=", output):
        raise ValueError(f"replay {replay} failed or skipped:\n{output}")
    if not re.search(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", output, re.MULTILINE):
        raise ValueError(f"replay {replay} ran zero or multiple tests:\n{output}")
    receipt_pattern = r"^(?:test [^\n]* \.\.\. )?" + re.escape(receipt) + r"$"
    if not re.search(receipt_pattern, output, re.MULTILINE):
        raise ValueError(f"replay or mutant {replay} did not emit receipt {receipt}")


def execute_replays(root, cargo, replays, failures=None, jobs=None, prebuilt=None):
    """Runs every replay and mutant, `jobs` at a time (replay_jobs), each in its own process on its
    own cloned database. Each distinct test target is built once first. Replays whose binaries
    share a nextest serial group (fixed ports, docker names, /tmp files: load_serial_groups) never
    overlap; the larger groups start first. PASS/FAIL lines print as replays finish; the summary
    and the recorded failures are in manifest order, named by route entry and selector. By
    default the first failure raises; with a `failures` list (--keep-going) every failure is
    recorded and the run goes on. With `prebuilt` ({package::target: executable}, hosted CI's
    nextest archive) nothing is built and the binaries are launched directly."""
    jobs = replay_jobs(jobs)
    env = replay_env()
    targets = []
    for replay, _ in replays:
        target = (replay["package"], replay["target"])
        if target not in targets:
            targets.append(target)
    build_errors = {}
    started = time.monotonic()
    for number, target in enumerate(targets, 1):
        if prebuilt is not None:
            break
        try:
            build_replay_target(root, cargo, target, env)
        except ValueError as error:
            build_errors[target] = str(error)
        print(f"replay build {number}/{len(targets)} {target[0]}::{target[1]} "
              f"({time.monotonic() - started:.0f}s)", flush=True)
    serial = load_serial_groups(root) if jobs > 1 and replays else {}
    items = []
    for index, (replay, _) in enumerate(replays):
        binary = f"{replay['package']}::{replay['target']}"
        items.append((index, frozenset({serial[binary]}) if binary in serial else frozenset()))
    size = {}
    for _, groups in items:
        for group in groups:
            size[group] = size.get(group, 0) + 1
    # a serial group is a chain of one-at-a-time replays: start the longest chains first
    items.sort(key=lambda item: -max((size[group] for group in item[1]), default=0))
    if jobs > 1:
        print(f"replay schedule: {len(replays)} replays and mutants, {jobs} at a time, "
              f"{sum(1 for _, groups in items if groups)} in {len(size)} serial groups (one at a time per group)", flush=True)

    def one(index):
        replay, receipt = replays[index]
        try:
            if (replay["package"], replay["target"]) in build_errors:
                raise ValueError(build_errors[(replay["package"], replay["target"])])
            run_replay(root, cargo, replay, receipt, prebuilt)
            return index, None
        except ValueError as error:
            return index, str(error)

    errors = {}
    for index, error in run_grouped(items, jobs, one):
        label = replay_label(*replays[index])
        print(f"replay {'PASS' if error is None else 'FAIL'} {label}", flush=True)
        if error is None:
            continue
        if failures is None:
            raise ValueError(f"{label}: {error}")
        errors[index] = error
    print(f"replay summary: {len(replays) - len(errors)} passed, {len(errors)} failed", flush=True)
    for index in sorted(errors):
        label = replay_label(*replays[index])
        print(f"replay summary FAIL {label}", flush=True)
        failures.append(("replay/mutant", label, errors[index]))


def parse_nextest_junit(junit_path):
    """Parse a cargo nextest JUnit XML into {(classname, name): (failed, skipped, output)}."""
    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError) as error:
        raise ValueError(f"cannot parse nextest JUnit XML {junit_path}: {error}") from error
    cases = {}
    for case in root.iter("testcase"):
        key = (case.get("classname"), case.get("name"))
        if key in cases:
            raise ValueError(f"duplicate testcase in {junit_path}: {key[0]}::{key[1]}")
        skipped = case.find("skipped") is not None
        failed = case.find("failure") is not None or case.find("error") is not None
        stdout = "".join(el.text or "" for el in case.findall("system-out"))
        stderr = "".join(el.text or "" for el in case.findall("system-err"))
        output = stdout + ("\n" if stdout and stderr and not stdout.endswith("\n") else "") + stderr
        cases[key] = (failed, skipped, output)
    if not cases:
        raise ValueError(f"nextest JUnit XML {junit_path} contains zero testcases")
    return cases


def verify_nextest_junit(junit_path, replays, shard=None, failures=None, cases=None):
    """Verify replay and mutant receipts directly from a cargo nextest JUnit XML
    (with store-success-output = true), avoiding duplicate execution of every
    manifest replay/mutant already executed under REQUIRE_DB=1 + lane-db + leak_guard.
    In sharded mode (`shard` is not None), verifies every manifest entry present in
    this shard's junit.xml (merge-lane-shards.py enforces exact multiset equality
    across all N shards). In unsharded mode (`shard` is None), every manifest entry
    must be present in junit.xml."""
    if cases is None:
        cases = parse_nextest_junit(junit_path)
    if shard is None:
        selected = list(replays)
    else:
        selected = [(replay, receipt) for replay, receipt in replays
                    if (f"{replay['package']}::{replay['target']}", replay["test"]) in cases]
    errors = {}
    for index, (replay, receipt) in enumerate(selected):
        label = replay_label(replay, receipt)
        key = (f"{replay['package']}::{replay['target']}", replay["test"])
        error = None
        if key not in cases:
            error = f"replay {replay} did not run in {junit_path}"
        else:
            failed, skipped, output = cases[key]
            receipt_pattern = r"^(?:test [^\n]* \.\.\. )?" + re.escape(receipt) + r"$"
            if failed or skipped:
                error = f"replay {replay} failed or skipped in {junit_path}:\n{output}"
            elif re.search(r"[A-Z][A-Z0-9-]*-SKIP \(reason=", output):
                error = f"replay {replay} emitted skip marker in {junit_path}:\n{output}"
            elif not re.search(receipt_pattern, output, re.MULTILINE):
                error = f"replay or mutant {replay} did not emit receipt {receipt}"
        print(f"replay {'PASS' if error is None else 'FAIL'} {label}", flush=True)
        if error is None:
            continue
        if failures is None:
            raise ValueError(f"{label}: {error}")
        errors[index] = error
    print(f"replay summary: {len(selected) - len(errors)} passed, {len(errors)} failed", flush=True)
    for index in sorted(errors):
        label = replay_label(*selected[index])
        print(f"replay summary FAIL {label}", flush=True)
        failures.append(("replay/mutant", label, errors[index]))
    return [replay_label(*selected[i]) for i in range(len(selected)) if i not in errors]


def find_llvm_tool(tool_name, env_var):
    """Locate an LLVM binary: env override, then rustup sysroot llvm-tools, then PATH."""
    override = os.environ.get(env_var)
    if override:
        path = Path(override)
        if not path.is_file():
            raise ValueError(f"{env_var} is not a file: {override}")
        return path
    host = next(
        line.split(": ", 1)[1]
        for line in subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout.splitlines()
        if line.startswith("host: ")
    )
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
    tool = Path(sysroot) / "lib/rustlib" / host / "bin" / tool_name
    if tool.is_file():
        return tool
    found = shutil.which(tool_name)
    if found:
        return Path(found)
    raise ValueError("Rust llvm-tools component is required for coverage")


def find_llvm_cov():
    """Locate llvm-cov: LANE_LLVM_COV override, then rustup sysroot llvm-tools, then PATH."""
    return find_llvm_tool("llvm-cov", "LANE_LLVM_COV")


def find_llvm_profdata():
    """Locate llvm-profdata: LANE_LLVM_PROFDATA override, then rustup sysroot llvm-tools, then PATH."""
    return find_llvm_tool("llvm-profdata", "LANE_LLVM_PROFDATA")


def verify_coverage_profiles(root, prof_dir, junit_cases, suites, prebuilt, *,
                             shard_entries=None, expected_manifest_hash=None,
                             expected_shard=None, failures=None, workers=4):
    """Verify per-entry sparse profiles captured during the single-pass nextest run.

    Supports both:
      - Batched layout (`<PROF_DIR>/cases/<eid>/*.profdata` + `*.case`): merges all per-case
        sparse `.profdata` files once via `llvm-profdata merge -sparse` (or passes directly
        when there is only one file) without lock contention during nextest.
      - Legacy flat layout (`<PROF_DIR>/<eid>.profdata` + `<PROF_DIR>/<eid>.cases`).

    For each coverage entry assigned to this shard:
      1. Every case passed in junit.xml with zero `*-SKIP (reason=` markers.
      2. Every case has non-empty profile proof in the entry's case ledger.
      3. `llvm-cov export` against the entry's profile maps every `handler_source`
         with `lines.count > 0`.
    """
    if prebuilt is None:
        raise ValueError("--verify-coverage-profiles requires --binaries")
    prof_dir = Path(prof_dir)
    if not prof_dir.is_dir():
        raise ValueError(f"coverage profile directory does not exist: {prof_dir}")
    cov_bin = find_llvm_cov()
    profdata_bin_cache = []
    profdata_bin_lock = threading.Lock()

    def get_profdata_bin():
        with profdata_bin_lock:
            if not profdata_bin_cache:
                profdata_bin_cache.append(find_llvm_profdata())
            return profdata_bin_cache[0]

    if shard_entries is not None:
        if shard_entries.get("version") != 1:
            raise ValueError(f"unsupported shard-entries version: {shard_entries.get('version')!r}")
        if expected_manifest_hash is not None and shard_entries.get("manifest_hash") != expected_manifest_hash:
            raise ValueError(
                f"shard-entries manifest_hash {shard_entries.get('manifest_hash')!r} "
                f"does not match {expected_manifest_hash!r}"
            )
        if expected_shard is not None and shard_entries.get("shard") != expected_shard:
            raise ValueError(
                f"shard-entries shard {shard_entries.get('shard')!r} does not match {expected_shard!r}"
            )
        entry_indices = []
        seen = set()
        for item in shard_entries.get("entries", []):
            eid = item["entry_idx"]
            if not isinstance(eid, int) or eid < 0 or eid >= len(suites) or eid in seen:
                raise ValueError(f"invalid or duplicate entry_idx in shard-entries: {eid!r}")
            seen.add(eid)
            route_name, suite = suites[eid]
            if item.get("route_name") != route_name:
                raise ValueError(f"shard-entries mismatch for entry {eid}: {item.get('route_name')!r} != {route_name!r}")
            expected_key = {
                "listener": suite["listener"],
                "method": suite["method"],
                "path": suite["path"],
                "family": suite["family"],
                "command": suite.get("command", ""),
            }
            if item.get("key") != expected_key:
                raise ValueError(f"shard-entries key mismatch for entry {eid}: {item.get('key')!r} != {expected_key!r}")
            entry_indices.append(eid)
    else:
        entry_indices = list(range(len(suites)))

    root_resolved = root.resolve()

    def verify_one(eid):
        route_name, suite = suites[eid]
        lines = []
        try:
            sources = suite.get("handler_sources")
            if not isinstance(sources, list) or not sources:
                raise ValueError("missing handler coverage sources")
            resolved_sources = []
            for source in sources:
                path = (root / source).resolve()
                if not path.is_relative_to(root_resolved) or not path.is_file():
                    raise ValueError(f"invalid handler coverage source {source}")
                resolved_sources.append((source, path))

            expected_cases = [
                (f"{case['replay']['package']}::{case['replay']['target']}", case["replay"]["test"])
                for case in suite["cases"]
            ]
            for bin_id, test_name in expected_cases:
                key = (bin_id, test_name)
                if key not in junit_cases:
                    raise ValueError(f"coverage case {bin_id}::{test_name} did not run in JUnit XML")
                failed, skipped, output = junit_cases[key]
                if failed or skipped:
                    raise ValueError(f"coverage case {bin_id}::{test_name} failed or skipped in JUnit XML:\n{output}")
                if re.search(r"[A-Z][A-Z0-9-]*-SKIP \(reason=", output):
                    raise ValueError(f"coverage case {bin_id}::{test_name} emitted skip marker in JUnit XML:\n{output}")

            command_binaries = []
            for target in suite_targets(suite):
                binary_key = f"{target[0]}::{target[1]}"
                binary_path = prebuilt.get(binary_key)
                if not binary_path or not Path(binary_path).is_file():
                    raise ValueError(f"coverage binary {binary_key} missing from --binaries or disk")
                command_binaries.append(str(Path(binary_path).resolve()))
            if not command_binaries:
                raise ValueError("coverage entry has no test binaries")

            with contextlib.ExitStack() as stack:
                cases_dir = prof_dir / "cases" / str(eid)
                if cases_dir.is_dir():
                    case_files = sorted(cases_dir.glob("*.case"))
                    if not case_files:
                        raise ValueError(f"missing coverage profile case ledger in {cases_dir}")
                    recorded_cases = set()
                    prof_files = []
                    for case_file in case_files:
                        matching_prof = case_file.with_suffix(".profdata")
                        if not matching_prof.is_file() or matching_prof.stat().st_size == 0:
                            raise ValueError(f"missing or empty coverage profdata: {matching_prof}")
                        prof_files.append(matching_prof)
                        for raw_line in case_file.read_text(errors="replace").splitlines():
                            if not raw_line.strip():
                                continue
                            parts = raw_line.split("\t")
                            if len(parts) == 2:
                                recorded_cases.add((parts[0], parts[1]))
                    missing_recorded = [f"{b}::{t}" for b, t in expected_cases if (b, t) not in recorded_cases]
                    if missing_recorded:
                        raise ValueError(
                            f"coverage case(s) missing non-empty profile proof in cases/{eid}: "
                            + ", ".join(missing_recorded)
                        )
                    all_prof_files = sorted(cases_dir.glob("*.profdata"))
                    for pf in all_prof_files:
                        if pf.stat().st_size == 0:
                            raise ValueError(f"missing or empty coverage profdata: {pf}")
                    if len(prof_files) == 1:
                        profdata = prof_files[0]
                    else:
                        tmp_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=f"cov-merge-{eid}-")))
                        merged = tmp_dir / f"{eid}.profdata"
                        profdata_bin = get_profdata_bin()
                        merge_cmd = [str(profdata_bin), "merge", "-sparse", "-o", str(merged),
                                     *(str(p) for p in prof_files)]
                        merge_res = subprocess.run(merge_cmd, cwd=root, capture_output=True, text=True, check=False)
                        if merge_res.returncode or not merged.is_file() or merged.stat().st_size == 0:
                            raise ValueError(
                                f"llvm-profdata merge failed for entry {eid}:\n{merge_res.stdout}{merge_res.stderr}"
                            )
                        profdata = merged
                else:
                    cases_path = prof_dir / f"{eid}.cases"
                    if not cases_path.is_file():
                        raise ValueError(f"missing coverage profile case ledger: {cases_path}")
                    recorded_cases = set()
                    for raw_line in cases_path.read_text(errors="replace").splitlines():
                        if not raw_line.strip():
                            continue
                        parts = raw_line.split("\t")
                        if len(parts) == 2:
                            recorded_cases.add((parts[0], parts[1]))
                    missing_recorded = [f"{b}::{t}" for b, t in expected_cases if (b, t) not in recorded_cases]
                    if missing_recorded:
                        raise ValueError(
                            f"coverage case(s) missing non-empty profile proof in {cases_path.name}: "
                            + ", ".join(missing_recorded)
                        )

                    profdata = prof_dir / f"{eid}.profdata"
                    if not profdata.is_file() or profdata.stat().st_size == 0:
                        raise ValueError(f"missing or empty coverage profdata: {profdata}")

                command = [
                    str(cov_bin), "export", "--format=text", "--skip-functions", "--skip-expansions",
                    f"--instr-profile={profdata}", command_binaries[0],
                ]
                for extra in command_binaries[1:]:
                    command.extend(["--object", extra])
                command.extend(["--sources", *(str(path) for _, path in resolved_sources)])

                result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
            if result.returncode:
                raise ValueError(f"llvm-cov export failed:\n{result.stdout}{result.stderr}")
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError as error:
                raise ValueError(f"llvm-cov export returned invalid JSON: {error}") from error
            files = {
                Path(file["filename"]).resolve(): file
                for group in data.get("data", [])
                for file in group.get("files", [])
            }
            report_files = []
            for source, resolved in resolved_sources:
                file = files.get(resolved)
                if file is None:
                    raise ValueError(f"handler source has no coverage mapping: {source}")
                summary = file["summary"]
                if not summary["lines"]["count"]:
                    raise ValueError(f"handler source has no executable coverage lines: {source}")
                file_lines, regions = summary["lines"], summary["regions"]
                lines.append(
                    f"coverage {route_name} {resolved}: lines {file_lines['covered']}/{file_lines['count']}; "
                    f"regions {regions['covered']}/{regions['count']}"
                )
                report_files.append({"file": str(resolved), "lines": file_lines, "regions": regions})
            report = {"route": route_name, "tests": [t for _, t in expected_cases], "files": report_files}
            return eid, route_name, report, lines, None
        except ValueError as error:
            return eid, route_name, None, lines, str(error)

    results_by_eid = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        future_map = {pool.submit(verify_one, eid): eid for eid in entry_indices}
        for future in concurrent.futures.as_completed(future_map):
            eid, route_name, report, lines, error = future.result()
            results_by_eid[eid] = (route_name, report, error)
            for line in lines:
                print(line, flush=True)
            if error is not None:
                print(f"coverage FAIL {route_name}", flush=True)
                if failures is None:
                    raise ValueError(f"{route_name}: {error}")

    reports = []
    ran_coverage = []
    for eid in entry_indices:
        route_name, report, error = results_by_eid[eid]
        if error is not None:
            failures.append(("coverage", route_name, f"{route_name}: {error}"))
        else:
            reports.append(report)
            ran_coverage.append(route_name)
    return reports, ran_coverage


def measure_coverage(root, cargo, suites, failures=None, jobs=None, prebuilt=None):
    """Builds each distinct test binary once, then measures the entries `jobs` at a time.

    The replays of one route may sit in several test binaries; every entry gets all of them
    (report-gofree-oracle-coverage.py merges their profiles). Entries are independent: each
    replay runs in its own cloned database, so running entries side by side changes no result.
    Progress lines every LANE_COVERAGE_HEARTBEAT seconds (default 300) separate a slow run from
    a hung one; one replay is limited by LANE_COVERAGE_REPLAY_TIMEOUT (default 900 s).
    The replays and mutants (execute_replays) build each test target first, then run side by side
    under LANE_REPLAY_TIMEOUT (default 900 s, run time only); a hang is killed and reported by name."""
    env = dict(os.environ, REQUIRE_DB="1")
    env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " -C instrument-coverage").strip()
    for name in ("GOFREE_RECORD_UPSTREAM", "GOFREE_RECORD_GO_BINARY", "GOFREE_RECORD_EFFECTS", "GOFREE_GO_SOURCE"):
        env.pop(name, None)
    # Entries side by side need one cloned database per replay (the target runner of the lane);
    # on a single shared database two replays would observe each other's rows. Without that
    # isolation the default is one at a time and asking for more is an error.
    host = next(line.split(": ", 1)[1] for line in subprocess.run(
        ["rustc", "-vV"], capture_output=True, text=True, check=True).stdout.splitlines() if line.startswith("host: "))
    isolated = bool(os.environ.get("CARGO_TARGET_" + host.upper().replace("-", "_") + "_RUNNER")
                    and all(os.environ.get(name) for name in ("LANE_ADMIN_DSN", "LANE_TEMPLATE_DB", "LANE_BASE_DB")))
    wanted = jobs if jobs is not None else int(os.environ.get("LANE_COVERAGE_JOBS", "0"))
    if wanted > 1 and not isolated:
        raise ValueError("parallel coverage needs per-replay database clones (CARGO_TARGET_<triple>_RUNNER and "
                         "LANE_ADMIN_DSN/LANE_TEMPLATE_DB/LANE_BASE_DB); run with --coverage-jobs 1 here")
    jobs = wanted or ((os.cpu_count() or 1) if isolated else 1)
    # Instrumented Cargo build scripts execute during compilation. Their
    # profiles are not replay coverage and must never land in the worktree.
    with tempfile.TemporaryDirectory(prefix="gofree-oracle-build-") as directory:
        env["LLVM_PROFILE_FILE"] = str(Path(directory) / "%p-%m.profraw")
        return measure_suites(root, cargo, suites, env, failures, jobs, prebuilt)


def suite_targets(suite):
    targets = []
    for case in suite["cases"]:
        target = (case["replay"]["package"], case["replay"]["target"])
        if target not in targets:
            targets.append(target)
    return targets


def build_binary(root, cargo, target, env):
    """The instrumented test executable of one (package, target); a ValueError text on failure."""
    command = [cargo, "test", "--locked", "--offline", "-p", target[0], "--test", target[1],
               "--no-run", "--message-format=json"]
    result = subprocess.run(command, cwd=root / "server", env=env,
                            capture_output=True, text=True, check=False)
    if result.returncode:
        diagnostics = []
        for line in result.stdout.splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if item.get("reason") == "compiler-message":
                diagnostics.append(item.get("message", {}).get("rendered") or "")
        raise ValueError(f"coverage build failed:\n{''.join(diagnostics)}{result.stderr}")
    artifacts = []
    for line in result.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == target[1]
                and "test" in item.get("target", {}).get("kind", []) and item.get("executable")):
            artifacts.append(item["executable"])
    if len(artifacts) != 1 or not Path(artifacts[0]).is_file():
        raise ValueError("coverage binary missing or ambiguous")
    return artifacts[0]


def load_serial_groups(root):
    """binary id -> serial test group, read from the nextest group config the lane generates
    (`scripts/ci/server-rust-lane-groups.py`, its TOML output): one source of truth, so the
    coverage stage serialises exactly what the nextest run serialises. A group is a set of
    binaries that share host state (fixed ports, docker, /tmp names), `max-threads = 1`."""
    script = Path(__file__).resolve().parents[1] / "ci" / "server-rust-lane-groups.py"
    result = subprocess.run([sys.executable, str(script), "--root", str(root / "server")],
                            cwd=root, capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError(f"serial group config failed:\n{result.stdout}{result.stderr}")
    document = tomllib.loads(result.stdout)
    serial = set(document.get("test-groups", {}))
    groups = {}
    for override in document.get("profile", {}).get("lane", {}).get("overrides", []):
        group = override.get("test-group")
        if group in serial:
            for binary in re.findall(r"binary_id\(=([^)\s]+)\)", override.get("filter", "")):
                groups[binary] = group
    if not groups:
        raise ValueError("serial group config names no binaries; refusing to run entries side by side")
    return groups


def entry_groups(suite, groups):
    """Every serial group any test binary of the entry is in: it holds all of them while it runs."""
    return frozenset(groups[f"{package}::{target}"] for package, target in suite_targets(suite)
                     if f"{package}::{target}" in groups)


def run_grouped(items, jobs, work):
    """Runs work(item_index) for every (index, groups) in items, `jobs` at a time, never two at
    once whose groups intersect (they share host state). Entries holding no group, or different
    groups, overlap freely. Yields work's results as they finish."""
    pending = list(items)
    held = set()
    running = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        while pending or running:
            index = 0
            while len(running) < jobs and index < len(pending):
                item, groups = pending[index]
                if groups & held:
                    index += 1
                    continue
                pending.pop(index)
                held |= groups
                running[pool.submit(work, item)] = groups
            if not running:
                raise RuntimeError("scheduler stalled")  # unreachable: nothing held means anything can start
            done, _ = concurrent.futures.wait(running, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                held -= running.pop(future)
                yield future.result()


def measure_suites(root, cargo, suites, env, failures=None, jobs=1, prebuilt=None):
    wanted = []
    for _, suite in suites:
        for target in suite_targets(suite):
            if target not in wanted:
                wanted.append(target)
    binaries = {}
    build_errors = {}
    started = time.monotonic()
    for number, target in enumerate(wanted, 1):
        try:
            if prebuilt is None:
                binaries[target] = build_binary(root, cargo, target, env)
            elif f"{target[0]}::{target[1]}" in prebuilt:
                binaries[target] = prebuilt[f"{target[0]}::{target[1]}"]
            else:
                raise ValueError(f"coverage binary {target[0]}::{target[1]} missing from --binaries")
        except ValueError as error:
            build_errors[target] = str(error)
        print(f"coverage build {number}/{len(wanted)} {target[0]}::{target[1]} "
              f"({time.monotonic() - started:.0f}s)", flush=True)
    state = {"done": 0, "failed": 0, "running": {}}
    lock = threading.Lock()
    stop = threading.Event()
    heartbeat = float(os.environ.get("LANE_COVERAGE_HEARTBEAT", "300"))

    def beat():
        while not stop.wait(heartbeat):
            with lock:
                now = time.monotonic()
                running = ", ".join(f"{name} {now - since:.0f}s" for name, since in sorted(state["running"].values()))
                print(f"coverage progress {state['done']}/{len(suites)} done, {state['failed']} failed, "
                      f"{now - started:.0f}s elapsed; running: {running or 'none'}", flush=True)

    def one(index, route_name, suite):
        with lock:
            state["running"][index] = (route_name, time.monotonic())
        lines = []
        try:
            report = measure_one(root, route_name, suite, binaries, build_errors, lines)
            return index, route_name, report, lines, None
        except ValueError as error:
            return index, route_name, None, lines, str(error)
        finally:
            with lock:
                state["running"].pop(index, None)

    results = []
    watcher = threading.Thread(target=beat, daemon=True)
    watcher.start()
    serial = load_serial_groups(root) if jobs > 1 else {}
    items = [(index, entry_groups(suite, serial)) for index, (_, suite) in enumerate(suites)]
    if jobs > 1:
        held = sum(1 for _, groups in items if groups)
        print(f"coverage schedule: {len(suites)} entries, {jobs} at a time, {held} in serial groups "
              f"({len({g for _, groups in items for g in groups})} groups; entries sharing one never overlap)", flush=True)
    try:
        for index, route_name, report, lines, error in run_grouped(
                items, jobs, lambda index: one(index, *suites[index])):
            with lock:
                state["done"] += 1
                state["failed"] += error is not None
                for line in lines:
                    print(line, flush=True)
                if error is not None:
                    print(f"coverage FAIL {route_name}", flush=True)
            results.append((index, route_name, report, error))
            if error is not None and failures is None:
                raise ValueError(f"{route_name}: {error}")
    finally:
        stop.set()
    reports = []
    for index, route_name, report, error in sorted(results, key=lambda item: item[0]):
        if error is not None:
            failures.append(("coverage", route_name, f"{route_name}: {error}"))
        else:
            reports.append(report)
    return reports


def measure_one(root, route_name, suite, binaries, build_errors, lines):
    selectors = [case["replay"] for case in suite["cases"]]
    command_binaries = []
    for target in suite_targets(suite):
        if target in build_errors:
            raise ValueError(build_errors[target])
        command_binaries.append(binaries[target])
    sources = suite.get("handler_sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("missing handler coverage sources")
    command = [sys.executable, str(Path(__file__).resolve().parents[1] / "ci" / "report-gofree-oracle-coverage.py"),
               "--route", route_name]
    for source in sources:
        path = (root / source).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError(f"invalid handler coverage source {source}")
        command.extend(["--source", str(path)])
    for selector in selectors:
        command.extend(["--case", binaries[(selector["package"], selector["target"])], selector["test"]])
    result = subprocess.run(command, cwd=root, env=dict(os.environ, REQUIRE_DB="1"), capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError(f"coverage failed:\n{result.stdout}{result.stderr}")
    report = json.loads(result.stdout)
    for file in report["files"]:
        file_lines, regions = file["lines"], file["regions"]
        lines.append(f"coverage {route_name} {file['file']}: lines {file_lines['covered']}/{file_lines['count']}; "
                     f"regions {regions['covered']}/{regions['count']}")
    return report


def check_suite(root, route, suite, on):
    key = (*route_key(route), suite.get("command", ""))
    sources = suite.get("handler_sources")
    if sources is not None and (not isinstance(sources, list) or not sources
                                or any(not isinstance(source, str) or not source for source in sources)):
        raise ValueError(f"{key}: invalid handler coverage sources: expected nonempty path strings")
    present = {case["kind"] for case in suite.get("cases", [])}
    required = (FLOOR | ({"repeat"} if suite.get("mutator") is True else set())) if on else set()
    if on and key in SENDER_REFUSALS:
        required = (required - {"success"}) | {"refusal"}
    if on and suite.get("fragment"):
        if not suite["account"]:
            required = (required - {"cross-tenant"}) | {"foreign-object"}
        elif suite["gate"] == "personal":
            required |= {"delegate-personal"}
        else:
            required |= {"delegate-allowed", "delegate-insufficient", "delegate-revoked", "suspended"}
        if suite["app"]:
            required.add("entitlement-denied")
        if suite["state"]:
            required.add("state-mismatch")
    missing = sorted(required - present)
    if missing:
        raise ValueError(f"{key}: missing recorded cases: {', '.join(missing)}")
    recordings = set()
    for case in suite["cases"]:
        if "native_contract" in case:
            if (case["native_contract"] != "V311" or set(case) != {"kind", "native_contract", "replay"}
                    or case["kind"] not in V311_NATIVE_CASES.get(key, set())):
                raise ValueError(f"{key}: invalid native contract for {case['kind']}")
            continue
        recording = (root / case["golden"]).resolve()
        if not recording.is_relative_to(root.resolve()) or not recording.is_file():
            raise ValueError(f"{key}: missing recording for {case['kind']}: {recording}")
        if recording in recordings:
            raise ValueError(f"{key}: duplicate recording: {recording}")
        recordings.add(recording)
        document = json.loads(recording.read_text())
        observation = document.get("observation", {})
        if suite.get("fragment"):
            if document.get("kind") != case["kind"]:
                raise ValueError(f"{key}: golden kind {document.get('kind')} != catalog kind {case['kind']}")
            if case["kind"] in DENIAL_KINDS:
                effects = observation.get("effects")
                if (not isinstance(effects, dict) or not effects
                        or any(not isinstance(e, dict) or set(e) != {"before", "after"} or e["before"] != e["after"]
                               for e in effects.values())
                        or observation.get("notify") != []):
                    raise ValueError(f"{key}: denial case {document['case']} changed or did not observe effects")
                found = ERROR_TYPE.search(observation.get("response", {}).get("body", ""))
                if case["kind"] in DENIAL_ERROR:
                    if not found or found.group(1) not in DENIAL_ERROR[case["kind"]]:
                        raise ValueError(f"{key}: denial case {document['case']} is not the expected method error")
                elif not ((found and found.group(1) in {"notFound", "forbidden"}) or observation.get("absent")):
                    raise ValueError(f"{key}: foreign-object case {document['case']} proves nothing")
                divergences = recording.parent / "divergences.json"
                if divergences.is_file() and any(r.get("case") == document["case"]
                                                 for r in json.loads(divergences.read_text())):
                    raise ValueError(f"{key}: divergence recorded on denial case {document['case']}")
        request = observation.get("request", {})
        response = observation.get("response", {})
        if key in SENDER_REFUSALS and case["kind"] == "refusal":
            if (response.get("status") != 409 or not observation.get("effects")
                    or any(e["before"] != e["after"] for e in observation["effects"])
                    or observation.get("audit") != [] or observation.get("notify") != []):
                raise ValueError(f"{key}: expected a recorded conflict with unchanged state")
        request_method = case.get("request_method", route["method"])
        # A HEAD edge case may exercise the GET registration without changing its identity.
        if request_method != route["method"] and not (
                route["method"] == "GET" and request_method == "HEAD" and case["kind"] == "edge"
                and suite.get("mutator") is not True):
            raise ValueError(f"{key}: invalid request method override: {request_method!r}")
        expected_route = f"{route['method']} {route['path']}"
        if suite.get("command"):
            expected_route += f" {suite['command']}"
        recorded_route = document.get("route", "")
        if (document.get("format") != 1
                or not isinstance(recorded_route, str)
                or recorded_route != expected_route
                or not isinstance(document.get("case"), str) or not document["case"]
                or not re.fullmatch(r"[0-9a-f]{40}", document.get("go_source", ""))
                or request.get("method") != request_method or request.get("path") != route["path"]
                or not isinstance(response.get("status"), int)
                or not 100 <= response["status"] <= 599
                or not all(field in observation for field in ("effects", "audit", "notify"))):
            raise ValueError(f"{key}: invalid Go recording: {recording}")
        if suite.get("mutator") is True:
            row_name = case.get("row_golden")
            if not isinstance(row_name, str):
                raise ValueError(f"{key}: missing row effect recording for {document['case']}")
            row_path = (root / row_name).resolve()
            if not row_path.is_relative_to(root.resolve()) or not row_path.is_file():
                raise ValueError(f"{key}: missing row effect recording: {row_path}")
            row_document = json.loads(row_path.read_text())
            if (row_document.get("format") != 1 or row_document.get("route") != recorded_route
                    or row_document.get("case") != document["case"] + "-row-effects"
                    or row_document.get("go_source") != document["go_source"]
                    or not isinstance(row_document.get("effects"), list)):
                raise ValueError(f"{key}: invalid row effect recording: {row_path}")
    selectors = set()
    for case in suite["cases"]:
        replay = case.get("replay", {})
        if not valid_selector(replay):
            raise ValueError(f"{key}: missing executable replay selector for {case['kind']}")
        selector = tuple(replay[field] for field in ("package", "target", "test"))
        if selector in selectors:
            raise ValueError(f"{key}: duplicate replay selector {selector}")
        selectors.add(selector)
    mutant = suite.get("mutant")
    if not on and mutant is None:
        return
    if mutant is None:
        mutant = {}
    if not valid_selector(mutant):
        raise ValueError(f"{key}: missing executable mutant self-test")
    if tuple(mutant[field] for field in ("package", "target", "test")) in selectors:
        raise ValueError(f"{key}: mutant self-test duplicates a replay")


def report_failures(failures):
    print(f"\ngofree-oracle-adequacy: {len(failures)} FAILED")
    for stage, name, detail in failures:
        lines = detail.strip().splitlines()
        tail = "\n".join(lines[-40:])
        print(f"\n--- {stage} {name} ---\n{tail}")
    print("\ngofree-oracle-adequacy: FAILED (" + ", ".join(f"{stage} {name}" for stage, name, _ in failures) + ")")


STAGES = ("replays", "coverage")


def manifest_identity(replays, suites):
    """Every replay/mutant label and coverage entry name of the whole manifest (before sharding)
    and the sha256 of that list: what a shard receipt is bound to."""
    labels = [replay_label(*item) for item in replays]
    names = [name for name, _ in suites]
    digest = hashlib.sha256(json.dumps([labels, names]).encode()).hexdigest()
    return {"replays": labels, "coverage": names, "hash": digest}


def receipt_entry(receipt):
    """The route entry a replay or mutant receipt belongs to: 'GOLDEN-REPLAY: GET /x :: case'
    and 'MUTANT-REJECTED: GET /x :: name' name it; platform-listener receipts name no entry."""
    head = receipt.split(": ", 1)[1] if ": " in receipt else receipt
    return head.rsplit(" :: ", 1)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--verify-nextest-junit", type=Path, metavar="PATH",
                        help="verify replay and mutant receipts from a cargo nextest JUnit XML "
                             "(with store-success-output = true) instead of re-executing tests")
    parser.add_argument("--verify-coverage-profiles", type=Path, metavar="PROF_DIR",
                        help="verify single-pass coverage profiles captured during nextest in PROF_DIR "
                             "(requires --verify-nextest-junit and --binaries)")
    parser.add_argument("--shard-entries", type=Path, metavar="PATH",
                        help="JSON list of coverage entry indices assigned to this shard (from lane-shard-plan.py)")
    parser.add_argument("--coverage", action="store_true")
    parser.add_argument("--coverage-output", type=Path)
    parser.add_argument("--coverage-jobs", type=int, default=None,
                        help="entries measured side by side (default: LANE_COVERAGE_JOBS or the CPU count)")
    parser.add_argument("--replay-jobs", type=int, default=None,
                        help="replays and mutants run side by side (default: LANE_ADEQUACY_JOBS, else LANE_JOBS, "
                             "else 5 with per-replay database clones; 1 without them)")
    parser.add_argument("--shard", metavar="K/N",
                        help="hosted CI: only every N-th replay/mutant and coverage entry from the K-th (manifest "
                             "order); with --shard, --execute and --coverage may each run alone")
    parser.add_argument("--binaries", type=Path,
                        help="JSON {package::target: prebuilt test executable} (nextest archive): replays and "
                             "coverage launch these instead of building with cargo")
    parser.add_argument("--print-coverage-targets", action="store_true",
                        help="print the `-p PACKAGE --test TARGET` arguments that build every coverage binary, then exit")
    parser.add_argument("--only", metavar="STAGES",
                        help="subset run, never a lane result: comma list of stages to run, from "
                             f"{', '.join(STAGES)} (replays = replays and mutants); the full gate is the default")
    parser.add_argument("--entries", metavar="ROUTES",
                        help="with --only: comma list of route entries to restrict the stages to, e.g. "
                             "'GET /health,POST /auth/login' (a replay belongs to the entry its receipt names)")
    parser.add_argument("--print-manifest", action="store_true",
                        help="print the manifest identity (JSON: every replay label, every coverage entry, "
                             "their sha256) and exit; merge-lane-shards.py compares shard receipts to it")
    parser.add_argument("--receipt", type=Path,
                        help="write a JSON receipt naming every replay/mutant and coverage entry this run "
                             "completed, bound to the manifest hash and the --shard selector")
    parser.add_argument("--preflight-only", action="store_true",
                        help="run only the static manifest checks and exit")
    parser.add_argument("--skip-preflight", action="store_true",
                        help="gate self-tests with synthetic roots only; the lane never passes it")
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--keep-going", action="store_true",
                        help="run every replay, every mutant and then coverage, print all failures "
                             "at the end and exit non-zero if any failed (default: stop at the first)")
    args = parser.parse_args()
    inventory = args.inventory or args.root / "server/bins/gateway/route-inventory.json"
    catalog = args.catalog or args.root / "server/tests/conformance/route-catalog.json"
    if args.only is not None:
        stages = [name.strip() for name in args.only.split(",") if name.strip()]
        unknown = sorted(set(stages) - set(STAGES))
        if not stages or unknown:
            parser.error(f"--only takes stages from {', '.join(STAGES)}; got {args.only!r}")
        if args.execute or args.coverage or args.verify_nextest_junit is not None or args.verify_coverage_profiles is not None:
            parser.error("--only replaces --execute, --verify-nextest-junit, --verify-coverage-profiles, and --coverage")
        args.execute, args.coverage = "replays" in stages, "coverage" in stages
    elif args.entries is not None:
        parser.error("--entries needs --only")
    elif args.verify_nextest_junit is not None and args.execute:
        parser.error("--verify-nextest-junit cannot be combined with --execute")
    elif args.verify_coverage_profiles is not None:
        if args.verify_nextest_junit is None:
            parser.error("--verify-coverage-profiles requires --verify-nextest-junit")
        if args.coverage:
            parser.error("--verify-coverage-profiles cannot be combined with --coverage")
        if args.binaries is None:
            parser.error("--verify-coverage-profiles requires --binaries")
        if args.shard is not None and args.shard_entries is None:
            parser.error("--verify-coverage-profiles with --shard requires --shard-entries")
    elif args.shard_entries is not None:
        parser.error("--shard-entries requires --verify-coverage-profiles")
    elif args.coverage and not args.execute and args.verify_nextest_junit is None and args.shard is None:
        parser.error("--coverage requires --execute")
    entries = None
    if args.entries is not None:
        entries = {name.strip() for name in args.entries.split(",") if name.strip()}
        if not entries:
            parser.error("--entries names no route entry")
    if args.print_coverage_targets:
        with contextlib.redirect_stdout(sys.stderr):  # check() prints not-applicable receipts
            _, suites = check(args.root, json.loads(inventory.read_text()), json.loads(catalog.read_text()))
        targets = sorted({target for _, suite in suites for target in suite_targets(suite)})
        print(" ".join([f"-p {p}" for p in sorted({p for p, _ in targets})] + [f"--test {t}" for t in sorted({t for _, t in targets})]))
        return
    with contextlib.redirect_stdout(sys.stderr if args.print_manifest else sys.stdout):
        replays, suites = check(args.root, json.loads(inventory.read_text()), json.loads(catalog.read_text()))
    manifest = manifest_identity(replays, suites)
    if args.print_manifest:
        print(json.dumps(manifest))
        return
    if not args.skip_preflight:
        errors = preflight(args.root, suites, replays)
        if errors:
            print("gofree-oracle-adequacy: PREFLIGHT FAILED (static manifest checks, nothing was built)")
            for error in errors:
                print(f"  {error}")
            sys.exit(1)
        print(f"gofree-oracle-adequacy: preflight ok ({len(suites)} coverage entries, {len(replays)} replays)")
    if args.preflight_only:
        return
    if entries is not None:
        known = {name for name, _ in suites} | {receipt_entry(receipt) for _, receipt in replays}
        unknown = sorted(entries - known)
        if unknown:
            parser.error(f"unknown route entries: {unknown}")
        replays = [(replay, receipt) for replay, receipt in replays if receipt_entry(receipt) in entries]
        suites = [(name, suite) for name, suite in suites if name in entries]
        print(f"gofree-oracle-adequacy: SUBSET RUN (stages {args.only}; {len(replays)} replays, "
              f"{len(suites)} coverage entries) — not a lane result", flush=True)
    elif args.only is not None:
        print(f"gofree-oracle-adequacy: SUBSET RUN (stages {args.only}) — not a lane result", flush=True)
    if args.shard is not None:
        shard = parse_shard(args.shard)
        if args.verify_nextest_junit is not None:
            if args.verify_coverage_profiles is None:
                suites = shard_items(suites, shard)
                print(f"gofree-oracle-adequacy: SHARD nextest:{args.shard} (JUnit {args.verify_nextest_junit}, "
                      f"{len(suites)} coverage entries)", flush=True)
            else:
                print(f"gofree-oracle-adequacy: SHARD nextest:{args.shard} (JUnit {args.verify_nextest_junit}, "
                      f"profiles {args.verify_coverage_profiles})", flush=True)
        else:
            replays, suites = shard_items(replays, shard), shard_items(suites, shard)
            print(f"gofree-oracle-adequacy: SHARD {args.shard} ({len(replays)} replays, {len(suites)} coverage entries)", flush=True)
    prebuilt = json.loads(args.binaries.read_text()) if args.binaries else None
    failures = [] if args.keep_going else None
    ran_replays, ran_coverage = None, None
    junit_cases = None
    if args.verify_nextest_junit is not None:
        started = time.monotonic()
        junit_cases = parse_nextest_junit(args.verify_nextest_junit)
        ran_replays = verify_nextest_junit(args.verify_nextest_junit, replays, args.shard, failures, cases=junit_cases)
        print(f"gofree-oracle-adequacy: JUnit replay verification took {time.monotonic() - started:.0f}s", flush=True)
    elif args.execute:
        started = time.monotonic()
        execute_replays(args.root, args.cargo, replays, failures, args.replay_jobs, prebuilt)
        print(f"gofree-oracle-adequacy: replays and mutants took {time.monotonic() - started:.0f}s", flush=True)
        failed_labels = {label for kind, label, _ in failures or [] if kind == "replay/mutant"}
        ran_replays = [replay_label(*item) for item in replays if replay_label(*item) not in failed_labels]
    if args.verify_coverage_profiles is not None:
        started = time.monotonic()
        shard_entries_doc = json.loads(args.shard_entries.read_text()) if args.shard_entries else None
        reports, ran_coverage = verify_coverage_profiles(
            args.root, args.verify_coverage_profiles, junit_cases, suites, prebuilt,
            shard_entries=shard_entries_doc,
            expected_manifest_hash=manifest["hash"],
            expected_shard=args.shard,
            failures=failures,
            workers=args.coverage_jobs or 4,
        )
        print(f"coverage summary: {len(reports)} entries measured", flush=True)
        print(f"gofree-oracle-adequacy: coverage profile verification took {time.monotonic() - started:.0f}s", flush=True)
        if args.coverage_output:
            args.coverage_output.write_text(json.dumps(reports, indent=2) + "\n")
    elif args.coverage:
        started = time.monotonic()
        reports = measure_coverage(args.root, args.cargo, suites, failures, args.coverage_jobs, prebuilt)
        print(f"coverage summary: {len(reports)} entries measured", flush=True)
        print(f"gofree-oracle-adequacy: coverage took {time.monotonic() - started:.0f}s", flush=True)
        failed_names = {label for kind, label, _ in failures or [] if kind == "coverage"}
        ran_coverage = [name for name, _ in suites if name not in failed_names]
        if args.coverage_output:
            args.coverage_output.write_text(json.dumps(reports, indent=2) + "\n")
    if args.receipt:
        receipt_shard = (f"nextest:{args.shard}"
                         if args.verify_nextest_junit is not None and args.shard is not None
                         else args.shard)
        args.receipt.write_text(json.dumps({"shard": receipt_shard, "manifest_hash": manifest["hash"],
                                            "replays": ran_replays or [], "coverage": ran_coverage or []}, indent=1) + "\n")
    if failures:
        report_failures(failures)
        sys.exit(1)
    print("gofree-oracle-adequacy: PASS" + (" (subset)" if args.only is not None else ""))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError) as error:
        sys.exit(str(error))
