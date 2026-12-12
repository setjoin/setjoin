#!/usr/bin/env python3
"""Build/run only the setjoind process targets affected by server boot.

REQUIRE_DB=1 and the disposable DSNs are mandatory. Resume reuses a pass
only when the executable, runtime fixtures, database and toolchain still match.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def runtime_digest():
    inputs = []
    for base in [ROOT / "server", ROOT / "sql", ROOT / "webmail", ROOT / "deploy", ROOT / "api"]:
        tracked = subprocess.check_output(["git", "ls-files", "-z", "--", str(base)], cwd=ROOT).split(b"\0")
        for raw in tracked:
            if not raw:
                continue
            path = ROOT / os.fsdecode(raw)
            if path.suffix in {".json", ".sql", ".pg", ".go", ".txt"} and path.is_file():
                inputs.append((str(path.relative_to(ROOT)), digest(path)))
    return hashlib.sha256(json.dumps(sorted(inputs)).encode()).hexdigest()


def test_targets(env):
    data = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version=1",
         "--manifest-path", str(ROOT / "server/Cargo.toml")],
        cwd=ROOT, env=env, text=True,
    )
    [host] = [p for p in json.loads(data)["packages"] if p["name"] == "setjoind"]
    return {t["name"]: Path(t["src_path"]) for t in host["targets"] if t["kind"] == ["test"]}


def resolve_targets(labels, targets):
    """Map stable process labels to Cargo targets and reject a missing or ambiguous module."""
    suites = {}
    for name, path in targets.items():
        if name.startswith("suite_"):
            suites[name] = set(re.findall(r"(?m)^\s*(?:pub )?mod\s+(\w+)\s*;", path.read_text()))
    if not labels or len(labels) != len(set(labels)):
        raise ValueError("expected distinct process targets")
    resolved = {}
    for label in labels:
        hits = [name for name in targets if name == label or label in suites.get(name, ())]
        if len(hits) != 1 or not re.fullmatch(r"[A-Za-z0-9_]+", label):
            raise ValueError(f"expected exactly one target for {label!r}, got {hits}")
        resolved[label] = hits[0]
    return resolved


def host_artifact(item):
    target = item.get("target", {})
    if (item.get("reason") == "compiler-artifact" and item.get("executable")
            and target.get("kind") == ["bin"] and target.get("name") == "setjoind"
            and item.get("profile", {}).get("test") is False):
        return Path(item["executable"])
    return None


def test_cases(binary, env):
    listing = subprocess.check_output(
        [str(binary), "--list", "--format", "terse"], cwd=ROOT, env=env, text=True,
    )
    return [line.removesuffix(": test") for line in listing.splitlines() if line.endswith(": test")]


def select_cases(label, target, cases):
    # A substring filter for startup would also match ad_startup and scim_startup.
    result = [name for name in cases if label == target or name.startswith(label + "::")]
    if not result or len(result) != len(set(result)):
        raise ValueError(f"missing or duplicate tests for {label} in {target}")
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--only", action="append")
    args = p.parse_args()
    env = os.environ.copy()
    assert env.get("REQUIRE_DB") == "1", "REQUIRE_DB=1 required"
    coords = []
    for key in [
        "TEST_DB_DSN",
        "DB_DSN",
        "DB_DIRECT_DSN",
        "DB_APP_DSN",
        "DB_WORKER_DSN",
    ]:
        parsed = urllib.parse.urlsplit(env[key])
        db = parsed.path.removeprefix("/")
        assert db == "mailserver_test" or "_e2e" in db or db.startswith("mailserver_determinism_"), f"non-disposable {key}"
        coords.append((parsed.hostname, parsed.port, db, parsed.username))
    assert len({c[:3] for c in coords}) == 1, "all DSNs must address the same owned disposable database"
    for key in list(env):
        if key.startswith("GOFREE_RECORD"):
            del env[key]
    env.setdefault("GOFREE_RESOURCE_PREFIX", "gofree-boot")
    args.output.mkdir(parents=True, exist_ok=True)
    targets = args.only or json.loads((HERE / "process-targets.json").read_text())
    command = ["cargo", "test", "--manifest-path", str(ROOT / "server/Cargo.toml"), "--locked", "-p", "setjoind"]
    resolved = resolve_targets(targets, test_targets(env))
    for target in sorted(set(resolved.values())):
        command += ["--test", target]
    command += ["--no-run", "--message-format=json"]
    artifacts = {}
    hosts = set()
    with (args.output / "build.log").open("w") as log:
        proc = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=log, text=True)
        for line in proc.stdout:
            log.write(line)
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if host := host_artifact(item):
                hosts.add(host)
            if item.get("reason") == "compiler-artifact" and item.get("executable") and item.get("profile", {}).get("test"):
                artifacts[item["target"]["name"]] = Path(item["executable"])
        assert proc.wait() == 0, f"build failed: {args.output / 'build.log'}"
    if len(hosts) != 1:
        raise ValueError(f"expected one normal setjoind executable, got {hosts}")
    host_digest = digest(hosts.pop())
    data = runtime_digest()
    toolchain = subprocess.check_output(["rustc", "--version"], text=True).strip()
    binaries = set(resolved.values())
    listings = {name: test_cases(artifacts[name], env) for name in binaries}
    digests = {name: digest(artifacts[name]) for name in binaries}
    runner = digest(Path(__file__))
    receipts_path = args.output / "receipts.json"
    receipts = json.loads(receipts_path.read_text()) if args.resume and receipts_path.exists() else {}
    failures = []
    for index, target in enumerate(targets):
        owner = resolved[target]
        binary = artifacts[owner]
        selected = select_cases(target, owner, listings[owner])
        test_args = ["--test-threads=1", "--nocapture", "--exact", *selected]
        inputs = {
            "target": owner, "executable_sha256": digests[owner], "host_sha256": host_digest,
            "runtime_data_sha256": data, "database": coords, "toolchain": toolchain,
            "test_args": test_args, "runner_sha256": runner,
        }
        # JSON roundtrip makes tuples/lists identical when checking prior receipts.
        inputs = json.loads(json.dumps(inputs))
        prior = receipts.get(target, {})
        if (args.resume and prior.get("passed") and prior.get("tests") == len(selected)
                and prior.get("inputs") == inputs):
            print(f"{index+1}/{len(targets)} {target}: verified prior PASS", flush=True)
            continue
        started = time.monotonic()
        with (args.output / f"{target}.log").open("w") as log:
            result = subprocess.run([str(binary), *test_args], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        text = (args.output / f"{target}.log").read_text()
        summary = re.search(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored;", text)
        passed = result.returncode == 0 and summary is not None and int(summary[1]) == len(selected) and "DB-SKIP" not in text and "GOLDEN-SKIP" not in text
        receipts[target] = {"inputs": inputs, "passed": passed, "exit": result.returncode, "tests": int(summary[1]) if summary else None, "seconds": round(time.monotonic()-started, 2)}
        receipts_path.write_text(json.dumps(receipts, indent=2) + "\n")
        print(f"{index+1}/{len(targets)} {target}: {'PASS' if passed else 'FAIL'} ({receipts[target]['seconds']}s)", flush=True)
        if not passed:
            print(text[-12000:], flush=True)
            failures.append(target)
    if failures:
        print(f"BOOT process lane: FAIL ({', '.join(failures)})", flush=True)
        raise SystemExit(1)
    print(f"BOOT process lane: PASS ({len(targets)} targets)", flush=True)


if __name__ == "__main__":
    main()
