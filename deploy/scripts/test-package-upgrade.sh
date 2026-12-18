#!/usr/bin/env bash
# Isolated host tests. No service, PostgreSQL, package manager or host paths.
set -euo pipefail
umask 022
root=$(cd "$(dirname "$0")/../.." && pwd)
test ! -e "$root/deploy/setjoin-updater.service.template"
if grep -Eq 'UPDATER_|setjoin_updater|render_updater_unit|allow-updater-stop' \
  "$root/deploy/scripts/"{install,lib-livekit,setjoin-lifecycle,upgrade}.sh "$root/deploy/generated/unit-catalog.sh"; then
  exit 1
fi
python3 -I - "$root/deploy/scripts/package-postinstall.sh" "$root/deploy/scripts/lib-activation.py" <<'PY'
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest import TestCase
from unittest.mock import patch

source = Path(sys.argv[1]).read_text().split("<<'PY'\n")[1].split("\nPY\n")[0]
code = compile(source, "package-postinstall.sh", "exec")
names = ["setjoind.socket", "setjoin-imap.socket", "setjoin-federation.socket"]
sha = lambda data: hashlib.sha256(data).hexdigest()
proof = "a19779ed-541a-40db-8733-e3cbfe3e90ae"


def refuses(fn):
    try:
        fn()
    except (ValueError, OSError, subprocess.SubprocessError):
        return
    raise AssertionError("unexpected success")


def manager(h, host, ctl):
    def command(*args, **kwargs):
        drop = h["UNITS"] / "setjoind.service.d/90-setjoin-shutdown.conf"
        gate = h["ROOT"] / ".package-shutdown-gate"
        if args[0] == "show":
            field = args[3]
            if field == "DropInPaths":
                return f"/etc/systemd/system/setjoind.service.d/{drop.name}" if drop.is_file() else ""
            if field == "ExecStopPost":
                if host["bad"] == "foreign-hook" and not host.get("injected"):
                    host["injected"] = True
                    drop.parent.mkdir(exist_ok=True)
                    drop.write_bytes(h["activation_lib"]().SERVICE_DROPIN)
                    drop.chmod(0o644)
                    return ""
                if not drop.is_file():
                    return ""
                command, = [x for x in drop.read_text().splitlines() if x.startswith("ExecStopPost=/bin/sh -c '")]
                return "path=/bin/sh ; argv[]=/bin/sh -c " + command.split("'")[1] + " ; ignore_errors=no ;"
            pid = host["pid"]
            stopping = host.get("stopping")
            values = dict(InvocationID=f"{pid:032x}", MainPID=str(pid), ExecMainPID=str(pid),
                          ExecMainStartTimestampMonotonic="123", ActiveState="active", SubState="running",
                          ControlPID="0", Result="success", ExecMainCode="0", ExecMainStatus="0",
                          ActiveExitTimestampMonotonic="0", ExecMainExitTimestampMonotonic="0")
            if stopping:
                values.update(ActiveState="deactivating", SubState="stop-post", MainPID="0", ControlPID="42",
                              ExecMainCode="1", ActiveExitTimestampMonotonic="200",
                              ExecMainExitTimestampMonotonic="30000200")
                if host["bad"] == "old-exit":
                    values.update(Result="exit-code", ExecMainStatus="1")
                values.update(host.get("stop_values", {}))
                if host["bad"] == "show-timeout":
                    raise subprocess.TimeoutExpired("systemctl show", kwargs["timeout"])
                if host["bad"] == "missing":
                    field = field.replace("ExecMainCode,", "")
                if host["bad"] == "duplicate-stop":
                    field += ",Result"
                if host["bad"] == "slow-read":
                    host["offset"] = 5
            return "\n".join(f"{key}={values[key]}" for key in field.split(","))
        if args[0] == "restart":
            assert gate.is_file() and drop.is_file() and "/opt/setjoin/.package-shutdown-gate" in drop.read_text()
            host["stopping"] = True
            end = time.monotonic() + 4
            while gate.exists() and time.monotonic() < end:
                time.sleep(.01)
            host["stopping"] = False
        result = ctl(*args, **kwargs)
        if args[0] == "restart" and host["bad"] == "command-failure":
            raise subprocess.CalledProcessError(1, "systemctl restart")
        if args[0] == "restart" and host["bad"] == "expire-restart":
            host["now"] = 4070908800
        return result
    return command


def fixture(tmp, maintenance=False, stage_initial=True):
    h = {"__name__": "fixture"}
    with patch.object(sys, "argv", ["hook", "automatic", "", "catalog", *names]):
        exec(code, h)
    lib_dir = tmp / "lib"
    lib_dir.mkdir()
    (lib_dir / "unit-catalog.sh").write_text("# test catalog\n")
    activation_lib_copy = lib_dir / "lib-activation.py"
    shutil.copy2(Path(sys.argv[2]).resolve(), activation_lib_copy)
    activation_lib_copy.chmod(0o644)
    h["CATALOG"] = str(lib_dir / "unit-catalog.sh")
    h["ACTIVATION_LIB"] = None
    for key in ("ROOT", "CONFIG", "UNITS", "STATE", "PACKAGES"):
        h[key] = tmp / key
        h[key].mkdir()
    root, units, config = h["ROOT"], h["UNITS"], h["CONFIG"]
    h.update(POLICY=config / "upgrade.env", PENDING=root / ".package-pending",
             BLOCKED=root / ".package-blocked", FENCE=root / ".package-maintenance",
             RELEASES=root / "releases")
    h["RELEASES"].mkdir()
    # The test user's private namespace substitutes for the host's root.
    h["ancestry"] = lambda path: path.relative_to(tmp)
    for name in ("setjoind", "setjoind-auth", "federation", "storage", "smtp", "tls"):
        (config / (name + ".env")).write_text("keep")
    for unit in names + [h["SERVICE"]]:
        (units / unit).write_text("ListenStream=127.0.0.1:8090\n")
    h["registration"] = lambda **kwargs: None
    h["prepare_state"] = lambda: None
    arch = "amd64"
    h["ARCH"] = {os.uname().machine: arch}

    def package(version, schema):
        path = h["PACKAGES"] / (version + "-" + arch)
        path.mkdir()
        raw = dict(format="setjoin.package.v1", version=version, schemaVersion=schema, schemaFloor=1,
                   legacySources=[], arch=arch, sourceCommit="1"*40,
                   webmailBuildId="web", publishedAt="2026-01-01T00:00:00Z",
                   expiresAt="2099-01-01T00:00:00Z", minimumFreeBytes=0, files=[])
        for name in ["mailctl", "setjoind", "webmail/index.html"]:
            file = path / name
            file.parent.mkdir(exist_ok=True)
            file.write_bytes(version.encode())
            file.chmod(0o755)
            raw["files"].append(dict(path=name, size=len(version), mode="0755", sha256=sha(version.encode())))
        for number in range(1, schema + 1):
            name = "V001__baseline.sql" if number == 1 else f"V{number:03d}__patch.sql"
            file = path / "sql/dbschema" / name
            file.parent.mkdir(parents=True, exist_ok=True)
            body = f"SELECT {number};\n".encode()
            file.write_bytes(body)
            file.chmod(0o644)
            raw["files"].append(dict(path=f"sql/dbschema/{name}", size=len(body), mode="0644", sha256=sha(body)))
        (path / "release.json").write_text(json.dumps(raw))
        (path / "release.json.sig").write_bytes(b"mock verified signature")
        return path

    old = package("2027.8.1", 1)
    active = h["RELEASES"] / ("2027.8.1-" + h["digest"](old / "release.json"))
    old.rename(active)
    h["point"]("current", active)
    candidate = package("2027.9.0", 2)
    h["INPUT"] = str(candidate)
    digest = h["digest"](candidate / "release.json")
    dest = h["RELEASES"] / ("2027.9.0-" + digest)
    actions = []
    host = dict(pid=12, release=active, required=False, bad="", current=1)

    def ctl(*args, **kwargs):
        cmd, name = args[0], args[-1]
        if cmd == "is-enabled":
            return "enabled"
        actions.append(" ".join(args))
        if cmd == "stop":
            assert h["FENCE"].exists() and h["receipt"]()["phase"] == "draining"
            if name == h["SERVICE"]:
                host["pid"] = 0
            if host["bad"] == "expire-draining":
                host["now"] += 3600
        if cmd in ("restart", "start") and name == h["SERVICE"]:
            assert h["active_path"]() == dest and not h["FENCE"].exists()
            assert host["current"] == 2
            host["source_status"] = 1 if host["bad"] == "old-exit" else 0
            host.update(pid=23, release=dest)
        return ""

    def external(cmd, **kwargs):
        if str(cmd[0]) == "curl":
            assert host["pid"] == 23
            if cmd[-1].endswith("jwks.json"):
                return b'{"keys":[]}' if host["bad"] == "jwks" else b'{"keys":[{}]}'
            return b"200" if cmd[-1].endswith("/ready") else b"ok"
        path = cmd[4]
        assert cmd == [path / "mailctl", "package", "verify", "--package", path, "--json"]
        assert "DB_OWNER_DSN" not in kwargs["env"]
        data = h["manifest"](path)
        for record in data.pop("files"):
            if h["digest"](path / record["path"]) != record["sha256"]:
                raise ValueError("bad payload")
        data["advisory"] = dict(channel="community", latestVersion="2027.9.0",
                                publishedAt=data["publishedAt"], expiresAt=data["expiresAt"], secret="private")
        return json.dumps(data).encode()

    @contextlib.contextmanager
    def owner(path):
        assert path == dest
        actions.append("prepared")
        plan = dict(event="prepared", manifestSha256=digest, current=host["current"], expected=2,
                    requiresRecoveryPoint=host["required"], recoverySetId=None, expiresAt=None)
        if host["required"]:
            plan.update(recoverySetId=proof, expiresAt="2027-01-01T01:00:00Z")
        bad = host["bad"]
        if bad == "expired":
            plan.update(expiresAt="2027-01-01T00:00:00Z")
        if bad == "missing":
            plan.update(recoverySetId=None)
        if bad == "digest":
            plan.update(manifestSha256="0"*64)
        if bad == "type":
            plan.update(requiresRecoveryPoint="false")
        if bad == "order":
            plan.update(event="schemaReady")
        line = json.dumps(plan).encode() + b"\n"
        if bad == "oversize":
            line = b" "*16384 + line
        if bad == "duplicate":
            line = b'{"current":1,' + line[1:]

        class Peer:
            def poll(self):
                return None
            def wait(self, timeout):
                return 1
            def flush(self):
                pass
            def write(self, raw):
                event = json.loads(raw)["event"]
                assert json.loads(raw) == {"event": event, "manifestSha256": digest}
                actions.append(event)
                if event == "continue":
                    assert bool(host["pid"]) != host["required"] or (
                        h["receipt"]()["phase"] == "confirming" and host["current"] == 2
                    )
                    assert h["receipt"]()["phase"] == "applying" or host["current"] == 2
                    host["current"] = 2
                    ready = dict(event="schemaReady", manifestSha256=digest, expected=2)
                    if bad == "wrong-schema":
                        ready.update(expected=3)
                    self.line = json.dumps(ready).encode() + b"\n"
                else:
                    assert event == "activated" and host["pid"] == 23

        peer = Peer()
        peer.line = line
        peer.stdin = peer.stdout = peer
        peer.fileno = lambda: 42
        with patch.object(h["activation_lib"]().select, "select", return_value=([peer], [], [])), \
             patch.object(os, "read", side_effect=lambda fd, n: peer.line[:n]):
            yield peer
        if bad == "ack":
            raise ValueError("ack interrupted")

    h.update(ctl=manager(h, host, ctl), owner=owner, running=lambda: host["pid"],
             executable=lambda pid, path: pid and host["release"] == path,
             prop=lambda unit, key: {"SubState":"listening", "InvocationID": unit,
                                     "ActiveState":"inactive", "Result":"success"}[key])
    status = h["STATE"] / "release-status.json"
    policy = h["POLICY"]
    policy.write_text("AUTO_RESTART_ON_UPGRADE=false\n")
    if not stage_initial:
        return h, host, actions, active, dest, external, status
    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(h["time"], "time", return_value=1798761600):
        assert h["run"]() == 0 and not actions
        assert h["active_path"]() == active and h["receipt"]()["phase"] == "staged"
        assert h["show"]() == 0
        drop = units / "setjoind.service.d/90-setjoin-shutdown.conf"
        drop.parent.mkdir()
        for marker in (root / ".package-shutdown", root / ".package-shutdown-gate", drop):
            marker.symlink_to("missing")
            assert h["show"]() != 0 and marker.is_symlink()
            with patch.dict(h, PENDING=root / ".absent-test-receipt"):
                try:
                    h["show"]()
                except ValueError as error:
                    assert str(error) == "orphaned shutdown evidence", str(error)
                else:
                    raise AssertionError("status accepted an orphaned shutdown marker")
            marker.unlink()
        drop.parent.rmdir()
        assert status.stat().st_mode & 0o777 == 0o644 and h["PENDING"].stat().st_mode & 0o777 == 0o600
        assert json.loads(status.read_text())["stagedVersion"] == "2027.9.0" and "private" not in status.read_text()
        assert not os.path.samefile(dest / "mailctl", candidate / "mailctl")
        if maintenance:
            return h, host, actions, active, dest, external, status
        shutil.rmtree(candidate)
        h.update(OP="manual")
        with patch.object(h["time"], "time", return_value=4070908800):
            refuses(h["run"])
            assert json.loads(status.read_text())["stagedVersion"] is None and not actions
        (dest / "mailctl").write_bytes(b"tampered")
        with patch.object(subprocess, "check_output", side_effect=AssertionError("executed tampered CLI")):
            refuses(h["run"])
        (dest / "mailctl").write_bytes(b"2027.9.0")
        (dest / "setjoind").write_bytes(b"corrupt")
        refuses(h["run"])
        assert json.loads(status.read_text())["stagedVersion"] is None and not actions
        (dest / "setjoind").write_bytes(b"2027.9.0")
        for bad in ("digest", "type", "order", "oversize", "duplicate", "expired", "missing"):
            host.update(bad=bad, required=True)
            refuses(h["run"])
            assert actions.pop() == "prepared" and not actions
            assert h["active_path"]() == active and h["show"]() != 0
        host.update(bad="wrong-schema", required=False)
        refuses(h["run"])
        assert actions == ["prepared", "daemon-reload", "continue", "daemon-reload"] and h["active_path"]() == active
        return h, host, actions, active, dest, external, status


def exercise(tmp):
    h, host, actions, active, dest, external, status = fixture(tmp)
    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(h["time"], "time", return_value=1798761600):
        host.update(bad="jwks")
        refuses(h["run"])
        assert actions[-2:] == ["restart setjoind.service", "daemon-reload"]
        assert h["receipt"]()["phase"] == "confirming"
        # A verified shutdown alone does not authorize a fresh start after a
        # failed health check, or a retry with changed socket generations.
        exit_path = h["ROOT"] / ".package-shutdown"
        original = exit_path.read_bytes()
        host.update(bad="", pid=0)
        refuses(h["run"])
        assert "start setjoind.service" not in actions
        host.update(pid=23)
        # A transient failed executable probe cannot authorize a second restart of B.
        probes = []
        def unreliable(pid, release):
            probes.append((pid, release))
            return len(probes) > 1 and release == dest
        with patch.dict(h, executable=unreliable):
            refuses(h["run"])
        assert probes[0] == (23, dest) and actions.count("restart setjoind.service") == 1
        with patch.dict(h, socket_ids=lambda units: {u: "replaced" for u in units}):
            refuses(h["run"])
        for malformed in (b"{}", b'{"state":1,"state":2}', b" " * 16385,
                          original.replace(b'"schema": 1', b'"schema": true'),
                          original.replace(b'"2027.9.0-', b'"2027.9.1-')):
            assert malformed != original
            exit_path.write_bytes(malformed)
            refuses(h["run"])
        exit_path.write_bytes(original)
        exit_path.chmod(0o644)
        refuses(h["run"])
        exit_path.chmod(0o600)
        duplicate = h["ROOT"] / "duplicate"
        duplicate.hardlink_to(exit_path)
        refuses(h["run"])
        duplicate.unlink()
        exit_path.rename(duplicate)
        exit_path.symlink_to(duplicate)
        refuses(h["run"])
        assert exit_path.is_symlink() and duplicate.read_bytes() == original
        exit_path.unlink()
        duplicate.rename(exit_path)
        assert "activated" not in actions and h["BLOCKED"].is_file()
        import fcntl
        lock_fd = os.open(h["STATE"] / ".activation-lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            host.update(bad="")
            refuses(h["run"])
        finally:
            os.close(lock_fd)
        host.update(bad="ack")
        refuses(h["run"])
        assert json.loads(exit_path.read_text())["state"] == "confirmed"
        host.update(bad="")
        assert h["run"]() == 0 and not h["PENDING"].exists()
        assert not exit_path.exists()
        assert [x for x in actions if x.startswith(("start", "stop", "restart"))] == ["restart setjoind.service"]
        assert h["active_path"]() == dest and (h["ROOT"] / "previous").resolve() == active
        assert h["POLICY"].read_text() == "AUTO_RESTART_ON_UPGRADE=false\n"
        assert json.loads(status.read_text())["stagedVersion"] is None
        assert all(p.read_text() == "keep" for p in h["CONFIG"].glob("*.env") if p != h["POLICY"])
        h["POLICY"].unlink()
        assert h["policy"]()
        for line in ("", "# comment\n", "AUTO_RESTART_ON_UPGRADE=true\n"):
            h["POLICY"].write_text(line)
            assert h["policy"]()
        for line in ("OTHER=true", "AUTO_RESTART_ON_UPGRADE=$(false)", "AUTO_RESTART_ON_UPGRADE=0",
                     "AUTO_RESTART_ON_UPGRADE=false\nAUTO_RESTART_ON_UPGRADE=true"):
            h["POLICY"].write_text(line)
            refuses(h["policy"])
        h["POLICY"].chmod(0)
        refuses(h["policy"])
        h["POLICY"].unlink()
        h["POLICY"].symlink_to("missing")
        refuses(h["policy"])


def exercise_installer_package(tmp):
    h, host, actions, active, _, external, status = fixture(tmp, stage_initial=False)
    assertions = TestCase()
    other = Path(h["INPUT"])
    incoming = tmp / "installer-input"
    active.rename(incoming)
    (h["ROOT"] / "current").unlink()
    h["CATALOG"] = str(tmp / "absent-catalog/unit-catalog.sh")

    name = "deploy/scripts/lib-activation.py"
    original = Path(sys.argv[2]).read_bytes()
    lib = incoming / name
    lib.parent.mkdir(parents=True)
    lib.write_bytes(original)
    lib.chmod(0o755)  # deploy/packages/inventory.py classifies this as a script.
    manifest = h["manifest"](incoming)
    manifest.pop("manifestSha256")
    manifest["files"].append(dict(path=name, size=len(original), mode="0755", sha256=sha(original)))
    (incoming / "release.json").write_text(json.dumps(manifest))
    release_sha = h["digest"](incoming / "release.json")
    staged = h["RELEASES"] / (manifest["version"] + "-" + release_sha)

    def verify_payload(cmd, **kwargs):
        path = cmd[4]
        expected = {record["path"]: (int(record["mode"], 8), record["size"], record["sha256"])
                    for record in h["manifest"](path)["files"]}
        actual = h["inventory"](path)
        for metadata in ("release.json", "release.json.sig"):
            actual.pop(metadata)
        if actual.keys() - expected.keys():
            raise ValueError("unlisted package files")
        if actual != expected:
            raise ValueError("invalid package file")
        return external(cmd, **kwargs)

    def run(operation, path):
        # Each package_locked invocation has a new activation module cache.
        with patch.dict(h, OP=operation, INPUT=str(path), _ACTIVATION_MOD=None):
            result = h["run"]()
            assert Path(h["_ACTIVATION_MOD"].source_catalog.__code__.co_filename).samefile(path / name)
            return result

    with patch.object(subprocess, "check_output", side_effect=verify_payload) as cli, \
         patch.object(h["time"], "time", return_value=1798761600):
        with patch("builtins.print") as emitted:
            assert run("bootstrap", incoming) == 0
        emitted.assert_called_once_with(staged)
        assert cli.call_count == 2  # Input and the staged copy both go through package verify.
        assert cli.call_args_list[0].args[0][4] == incoming
        assert cli.call_args_list[1].args[0][4].parent == h["RELEASES"]
        assert h["inventory"](incoming) == h["inventory"](staged)
        assert h["digest"](staged / "release.json") == release_sha
        staged_lib = staged / name
        assert staged_lib.read_bytes() == original and not staged_lib.samefile(lib)

        cli.reset_mock()
        assert run("verify-files", staged) == 0
        assert cli.call_args.args[0][4] == staged and cli.call_count == 1
        for package in (incoming, staged):
            assert not list(package.rglob("__pycache__")) and not list(package.rglob("*.pyc"))

        cli.reset_mock()
        with assertions.assertRaisesRegex(ValueError, "^invalid verified generation$"):
            run("verify-files", other)
        cli.assert_not_called()

        staged_manifest = staged / "release.json"
        release_bytes = staged_manifest.read_bytes()
        staged_manifest.write_bytes(release_bytes + b"\n")
        with assertions.assertRaisesRegex(ValueError, "^staged manifest changed$"):
            run("verify-files", staged)
        cli.assert_not_called()
        staged_manifest.write_bytes(release_bytes)

        saved = tmp / "saved-activation.py"
        staged_lib.rename(saved)
        with assertions.assertRaises(FileNotFoundError) as missing:
            run("verify-files", staged)
        assert Path(missing.exception.filename) == staged_lib
        cli.assert_not_called()
        saved.rename(staged_lib)

        staged_lib.write_bytes(original + b"\nraise AssertionError('changed library executed')\n")
        with assertions.assertRaisesRegex(ValueError, "^installer activation library changed$"):
            run("verify-files", staged)
        cli.assert_not_called()
        staged_lib.write_bytes(original)

        def wrong_package(cmd, **kwargs):
            verified = json.loads(verify_payload(cmd, **kwargs))
            verified["manifestSha256"] = h["digest"](other / "release.json")
            return json.dumps(verified).encode()

        cli.side_effect = wrong_package
        with assertions.assertRaisesRegex(ValueError, "^package identity or lifetime mismatch$"):
            run("verify-files", staged)
        assert cli.call_count == 1

        cli.reset_mock(side_effect=True)
        cli.side_effect = verify_payload
        (staged / "unlisted-file").write_bytes(b"not in the manifest")
        with assertions.assertRaisesRegex(ValueError, "^unlisted package files$"):
            run("verify-files", staged)
        assert cli.call_count == 1
        assert not h["PENDING"].exists() and not (h["ROOT"] / "current").exists()
        assert not status.exists() and host["pid"] == 12 and not actions


with tempfile.TemporaryDirectory(prefix="sj-778e-") as directory:
    tmp = Path(directory).resolve()
    source = source.replace("s.st_uid == 0", "s.st_uid == os.getuid()")
    code = compile(source, "package-postinstall.sh", "exec")
    exercise(tmp)
# Start with Python's normal bytecode behavior so an import regression cannot
# be hidden by the interpreter flags or a preceding test.
with tempfile.TemporaryDirectory(prefix="sj-771-bootstrap-") as directory, \
     patch.object(sys, "dont_write_bytecode", False):
    exercise_installer_package(Path(directory).resolve())

with tempfile.TemporaryDirectory(prefix="sj-778-stop-") as directory:
    h, host, actions, active, dest, external, status = fixture(Path(directory).resolve(), maintenance=True)
    h.update(OP="manual")
    host.update(bad="old-exit")
    # Release during the last 200 ms sleep is still on time. Replace only
    # the gate path and sleep primitive to exercise the exact shell body.
    hook = h["activation_lib"]().SERVICE_DROPIN.decode().split("'")[1]
    assert hook.count("/opt/setjoin/.package-shutdown-gate") == 2 and hook.count("/bin/sleep 0.2") == 1
    script = hook.replace("/opt/setjoin/.package-shutdown-gate", "gate").replace("/bin/sleep", "tick_sleep")
    fake = 'n=0; tick_sleep() { n=$((n + 1)); echo "$n"; if [ "$n" = "$at" ]; then rm gate; fi; }; '
    for at, returncode in (("20", 0), ("21", 1)):
        gate = Path(directory) / "gate"
        gate.touch()
        result = subprocess.run(["/bin/sh", "-c", fake + script], cwd=directory,
                                capture_output=True, env={"PATH": "/usr/bin:/bin", "at": at}, timeout=2)
        assert result.stdout.splitlines() == [str(i).encode() for i in range(1, 21)]
        assert result.returncode == returncode, ("last sleep", at, result.returncode)
    with patch.object(subprocess, "check_output", side_effect=external):
        refuses(h["run"])
        assert host["source_status"] == 1 and host["release"] == dest
        assert h["receipt"]()["phase"] == "confirming" and h["BLOCKED"].is_file()
        assert "activated" not in actions
        assert json.loads(status.read_text())["runningVersion"] == "2027.8.1"
        refuses(h["run"])
        assert actions.count("restart setjoind.service") == 1 and "activated" not in actions


def denied_shutdown(directory, bad, fields):
    h, host, actions, active, dest, external, status = fixture(directory, maintenance=True)
    h.update(OP="manual")
    host.update(bad=bad, stop_values=fields, now=1798761600)
    hook = h["UNITS"] / "setjoind.service.d/90-setjoin-shutdown.conf"
    monotonic = time.monotonic
    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(time, "monotonic", side_effect=lambda: monotonic() + host.get("offset", 0)), \
         patch.object(h["time"], "time", side_effect=lambda: host["now"]):
        refuses(h["run"])
        assert h["BLOCKED"].exists() and "activated" not in actions, bad
        assert not (h["ROOT"] / ".package-shutdown-gate").exists()
        if bad == "foreign-hook":
            assert hook.read_bytes() == h["activation_lib"]().SERVICE_DROPIN
            assert h["receipt"]()["phase"] == "applying"
            assert "continue" not in actions and h["active_path"]() == active
        else:
            assert not hook.exists() and host["release"] == dest
        host.update(bad="", stop_values={}, pid=0)
        refuses(h["run"])
        assert "activated" not in actions and "start setjoind.service" not in actions
        assert json.loads(status.read_text())["runningVersion"] == "2027.8.1"


for bad, values in [
    ("foreign-hook", {}), ("expire-restart", {}), ("command-failure", {}),
    ("show-timeout", {}), ("missing", {}), ("duplicate-stop", {}), ("slow-read", {}),
    ("signal", {"ExecMainCode": "2"}), ("timeout", {"Result": "timeout"}),
    ("wrong-pid", {"ExecMainPID": "41"}), ("stale-id", {"InvocationID": "f" * 32}),
    ("wrong-start", {"ExecMainStartTimestampMonotonic": "124"}),
    ("start-after-stop", {"ActiveExitTimestampMonotonic": "122"}),
    ("negative", {"ExecMainExitTimestampMonotonic": "199"}),
    ("late", {"ExecMainExitTimestampMonotonic": "30000201"}),
    ("invalid", {"ActiveExitTimestampMonotonic": "1.0"}),
    ("zero", {"ExecMainExitTimestampMonotonic": "0"}),
]:
    with tempfile.TemporaryDirectory(prefix="sj-778-denial-") as directory:
        denied_shutdown(Path(directory).resolve(), bad, values)


with tempfile.TemporaryDirectory(prefix="sj-778-storage-") as directory:
    h, host, actions, active, dest, external, status = fixture(Path(directory).resolve(), maintenance=True)
    h.update(OP="manual")
    original_atomic = h["atomic"]
    proof_path = h["ROOT"] / ".package-shutdown"
    def out_of_space(path, data, *args):
        if path == proof_path and json.loads(data)["state"] == "observed":
            raise OSError("no space for source result")
        original_atomic(path, data, *args)
    with patch.object(subprocess, "check_output", side_effect=external):
        with patch.dict(h, atomic=out_of_space):
            refuses(h["run"])
        assert not (h["ROOT"] / ".package-shutdown-gate").exists()
        assert not (h["UNITS"] / "setjoind.service.d/90-setjoin-shutdown.conf").exists()
        assert h["PENDING"].exists() and h["BLOCKED"].exists() and proof_path.exists()
        refuses(h["run"])
        assert "activated" not in actions and actions.count("restart setjoind.service") == 1
        h["PENDING"].unlink()
        refuses(h["run"])
        assert proof_path.exists() and json.loads(status.read_text())["runningVersion"] == "2027.8.1"


with tempfile.TemporaryDirectory(prefix="sj-778-stale-") as directory:
    # A failed cleanup after schemaReady must be reconciled under lock before registration.
    h, host, actions, active, dest, external, status = fixture(Path(directory).resolve(), maintenance=True)
    hook = h["UNITS"] / "setjoind.service.d/90-setjoin-shutdown.conf"
    h.update(OP="manual")
    host.update(bad="wrong-schema")
    with patch.object(subprocess, "check_output", side_effect=external):
        with patch.dict(h, unlink=lambda path: (_ for _ in ()).throw(OSError("interrupted unlink"))):
            refuses(h["run"])
        assert hook.exists() and h["receipt"]()["phase"] == "applying"
        # A staged receipt and an in-progress shutdown cannot coexist.
        valid = h["PENDING"].read_bytes()
        h["atomic"](h["PENDING"], {**h["receipt"](), "phase": "staged"})
        markers = [h["PENDING"], h["ROOT"] / ".package-shutdown", hook]
        before = [item.read_bytes() for item in markers]
        prior_actions = list(actions)
        refuses(h["run"])
        assert actions == prior_actions, "contradictory staged proof triggered a manager or owner operation"
        assert before == [item.read_bytes() for item in markers], "contradictory staged proof was rewritten"
        h["atomic"](h["PENDING"], valid)
        def registration(**kwargs):
            assert not hook.exists(), "stale hook still present during registration"
        h["registration"] = registration
        host.update(bad="", stop_values={"ActiveExitTimestampMonotonic": "123",
                                         "ExecMainExitTimestampMonotonic": "123"})
        assert h["run"]() == 0 and not hook.exists() and not h["PENDING"].exists()
        assert actions.count("restart setjoind.service") == 1 and actions.count("activated") == 1
with tempfile.TemporaryDirectory(prefix="sj-778e-") as directory:
    h, host, actions, active, dest, external, status = fixture(Path(directory).resolve(), maintenance=True)
    # Independent maintenance transition with the same registered listener set.
    actions.clear()
    host.update(bad="expire-draining", required=True, current=1, now=1798761600)
    h.update(OP="automatic", INPUT=str(h["PACKAGES"] / "2027.9.0-amd64"))
    h["POLICY"].unlink()
    actions.clear()
    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(h["time"], "time", side_effect=lambda: host["now"]):
        refuses(h["run"])
        assert "continue" not in actions and "stop setjoind.service" not in actions
        assert h["active_path"]() == active and not h["FENCE"].exists() and host["pid"] == 12
        assert h["receipt"]()["phase"] == "staged" and h["receipt"]()["recoverySetId"] is None
        host.update(bad="", now=1798761600)
        actions.clear()
        assert h["run"]() == 0
        assert actions == ["prepared", "daemon-reload", "stop setjoin-imap.socket",
                           "stop setjoin-federation.socket", "stop setjoind.socket", "stop setjoind.service",
                           "continue", "daemon-reload", *["start "+n for n in names],
                           "start setjoind.service", "activated"]
        assert not h["FENCE"].exists()
        actions.clear()
        assert h["run"]() == 0 and not actions


with tempfile.TemporaryDirectory(prefix="sj-771-maintenance-resume-") as directory:
    h, host, actions, active, dest, external, status = fixture(Path(directory).resolve(), maintenance=True)
    h.update(OP="manual")
    host.update(required=True, bad="ack")
    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(h["time"], "time", return_value=1798761600):
        refuses(h["run"])
        assert h["active_path"]() == dest and h["receipt"]()["phase"] == "confirming"
        assert h["receipt"]()["recoverySetId"] == proof and host["current"] == 2
        host.update(required=False, bad="")
        actions.clear()
        assert h["run"]() == 0
        assert actions == ["prepared", "continue", "activated"]
        assert not h["PENDING"].exists() and not h["FENCE"].exists()
        assert (h["ROOT"] / "previous").resolve() == active


for mutation, reason in (
    ("unsigned-v1", "unqualified unsigned package source"),
    ("unsigned-v2", "unqualified unsigned package source"),
    ("old-floor", "unsupported package schema catalog"),
    ("historical-candidate", "unsupported package schema catalog"),
    ("legacy-sources", "unsupported package schema catalog"),
    ("old-baseline", "active migration catalog differs"),
    ("changed-baseline", "changed active release"),
    ("candidate-baseline", "package baseline bytes changed"),
):
    with tempfile.TemporaryDirectory(prefix="sj-771-refusal-") as directory:
        h, host, actions, active, dest, external, status = fixture(Path(directory).resolve(), stage_initial=False)
        current = active
        baseline = "sql/dbschema/V001__baseline.sql"
        if mutation.startswith("unsigned"):
            for file in ("release.json", "release.json.sig"):
                (active / file).unlink()
            (active / "bootstrap.json").write_text(
                json.dumps({"format": "setjoin.bootstrap." + mutation[-2:], "schemaVersion": 1})
            )
        elif mutation == "candidate-baseline":
            (Path(h["INPUT"]) / baseline).write_bytes(b"changed")
        elif mutation == "changed-baseline":
            (active / baseline).write_bytes(b"changed")
        else:
            generation = Path(h["INPUT"]) if mutation == "historical-candidate" else active
            release = generation / "release.json"
            data = json.loads(release.read_text())
            if mutation in ("old-floor", "historical-candidate"):
                data.update(schemaFloor=335, schemaVersion=340)
            elif mutation == "legacy-sources":
                data["legacySources"] = [{"sourceReleaseId": "historical", "schemaVersion": 1, "treeSha256": "0"*64}]
            else:
                body = b"OLD V001"
                (active / baseline).write_bytes(body)
                record, = [f for f in data["files"] if f["path"] == baseline]
                record.update(size=len(body), sha256=sha(body))
            release.write_text(json.dumps(data))
            if generation == active:
                current = h["RELEASES"] / (data["version"] + "-" + h["digest"](release))
                active.rename(current)
                h["point"]("current", current)
        with patch.object(subprocess, "check_output") as outside:
            try:
                h["run"]()
            except ValueError as error:
                assert str(error) == reason, (mutation, error)
            else:
                raise AssertionError(f"accepted stale package source: {mutation}")
            outside.assert_not_called()
        assert h["active_path"]() == current and host["pid"] == 12
        assert not h["PENDING"].exists() and not dest.exists() and not status.exists() and not actions

print("Signed package staging, policy, V001 to V002, bounded handoff, interruptions and rejections passed")
PY
