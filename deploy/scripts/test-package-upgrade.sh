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


def fixture(tmp, maintenance=False):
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
    h.update(OLD_BIN=tmp / "predecessor", OLD_UNIT=units / "setjoin-updater.service",
             OLD_RECOVERY=tmp / "recovery", OLD_CONFIG=tmp / "predecessor-etc", JOURNAL=tmp / "journal")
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
        raw = dict(version=version, schemaVersion=schema, arch=arch, sourceCommit="1"*40,
                   webmailBuildId="web", publishedAt="2026-01-01T00:00:00Z",
                   expiresAt="2099-01-01T00:00:00Z", minimumFreeBytes=0, files=[])
        for name in ["mailctl", "setjoind", "webmail/index.html"]:
            file = path / name
            file.parent.mkdir(exist_ok=True)
            file.write_bytes(version.encode())
            file.chmod(0o755)
            raw["files"].append(dict(path=name, size=len(version), mode="0755", sha256=sha(version.encode())))
        (path / "release.json").write_text(json.dumps(raw))
        return path

    old = package("2027.8.1", 336)
    active = h["RELEASES"] / ("2027.8.1-" + h["digest"](old / "release.json"))
    old.rename(active)
    h["point"]("current", active)
    candidate = package("2027.9.0", 337)
    h["INPUT"] = str(candidate)
    digest = h["digest"](candidate / "release.json")
    dest = h["RELEASES"] / ("2027.9.0-" + digest)
    actions = []
    host = dict(pid=12, release=active, required=False, bad="", current=336)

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
            assert host["current"] == 337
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
        plan = dict(event="prepared", manifestSha256=digest, current=host["current"], expected=337,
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
            line = b'{"current":336,' + line[1:]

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
                        h["receipt"]()["phase"] == "confirming" and host["current"] == 337
                    )
                    assert h["receipt"]()["phase"] == "applying" or host["current"] == 337
                    host["current"] = 337
                    ready = dict(event="schemaReady", manifestSha256=digest, expected=337)
                    if bad == "wrong-schema":
                        ready.update(expected=338)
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


def adoption(h, actions):
    cfg = h["OLD_CONFIG"]
    cfg.mkdir()
    h["JOURNAL"].mkdir()
    evidence = h["JOURNAL"] / "rust-events.jsonl"
    keys = [cfg / "recovery-hmac-key", h["CONFIG"] / "backup-signing-key",
            h["CONFIG"] / "client-update-key"]
    for path in [*keys, h["OLD_UNIT"], h["OLD_BIN"], h["OLD_RECOVERY"], cfg / "updater-dsn", evidence]:
        path.write_text("preserve")
    policy = cfg / "execution.json"
    policy.write_text('{"version":1,"enabled":true}')
    with patch.object(subprocess, "run") as checker:
        refuses(h["reconcile_legacy"])
        checker.assert_not_called()
        policy.write_text('{"version":1,"enabled":false}')
        checker.side_effect = subprocess.CalledProcessError(1, "check-swap")
        refuses(h["reconcile_legacy"])
        assert not actions and evidence.exists()
        checker.side_effect = None
        checker.reset_mock()
        h["reconcile_legacy"]()
        assert checker.call_count == 2 and checker.call_args.args[0] == [h["OLD_BIN"], "check-swap"]
        assert actions == ["disable --now setjoin-updater.service"]
        assert h["OLD_UNIT"].exists() and h["OLD_BIN"].exists()
        h["retire_legacy"]()
        assert all(k.read_text() == "preserve" for k in keys)
        assert (h["ROOT"] / ".legacy-evidence" / evidence.name).read_text() == "preserve"
        assert not any(p.exists() for p in (h["OLD_UNIT"], h["OLD_BIN"], h["OLD_RECOVERY"],
                                             cfg / "updater-dsn", evidence))
        actions.clear()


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
                          original.replace(b'"schema": 336', b'"schema": true'),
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


with tempfile.TemporaryDirectory(prefix="sj-778e-") as directory:
    tmp = Path(directory).resolve()
    source = source.replace("s.st_uid == 0", "s.st_uid == os.getuid()")
    code = compile(source, "package-postinstall.sh", "exec")
    exercise(tmp)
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
    adoption(h, actions)
    host.update(bad="expire-draining", required=True, current=336, now=1798761600)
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


def bootstrap_adoption(tmp):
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
    h.update(OLD_BIN=tmp / "predecessor", OLD_UNIT=units / "setjoin-updater.service",
             OLD_RECOVERY=tmp / "recovery", OLD_CONFIG=tmp / "predecessor-etc", JOURNAL=tmp / "journal")
    h.update(POLICY=config / "upgrade.env", PENDING=root / ".package-pending",
             BLOCKED=root / ".package-blocked", FENCE=root / ".package-maintenance",
             RELEASES=root / "releases")
    h["RELEASES"].mkdir()
    h["ancestry"] = lambda path: path.relative_to(tmp)
    for name in ("setjoind", "setjoind-auth", "federation", "storage", "smtp", "tls"):
        (config / (name + ".env")).write_text("keep")
    for unit in names:
        (units / unit).write_text("ListenStream=127.0.0.1:8090\n")
    service_text = "[Unit]\nConditionPathExists=/opt/setjoin/current/setjoind\n[Service]\nEnvironment=SETJOIND_SOCKET_HTTP=127.0.0.1:8090\n"
    (units / h["SERVICE"]).write_text(service_text)
    h["registration"] = lambda **kwargs: None
    h["prepare_state"] = lambda: None
    arch = "amd64"
    h["ARCH"] = {os.uname().machine: arch}

    boot = h["RELEASES"] / "bootstrap-deadbeef"
    boot.mkdir()
    for rel, body in (("mailctl", b"boot"), ("setjoind", b"boot"), ("webmail/index.html", b"boot"),
                      ("bootstrap.json", b'{"format":"setjoin.bootstrap.v1","schemaVersion":336}\n')):
        p = boot / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
        p.chmod(0o755 if rel in ("mailctl", "setjoind") else 0o644)
    h["point"]("current", boot)
    boot_tree = h["tree_hash"](h["inventory"](boot))

    def make_pkg(version, schema, legacy_sources=()):
        path = h["PACKAGES"] / (version + "-" + arch)
        path.mkdir()
        raw = dict(version=version, schemaVersion=schema, arch=arch, sourceCommit="1"*40,
                   webmailBuildId="web", publishedAt="2026-01-01T00:00:00Z",
                   expiresAt="2099-01-01T00:00:00Z", minimumFreeBytes=0, files=[],
                   legacySources=list(legacy_sources))
        for name in ["mailctl", "setjoind", "webmail/index.html"]:
            file = path / name
            file.parent.mkdir(exist_ok=True)
            file.write_bytes(version.encode())
            file.chmod(0o755)
            raw["files"].append(dict(path=name, size=len(version), mode="0755", sha256=sha(version.encode())))
        (path / "release.json").write_text(json.dumps(raw))
        return path, h["digest"](path / "release.json")

    r1_pkg, r1_sha = make_pkg("2027.8.1", 336, [{"sourceReleaseId": "2027.8.0-bootstrap",
                                                  "schemaVersion": 336, "treeSha256": boot_tree}])
    r1_dest = h["RELEASES"] / ("2027.8.1-" + r1_sha)
    r2_pkg, r2_sha = make_pkg("2027.8.2", 336)
    r2_dest = h["RELEASES"] / ("2027.8.2-" + r2_sha)

    actions = []
    host = dict(pid=12, release=boot, current=336, expected=336, required=True, bad="",
                digest=r1_sha, dest=r1_dest, next_pid=12)

    def ctl(*args, **kwargs):
        cmd, name = args[0], args[-1]
        if cmd == "is-enabled":
            return "enabled"
        actions.append(" ".join(args))
        if cmd == "stop":
            assert h["FENCE"].exists() and h["receipt"]()["phase"] == "draining"
            if name == h["SERVICE"]:
                host["pid"] = 0
        if cmd in ("restart", "start") and name == h["SERVICE"]:
            assert h["active_path"]() == host["dest"] and not h["FENCE"].exists()
            host["next_pid"] += 1
            host.update(pid=host["next_pid"], release=host["dest"])
        return ""

    def external(cmd, **kwargs):
        if str(cmd[0]) == "curl":
            assert host["pid"] == host["next_pid"]
            if cmd[-1].endswith("jwks.json"):
                return b'{"keys":[{}]}'
            return b"200" if cmd[-1].endswith("/ready") else b"ok"
        path = cmd[4]
        data = h["manifest"](path)
        for record in data.pop("files"):
            assert h["digest"](path / record["path"]) == record["sha256"]
        data["advisory"] = dict(channel="community", latestVersion=data["version"],
                                publishedAt=data["publishedAt"], expiresAt=data["expiresAt"])
        return json.dumps(data).encode()

    @contextlib.contextmanager
    def owner(path):
        assert path == host["dest"]
        actions.append("prepared")
        plan = dict(event="prepared", manifestSha256=host["digest"], current=host["current"],
                    expected=host["expected"], requiresRecoveryPoint=host["required"],
                    recoverySetId=proof if host["required"] else None,
                    expiresAt="2027-01-01T01:00:00Z" if host["required"] else None)
        if host["bad"] == "missing":
            plan.update(recoverySetId=None)

        class Peer:
            def poll(self):
                return None
            def wait(self, timeout):
                return 1
            def flush(self):
                pass
            def write(self, raw):
                event = json.loads(raw)["event"]
                assert json.loads(raw) == {"event": event, "manifestSha256": host["digest"]}
                actions.append(event)
                if event == "continue":
                    assert bool(host["pid"]) != host["required"] or host["release"] == host["dest"]
                    ready = dict(event="schemaReady", manifestSha256=host["digest"], expected=host["expected"])
                    self.line = json.dumps(ready).encode() + b"\n"
                else:
                    assert event == "activated" and host["pid"] == host["next_pid"]

        peer = Peer()
        peer.line = json.dumps(plan).encode() + b"\n"
        peer.stdin = peer.stdout = peer
        peer.fileno = lambda: 42
        with patch.object(h["activation_lib"]().select, "select", return_value=([peer], [], [])), \
             patch.object(os, "read", side_effect=lambda fd, n: peer.line[:n]):
            yield peer

    h.update(ctl=manager(h, host, ctl), owner=owner, running=lambda: host["pid"],
             executable=lambda pid, path: pid and host["release"] == path,
             prop=lambda unit, key: {"SubState": "listening", "InvocationID": unit,
                                     "ActiveState": "inactive", "Result": "success"}[key])
    h["pin_legacy"] = lambda *_args, **_kwargs: (_ for _ in ()).throw(
        AssertionError("pin_legacy must not run for V336 bootstrap"))
    h["POLICY"].write_text("AUTO_RESTART_ON_UPGRADE=false\n")

    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(h["time"], "time", return_value=1798761600):
        # Stage unsigned V336 bootstrap -> R1 (2027.8.1, schema 336).
        h.update(OP="automatic", INPUT=str(r1_pkg))
        assert h["run"]() == 0 and not actions
        assert h["receipt"]()["fromReleaseId"] == "2027.8.0-bootstrap"
        assert h["receipt"]()["fromSchema"] == 336 and h["receipt"]()["phase"] == "staged"

        # Missing proof refuses safely without fencing or switching current.
        h.update(OP="manual")
        host.update(bad="missing")
        refuses(h["run"])
        assert h["active_path"]() == boot and not h["FENCE"].exists()
        assert h["receipt"]()["phase"] == "staged" and h["receipt"]()["recoverySetId"] is None

        # Valid proof executes V336 -> V336 maintenance adoption without pin_legacy.
        host.update(bad="")
        actions.clear()
        assert h["run"]() == 0
        assert not h["PENDING"].exists() and not h["FENCE"].exists()
        assert h["active_path"]() == r1_dest and (h["ROOT"] / "previous").resolve() == boot
        assert (units / h["SERVICE"]).read_text() == service_text
        assert "continue" in actions and "activated" in actions

        # Interrupted resume after adoption commit at 'activating' (fenced, active == R1).
        h["atomic"](h["PENDING"], dict(
            format=h["FORMAT"], phase="activating", fromReleaseId="2027.8.0-bootstrap",
            fromSchema=336, toReleaseId="2027.8.1", manifestSha256=r1_sha, recoverySetId=proof))
        h["atomic"](h["FENCE"], {"manifestSha256": r1_sha, "listeners": names})
        host.update(pid=0, release=r1_dest, required=False, bad="")
        actions.clear()
        assert h["run"]() == 0
        assert not h["PENDING"].exists() and not h["FENCE"].exists()
        assert "start setjoind.service" in actions and "activated" in actions

        # Interrupted resume at 'confirming' (already restarted onto R1).
        h["atomic"](h["PENDING"], dict(
            format=h["FORMAT"], phase="confirming", fromReleaseId="2027.8.0-bootstrap",
            fromSchema=336, toReleaseId="2027.8.1", manifestSha256=r1_sha, recoverySetId=proof))
        actions.clear()
        assert h["run"]() == 0 and not h["PENDING"].exists()
        assert not any(x.startswith(("start", "stop", "restart")) for x in actions)

        # Subsequent signed same-schema upgrade R1 -> R2 (336 -> 336, additive restart).
        h["POLICY"].unlink()
        h.update(OP="automatic", INPUT=str(r2_pkg))
        host.update(digest=r2_sha, dest=r2_dest, required=False, bad="")
        actions.clear()
        assert h["run"]() == 0 and not h["PENDING"].exists()
        assert h["active_path"]() == r2_dest and (h["ROOT"] / "previous").resolve() == r1_dest
        assert [x for x in actions if x.startswith(("start", "stop", "restart"))] == ["restart setjoind.service"]


def render_legacy_units(h):
    # #778, V335 at 08f4cd366a9f732bf61ed997407ceebe7fbbcd20. The old renderer
    # already appended a second [Service] for TLS and optional Unit/Install blocks.
    # Only the per-listener Service blocks with modern pins were absent.
    deploy = Path(sys.argv[1]).resolve().parents[1]
    root, units, config = h["ROOT"], h["UNITS"], h["CONFIG"]
    workers = "federation-residue-reap,cert-monitor,http-tls,http-h2c"
    (config / "config.env").write_text(
        f"RUST_WORKERS_ON={workers}\nTLS_CERT=/fixture/leaf\nTLS_KEY=/fixture/key\n"
        "TLS_AUTOCERT_CACHE_DIR=/var/cache/mailserver/autocert\n"
    )
    (config / "setjoind.env").write_text(f'# existing\nRUST_WORKERS_ON="{workers}"\n')
    result = subprocess.run(["bash", "-euo", "pipefail", "-c", r'''
        source "$1/scripts/lib-livekit.sh"
        source "$1/generated/unit-catalog.sh"
        INSTALL_DIR=$2 CONFIG_ENV=$3/config.env SETJOIND_ENV=$3/setjoind.env
        SETJOIND_AUTH_ENV=$3/setjoind-auth.env
        GATEWAY_LISTEN=127.0.0.1:8090 GATEWAY_HTTPS_LISTEN=127.0.0.1:18443
        IMAP_ADDR=127.0.0.1:1143 IMAP_TLS_ADDR=127.0.0.1:1993
        SMTP_INBOUND_ADDR=127.0.0.1:1025 SMTP_INBOUND_TLS_ADDR=127.0.0.1:1465
        SMTP_SUBMISSION_ADDR=127.0.0.1:1587
        FEDERATION_ENABLED=true FEDERATION_LISTEN_ADDR=127.0.0.1:17443
        render_setjoind_unit "$1/setjoind.service.template" "$4/setjoind.service"
        printf '%s\n' "${SETJOIN_SOCKETS[@]}"
    ''', "render", deploy, root, config, units], env=h["ENV"], check=True,
        text=True, stdout=subprocess.PIPE)
    h["SOCKETS"] = result.stdout.splitlines()
    assert len(h["SOCKETS"]) == 8 and set(h["SOCKETS"]) == {p.name for p in units.glob("*.socket")}
    shutil.copyfile(deploy / "generated/unit-catalog.sh", h["CATALOG"])
    service = units / h["SERVICE"]
    h["registration"]()
    raw = service.read_bytes()
    pins = []
    for name, port in zip(("http", "https", "imap", "imaps", "smtp", "smtps", "submission", "federation"),
                          (8090, 18443, 1143, 1993, 1025, 1465, 1587, 17443)):
        pin = f"Environment=SETJOIND_SOCKET_{name.upper()}=127.0.0.1:{port}\n".encode()
        block = b"\n[Service]\n" + pin
        assert raw.count(block) == 1
        raw = raw.replace(block, b"")
        pins.append(pin)
    assert raw.count(b"[Service]\n") == 2 and b"SETJOIND_SOCKET_" not in raw
    assert b"[Service]\nReadWritePaths=-/var/cache/mailserver/autocert\n" in raw
    service.write_bytes(raw)
    service.chmod(0o640)
    h["registration"](legacy=True)
    return raw, b"".join(pins), workers


def pre_v336_legacy_control(tmp, rendered=False, interrupted=False):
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
    h.update(OLD_BIN=tmp / "predecessor", OLD_UNIT=units / "setjoin-updater.service",
             OLD_RECOVERY=tmp / "recovery", OLD_CONFIG=tmp / "predecessor-etc", JOURNAL=tmp / "journal")
    h.update(POLICY=config / "upgrade.env", PENDING=root / ".package-pending",
             BLOCKED=root / ".package-blocked", FENCE=root / ".package-maintenance",
             RELEASES=root / "releases")
    h["RELEASES"].mkdir()
    h["ancestry"] = lambda path: path.relative_to(tmp)
    (config / "setjoind.env").write_text('# existing\nRUST_WORKERS_ON="federation-residue-reap"\n')
    (config / "setjoind.env").chmod(0o644)
    for name in ("setjoind-auth", "federation", "storage", "smtp", "tls"):
        (config / (name + ".env")).write_text("KEEP_ME=1\n")
    h["prepare_state"] = lambda: None
    arch = "amd64"
    h["ARCH"] = {os.uname().machine: arch}

    legacy_active = h["RELEASES"] / "legacy-335"
    legacy_active.mkdir()
    web = Path("webmail")
    metadata = ((web / "static-representations.v1.json", b'{"schemaVersion":1,"buildId":"web","assets":[]}'),
                (web / "_app" / "version.json", b'{"version":"web"}'))
    for rel, body in (("mailctl", b"leg"), ("setjoind", b"leg"), (web / "index.html", b"leg"), *metadata):
        p = legacy_active / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
        p.chmod(0o755 if rel in ("mailctl", "setjoind") else 0o644)
    h["point"]("current", legacy_active)
    leg_tree = h["tree_hash"](h["inventory"](legacy_active))
    service = units / h["SERVICE"]
    env = config / "setjoind.env"
    if rendered:
        original, pins, workers = render_legacy_units(h)
        if interrupted:
            # A comment is not an assignment. The final directive has no line ending.
            original = (b"; SETJOIND_SOCKET_HTTP is not set\n" + original.rstrip(b"\n")).replace(b"\n", b"\r\n")
            service.write_bytes(original)
            env.write_bytes(env.read_bytes().rstrip(b"\n").replace(b"\n", b"\r\n"))
            env.chmod(0o640)
        newline = b"\r\n" if interrupted else b"\n"
        expected_service = original + (b"" if original.endswith(b"\n") else newline)
        expected_service += newline + (b"[Service]\n" + pins).replace(b"\n", newline)
    else:
        workers = "federation-residue-reap"
        for unit, fd, address in zip(names, ("http", "imap", "federation"), ("127.0.0.1:8090", "143", "[::1]:17443")):
            (units / unit).write_text(f"[Socket]\nFileDescriptorName={fd}\nListenStream={address}\n")
        service.write_text("[Unit]\nConditionPathExists=/opt/setjoin/current/setjoind\n[Service]\nExecStart=/opt/setjoin/current/setjoind\n")
        h["registration"] = lambda **kwargs: None

    pkg = h["PACKAGES"] / f"2027.8.1-{arch}"
    pkg.mkdir()
    pkg_files = []
    for rel, body in (("mailctl", b"2027.8.1"), ("setjoind", b"2027.8.1"), (web / "index.html", b"new"), *metadata):
        p = pkg / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
        mode = 0o755 if rel in ("mailctl", "setjoind") else 0o644
        p.chmod(mode)
        pkg_files.append({"path": p.relative_to(pkg).as_posix(), "size": len(body),
                          "mode": f"{mode:04o}", "sha256": sha(body)})
    manifest_doc = dict(format="setjoin.release.v1", version="2027.8.1", arch=arch, channel="community",
                        sourceCommit="1" * 40, webmailBuildId="web",
                        publishedAt="2026-01-01T00:00:00Z", expiresAt="2099-01-01T00:00:00Z",
                        minimumFreeBytes=0, schemaFloor=335, schemaVersion=340 if rendered else 336,
                        treeSha256=sha(b"r1"), files=pkg_files, migrations={},
                        legacySources=[{"sourceReleaseId": "2027.7.0-legacy", "schemaVersion": 335, "treeSha256": leg_tree}],
                        advisory={"channel": "community", "latestVersion": "2027.8.1",
                                  "publishedAt": "2026-01-01T00:00:00Z", "expiresAt": "2099-01-01T00:00:00Z"})
    raw = json.dumps(manifest_doc).encode()
    (pkg / "release.json").write_bytes(raw)
    manifest_doc["manifestSha256"] = sha(raw)
    dest = h["RELEASES"] / ("2027.8.1-" + manifest_doc["manifestSha256"])

    actions = []
    host = dict(pid=12, release=legacy_active, required=True, bad="", current=335, expected=manifest_doc["schemaVersion"],
                now=1798761600, digest=manifest_doc["manifestSha256"], dest=dest)

    def external(cmd, **kwargs):
        if Path(cmd[0]).name == "mailctl" and cmd[1:3] == ["package", "inspect-source"]:
            return json.dumps({"sourceReleaseId": "2027.7.0-legacy", "schemaVersion": 335,
                               "treeSha256": leg_tree, "legacy": True}).encode()
        if Path(cmd[0]).name == "mailctl" and cmd[1:3] == ["package", "verify"]:
            return json.dumps(manifest_doc).encode()
        if cmd[0] == "curl":
            assert host["pid"] == 22 and host["release"] == dest
            if host["bad"] == "health":
                return b"not ready"
            if "/_gateway/healthz" in cmd[-1]:
                return b"ok"
            if "/ready" in cmd[-1]:
                return b"200"
            return b'{"keys":["k1"]}'
        if cmd[:2] == ["systemctl", "show"]:
            return f"MainPID={host['pid']}\nActiveState=inactive\nResult=success\n".encode()
        raise AssertionError(cmd)

    @contextlib.contextmanager
    def owner(_dest):
        actions.append("owner")
        host["stdin"] = b""
        class Child:
            def __init__(self):
                r, w = os.pipe()
                self.stdout = os.fdopen(r, "rb", 0)
                self._w = w
                self.waited = False
                os.write(w, json.dumps({
                    "event": "prepared", "manifestSha256": host["digest"],
                    "current": host["current"], "expected": host["expected"],
                    "requiresRecoveryPoint": host["required"],
                    "recoverySetId": proof if host["required"] else None,
                    "expiresAt": "2027-01-01T01:00:00Z" if host["required"] else None,
                }).encode() + b"\n")
            @property
            def stdin(self):
                class In:
                    def write(_, b):
                        host["stdin"] += b
                        actions.append(json.loads(b)["event"])
                        if b'"continue"' in b:
                            if host["required"]:
                                assert host["pid"] == 0 and h["FENCE"].is_file()
                            host.update(current=host["expected"], required=False)
                            if host["bad"] == "changed":
                                env.write_bytes(env.read_bytes() + b"\n# changed during migration\n")
                            os.write(self._w, json.dumps({
                                "event": "schemaReady", "manifestSha256": host["digest"],
                                "expected": host["expected"]
                            }).encode() + b"\n")
                    def flush(_): pass
                    def close(_): os.close(self._w)
                return In()
            def poll(_): return None
            def wait(_, timeout=0): return 0
            def kill(_): pass
        child = Child()
        try:
            yield child
        finally:
            child.stdout.close()
            child.stdin.close()

    def ctl(*args, timeout=0):
        if args[0] == "is-enabled":
            return "enabled"
        actions.append(" ".join(args))
        if args[0] == "daemon-reload" and h["active_path"]() == dest:
            if host["bad"] == "reload":
                raise subprocess.CalledProcessError(1, "daemon-reload")
            assert not rendered or service.read_bytes() == expected_service
            host["reloaded"] = True
        if args[0] == "stop" and args[1] == h["SERVICE"]:
            host["pid"] = 0
        elif args[0] in ("start", "restart"):
            assert host["reloaded"] and h["active_path"]() == dest
            if args[1] == h["SERVICE"]:
                assert not h["FENCE"].exists()
                host.update(pid=22, release=dest)
        return ""

    h.update(ctl=ctl, owner=owner, running=lambda: host["pid"],
             executable=lambda pid, path: pid and host["release"] == path,
             prop=lambda unit, key: {"SubState": "listening", "InvocationID": unit,
                                     "ActiveState": "inactive", "Result": "success"}[key],
             OP="automatic", INPUT=str(pkg))
    with patch.object(subprocess, "check_output", side_effect=external), \
         patch.object(h["time"], "time", return_value=1798761600):
        if interrupted:
            initial_env = env.read_bytes()
            h["POLICY"].write_text("AUTO_RESTART_ON_UPGRADE=false\n")
            assert h["run"]() == 0 and not actions and h["receipt"]()["phase"] == "staged"
            assert env.read_bytes() == initial_env and service.read_bytes() == original
            h["OP"] = "manual"
            http = units / "setjoind.socket"
            optional = units / "setjoin-imap.socket"
            pinned = expected_service + b"\r\n[Unit]\r\n"
            prefix = initial_env + b"\r\n"
            for path, bad in (
                (service, original.replace(b"[Service]", b"[Unit]")),
                (service, original + b"\n[Service"),
                (service, original + b"\n[Service]\nEnvironment=SETJOIND_SOCKET_HTTP=127.0.0.1:8090"),
                (service, expected_service + b"Environment=SETJOIND_SOCKET_IMAP=143"),
                (service, pinned + b"Environment=SETJOIND_SOCKET_IMAP=143"),
                (service, expected_service.replace(b"127.0.0.1:18443", b"127.0.0.1:18444")),
                (service, original + b"\n[Service]\nEnvironmentFile=/etc/setjoin/config.env"),
                (service, original + b"\n#" + b"x" * (16382 - len(original))),
                (http, http.read_bytes() + b"\n[Socket]\nFileDescriptorName=http\n"),
                (optional, optional.read_bytes().replace(b"127.0.0.1:1143", b"127.0.0.1:65536")),
                (env, prefix + b"RUST_WORKERS_ON=setup-control\n"),
                (env, prefix + b" RUST_WORKERS_ON=setup-control\n"),
                (env, prefix + b"SETJOIN_CONTROL_SOCKET=/a\nSETJOIN_CONTROL_SOCKET=/b\n"),
                (env, b'RUST_WORKERS_ON="http-tls,\nsetup-control"\n'),
                (env, b'RUST_WORKERS_ON=setup-control,setup-control\n'),
                (env, b'OTHER="unterminated\n' + prefix),
                (env, prefix + b"SETJOIN_CONTROL_SOCKET=/run/control\\\n.sock\n"),
                (env, prefix + b"SETJOIN_CONTROL_SOCKET=../bad\n"),
                (env, prefix + b"SETJOIN_CONTROL_SOCKET=/run/../bad\n"),
                (env, prefix + b"SETJOIN_CONTROL_SOCKET=/" + b"a" * 107),
                (env, prefix + b"#" + b"x" * (65535 - len(prefix))),
            ):
                before = path.read_bytes()
                path.write_bytes(bad)
                refuses(h["run"])
                assert not actions and host["pid"] == 12 and not h["FENCE"].exists()
                assert h["receipt"]()["phase"] == "staged" and path.read_bytes() == bad
                path.write_bytes(before)

            # Recheck before either publication even if the changed file is valid.
            host["bad"] = "changed"
            refuses(h["run"])
            assert actions[-1] == "continue" and h["receipt"]()["phase"] == "activating"
            assert service.read_bytes() == original and env.read_bytes().endswith(b"# changed during migration\n")
            env.write_bytes(initial_env)
            host["bad"] = ""

            # Recover the original V340 incident checkpoint, then interrupt between
            # the two atomic writes. No SQL replay or premature listener start.
            replace = os.replace
            def fail_write(src, dst):
                if dst == failed:
                    assert h["receipt"]()["phase"] == "activating" and host["current"] == 340
                    raise OSError(28, "fixture out of space")
                replace(src, dst)

            for failed in (service, env):
                actions.clear()
                with patch.object(os, "replace", side_effect=fail_write):
                    refuses(h["run"])
                assert h["receipt"]()["phase"] == "activating" and h["FENCE"].is_file()
                assert h["BLOCKED"].is_file() and h["active_path"]() == legacy_active and host["pid"] == 0
                assert actions == ["owner", "continue"]
                assert service.read_bytes() == (original if failed == service else expected_service)
                assert env.read_bytes() == initial_env

            # Already pinned source, then switched but still fenced after a failed reload.
            service_inode = service.stat().st_ino
            actions.clear()
            host["bad"] = "reload"
            refuses(h["run"])
            assert actions == ["owner", "continue", "daemon-reload"]
            assert h["receipt"]()["phase"] == "activating" and h["active_path"]() == dest
            assert h["FENCE"].is_file() and host["pid"] == 0
            assert service.stat().st_ino == service_inode and "setup-control" in env.read_text()
            env_inode = env.stat().st_ino
            # A switched target cannot use legacy registration to recover missing
            # pins, even when its receipt identifies an authentic V335 source.
            actions.clear()
            for malformed in (original, pinned + b"Environment=SETJOIND_SOCKET_IMAP=143"):
                service.write_bytes(malformed)
                refuses(h["run"])
                assert not actions and h["FENCE"].is_file() and service.read_bytes() == malformed
            service.write_bytes(expected_service)
            host["bad"] = "health"
            actions.clear()
            refuses(h["run"])
            assert actions == ["owner", "continue", "daemon-reload",
                               *["start " + n for n in h["SOCKETS"]], "start setjoind.service"]
            assert h["receipt"]()["phase"] == "confirming" and host["pid"] == 22
            assert not h["FENCE"].exists() and h["BLOCKED"].is_file()
            host["bad"] = ""
            actions.clear()
        assert h["run"]() == 0
        assert "activated" in actions and not h["PENDING"].exists() and not h["BLOCKED"].exists()
        assert h["active_path"]() == dest and (root / "previous").resolve() == legacy_active
        if interrupted:
            assert actions == ["owner", "continue", "activated"]
            h["OP"] = "automatic"
            actions.clear()
            assert h["run"]() == 0 and not actions
            assert service.stat().st_ino == service_inode and env.stat().st_ino == env_inode
    if rendered:
        assert service.read_bytes() == expected_service
        assert service.stat().st_mode & 0o777 == 0o640
        h["registration"]()
    env_text = env.read_text()
    assert f'RUST_WORKERS_ON="{workers},setup-control"' in env_text, env_text
    assert 'SETJOIN_CONTROL_SOCKET="/run/setjoin/control.sock"' in env_text, env_text
    assert env_text.count("setup-control") == env_text.count("SETJOIN_CONTROL_SOCKET=") == 1
    assert env.stat().st_mode & 0o777 == (0o640 if interrupted else 0o644)
    if interrupted:
        assert env.read_bytes() == (initial_env[:-1] + b',setup-control"\r\n'
                                    b'SETJOIN_CONTROL_SOCKET="/run/setjoin/control.sock"\r\n')
    assert h["enable_legacy_control"](env.read_bytes()) == env.read_bytes()
    assert (config / "setjoind.env").read_text() == env_text
    for other in ("setjoind-auth", "federation", "storage", "smtp", "tls"):
        assert (config / (other + ".env")).read_text() == "KEEP_ME=1\n"

    # P1-02: Refreshing setjoind.env from legacy config.env must preserve setup-control and socket.
    legacy_cfg = tmp / "refresh-config.env"
    legacy_cfg.write_text("GATEWAY_LISTEN=127.0.0.1:8090\nRUST_WORKERS_ON=federation-residue-reap\n")
    refreshed_env = tmp / "refreshed-setjoind.env"
    repo_scripts = Path(sys.argv[1]).resolve().parent
    refresh_script = (
        f"set -euo pipefail\n"
        f"source {json.dumps(str(repo_scripts / 'lib-livekit.sh'))}\n"
        f"eval \"$(sed -n '/^preserve_legacy_control_projection()/,/^}}/p' {json.dumps(str(repo_scripts / 'upgrade.sh'))})\"\n"
        f"CONFIG_ENV={json.dumps(str(legacy_cfg))}\n"
        f"GATEWAY_LISTEN=127.0.0.1:8090\n"
        f"GATEWAY_TRUSTED_PROXIES=127.0.0.1\n"
        f"render_setjoind_env {json.dumps(str(refreshed_env))}\n"
        f"preserve_legacy_control_projection \"$CONFIG_ENV\" {json.dumps(str(config / 'setjoind.env'))} {json.dumps(str(refreshed_env))}\n"
    )
    subprocess.run(["bash", "-c", refresh_script], check=True)
    refreshed_text = refreshed_env.read_text()
    assert "setup-control" in refreshed_text and "federation-residue-reap" in refreshed_text, refreshed_text
    assert 'SETJOIN_CONTROL_SOCKET="/run/setjoin/control.sock"' in refreshed_text, refreshed_text
    assert "setup-control" not in legacy_cfg.read_text()

    custom = b"RUST_WORKERS_ON='http-tls,cert-monitor'\nSETJOIN_CONTROL_SOCKET=/run/custom/control.sock"
    assert h["enable_legacy_control"](custom) == custom.replace(b"cert-monitor'", b"cert-monitor,setup-control'")
    assert h["enable_legacy_control"](b'SETJOIN_CONTROL_SOCKET=""') == (
        b'SETJOIN_CONTROL_SOCKET="/run/setjoin/control.sock"\nRUST_WORKERS_ON="setup-control"\n'
    )


with tempfile.TemporaryDirectory(prefix="sj-778e-") as directory:
    source = source.replace("s.st_uid == 0", "s.st_uid == os.getuid()")
    code = compile(source, "package-postinstall.sh", "exec")
    bootstrap_adoption(Path(directory).resolve())
with tempfile.TemporaryDirectory(prefix="sj-778e-") as directory:
    pre_v336_legacy_control(Path(directory).resolve())
with tempfile.TemporaryDirectory(prefix="sj-778-legacy-") as directory:
    pre_v336_legacy_control(Path(directory).resolve(), rendered=True)
with tempfile.TemporaryDirectory(prefix="sj-778-resume-") as directory:
    pre_v336_legacy_control(Path(directory).resolve(), rendered=True, interrupted=True)
print("Package staging, policy, bounded handoff, interruptions, listener preservation and retirement passed")
PY
