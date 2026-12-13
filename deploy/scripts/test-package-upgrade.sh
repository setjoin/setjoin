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
python3 -I - "$root/deploy/scripts/package-postinstall.sh" <<'PY'
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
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


def fixture(tmp, maintenance=False):
    h = {"__name__": "fixture"}
    with patch.object(sys, "argv", ["hook", "automatic", "", "catalog", *names]):
        exec(code, h)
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
                    assert bool(host["pid"]) != host["required"]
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
        with patch.object(h["select"], "select", return_value=([peer], [], [])), \
             patch.object(os, "read", side_effect=lambda fd, n: peer.line[:n]):
            yield peer
        if bad == "ack":
            raise ValueError("ack interrupted")

    h.update(ctl=ctl, owner=owner, running=lambda: host["pid"],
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
        assert actions == ["prepared", "continue"] and h["active_path"]() == active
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
        assert actions[-1] == "restart setjoind.service"
        assert h["receipt"]()["phase"] == "confirming"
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
        host.update(bad="")
        assert h["run"]() == 0 and not h["PENDING"].exists()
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
print("Package staging, policy, bounded handoff, interruptions, listener preservation and retirement passed")
PY
