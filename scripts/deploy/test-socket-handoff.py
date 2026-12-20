#!/usr/bin/env python3
"""Exercise one additive transaction in a disposable Linux fixture.

Use --disposable-guest --ports http=8090,... -- COMMAND [ARG ...] to observe
real package hooks. --local-binary instead passes parent-owned ephemeral sockets
to two real processes, with a private DB clone and no package or host changes.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

from socket_handoff import CATALOG, SyncContinuity, Traffic, exercise
from systemd_fixture import ROOT, check_process, show

SERVICE = "setjoind.service"
TLS = ROOT / "server/tests/conformance/tlsfront"
PEERS = ROOT / "server/crates/protocols/federation/oracle/certs"


def stop_child(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=35)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise


def discover_worker_dsn(
    explicit="",
    env=None,
    cred_dir=Path("/etc/setjoin/db-credentials.d"),
    config_env=Path("/etc/setjoin/config.env"),
):
    if explicit:
        return explicit
    source_env = os.environ if env is None else env
    if dsn := source_env.get("DB_WORKER_DSN"):
        return dsn

    def read_worker_line(path):
        if path.is_symlink() or not path.is_file():
            return ""
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("DB_WORKER_DSN="):
                val = line.split("=", 1)[1].strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                    val = val[1:-1]
                return val
        return ""

    if cred_dir.is_dir() and not cred_dir.is_symlink():
        primary = cred_dir / "db-credentials.env"
        candidates = [primary] + sorted(
            p for p in cred_dir.glob("*.env") if p.name != "db-credentials.env"
        )
        for candidate in candidates:
            if dsn := read_worker_line(candidate):
                return dsn

    if dsn := read_worker_line(config_env):
        return dsn
    return ""


class Package:
    owner = 1

    def __init__(self, args, stack):
        if (
            os.geteuid()
            or not args.ports
            or args.command[:1] != ["--"]
            or not args.command[1:]
        ):
            raise ValueError(
                "requires root, --ports and -- COMMAND in a disposable guest"
            )
        self.stack = stack
        self.command = args.command[1:]
        self.worker_dsn = args.sync_worker_dsn or ""
        self.ports = {}
        for entry in args.ports.split(","):
            name, port = entry.split("=")
            if name not in CATALOG or name in self.ports:
                raise ValueError("unknown or repeated listener")
            self.ports[name] = int(port)
        if "http" not in self.ports:
            raise ValueError("missing primary HTTP listener")
        self.units = [
            "setjoind.socket" if name == "http" else f"setjoin-{name}.socket"
            for name in self.ports
        ]
        self.ids = {unit: show(unit, "InvocationID") for unit in self.units}
        assert all(self.ids.values())

    def sync_continuity(self):
        dsn = discover_worker_dsn(self.worker_dsn)
        if not dsn:
            raise ValueError(
                "--disposable-guest live sync verification requires --sync-worker-dsn, DB_WORKER_DSN, /etc/setjoin/db-credentials.d, or --skip-sync"
            )
        return seed_sync_continuity(dsn, self.stack)

    def pid(self):
        assert show(SERVICE, "Type") == "notify"
        assert show(SERVICE, "ActiveState") == "active"
        for unit, identity in self.ids.items():
            assert show(unit, "ActiveState") == "active", unit
            assert show(unit, "InvocationID") == identity, unit
        return check_process(SERVICE)

    def start(self):
        self.child = subprocess.Popen(self.command)
        self.stack.callback(stop_child, self.child)

    def check(self):
        if self.child.poll() is not None:
            raise RuntimeError(
                f"command exited before handoff ({self.child.returncode})"
            )

    def finish(self):
        code = self.child.wait(timeout=200)
        if code:
            raise RuntimeError(f"package command failed ({code})")


# A fresh interpreter executes the FD moves before exec. Never run Python in
# preexec_fn after starting client threads, or let a shell consume descriptor 10.
LAUNCH = """
import fcntl, os, sys
fds = [int(fd) for fd in sys.argv[2:]]
copies = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3 + len(fds)) for fd in fds]
for fd in fds:
    os.close(fd)
for target, source in enumerate(copies, 3):
    os.dup2(source, target)
os.environ["LISTEN_PID"] = str(os.getpid())
os.execv(sys.argv[1], [sys.argv[1], "--subsystems=all"])
"""


def seed_sync_continuity(worker_dsn, stack):
    tag = os.urandom(4).hex()
    assert re.fullmatch(r"[0-9a-f]{8}", tag)
    member_domain = f"handoff-sync-{tag}.test"
    member_email = f"handoff-member-{tag}@{member_domain}"
    guest_email = f"handoff-guest-{tag}@external.test"
    password = "Handoff-Sync-Passw0rd!1"

    snap_sql = """
SELECT json_build_object(
  'guest_domain', EXISTS (SELECT 1 FROM domains WHERE name = 'guest.invalid'),
  'chat', (SELECT enabled FROM feature_toggles WHERE key = 'feature.chat'),
  'guest_accounts', (SELECT enabled FROM feature_toggles WHERE key = 'feature.guest_accounts'),
  'mfa_present', EXISTS (SELECT 1 FROM system_config WHERE key = 'mfa_enforcement_mode'),
  'mfa_value', (SELECT value::text FROM system_config WHERE key = 'mfa_enforcement_mode')
)::text;
"""
    snap = json.loads(
        subprocess.check_output(
            ["psql", worker_dsn, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", snap_sql],
            text=True,
        ).strip()
    )

    def cleanup_fixture():
        chat_sql = (
            "NULL" if snap["chat"] is None else ("true" if snap["chat"] else "false")
        )
        guest_acc_sql = (
            "NULL"
            if snap["guest_accounts"] is None
            else ("true" if snap["guest_accounts"] else "false")
        )
        restore_mfa = (
            "INSERT INTO system_config(key, value) VALUES ('mfa_enforcement_mode', "
            + "'"
            + snap["mfa_value"].replace("'", "''")
            + "'::jsonb) "
            + "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
            if snap["mfa_present"]
            else "DELETE FROM system_config WHERE key = 'mfa_enforcement_mode';"
        )
        drop_guest_domain = (
            ""
            if snap["guest_domain"]
            else "DELETE FROM domains WHERE name = 'guest.invalid';"
        )
        cleanup_sql = f"""
DO $$
DECLARE
  v_uids bigint[];
  v_cids bigint[];
BEGIN
  SELECT coalesce(array_agg(id), ARRAY[]::bigint[]) INTO v_uids
  FROM users WHERE email IN ('{member_email}', '{guest_email}');
  SELECT coalesce(array_agg(id), ARRAY[]::bigint[]) INTO v_cids
  FROM chat_channels WHERE created_by = ANY(v_uids);

  IF cardinality(v_cids) > 0 THEN
    DELETE FROM chat_messages WHERE channel_id = ANY(v_cids);
    DELETE FROM chat_channel_members WHERE channel_id = ANY(v_cids);
    DELETE FROM chat_channels WHERE id = ANY(v_cids);
  END IF;
  IF cardinality(v_uids) > 0 THEN
    DELETE FROM chat_send_counters WHERE user_id = ANY(v_uids);
    DELETE FROM chat_messages WHERE author_id = ANY(v_uids);
    DELETE FROM chat_channel_members WHERE user_id = ANY(v_uids);
    DELETE FROM user_app_entitlements WHERE user_id = ANY(v_uids);
    DELETE FROM sessions WHERE user_id = ANY(v_uids);
    DELETE FROM guest_accounts WHERE user_id = ANY(v_uids) OR invited_by = ANY(v_uids) OR invited_email = '{guest_email}';
    DELETE FROM mailboxes WHERE user_id = ANY(v_uids) OR email = '{member_email}';
    DELETE FROM users WHERE id = ANY(v_uids);
  END IF;
  DELETE FROM domains WHERE name = '{member_domain}';
  {drop_guest_domain}
  IF {chat_sql} IS NOT NULL THEN
    UPDATE feature_toggles SET enabled = {chat_sql} WHERE key = 'feature.chat';
  END IF;
  IF {guest_acc_sql} IS NOT NULL THEN
    UPDATE feature_toggles SET enabled = {guest_acc_sql} WHERE key = 'feature.guest_accounts';
  END IF;
  {restore_mfa}
END $$;
"""
        subprocess.run(
            ["psql", worker_dsn, "-X", "-v", "ON_ERROR_STOP=1", "-c", cleanup_sql],
            check=True,
            stdout=subprocess.DEVNULL,
        )

    stack.callback(cleanup_fixture)

    sql = f"""
DO $$
DECLARE
  v_domain_id bigint;
  v_guest_domain_id bigint;
  v_member_id bigint;
  v_guest_id bigint;
  v_hash text := crypt('{password}', gen_salt('bf', 6));
BEGIN
  INSERT INTO domains(name, is_local, is_primary)
  VALUES ('{member_domain}', true, false);
  SELECT id INTO STRICT v_domain_id FROM domains WHERE name = '{member_domain}';

  INSERT INTO domains(name, is_local, is_primary)
  VALUES ('guest.invalid', false, false)
  ON CONFLICT (name) DO NOTHING;
  SELECT id INTO STRICT v_guest_domain_id FROM domains WHERE name = 'guest.invalid';

  INSERT INTO users(username, domain_id, email, display_name, password_hash, enabled, mfa_exempt, must_change_password)
  VALUES ('handoff-m-' || '{tag}', v_domain_id, '{member_email}', 'Handoff Member', v_hash, true, true, false)
  RETURNING id INTO v_member_id;

  INSERT INTO mailboxes(user_id, domain_id, email, display_name, type, is_primary)
  VALUES (v_member_id, v_domain_id, '{member_email}', 'Handoff Member', 'personal', true);

  INSERT INTO users(username, domain_id, email, display_name, password_hash, enabled, mfa_exempt, must_change_password)
  VALUES ('handoff-g-' || '{tag}', v_guest_domain_id, '{guest_email}', 'Handoff Guest', v_hash, true, true, false)
  RETURNING id INTO v_guest_id;

  INSERT INTO guest_accounts(user_id, invited_email, invited_by, invited_by_email, host_domain_id, status)
  VALUES (v_guest_id, '{guest_email}', v_member_id, '{member_email}', v_domain_id, 'active');

  INSERT INTO user_app_entitlements(user_id, app, enabled)
  VALUES (v_guest_id, 'chat', true)
  ON CONFLICT (user_id, app) DO UPDATE SET enabled = true;

  UPDATE feature_toggles SET enabled = true WHERE key IN ('feature.chat', 'feature.guest_accounts');
  INSERT INTO system_config(key, value) VALUES ('mfa_enforcement_mode', '"optional"'::jsonb)
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
END $$;
SELECT id FROM users WHERE email = '{guest_email}';
"""
    guest_id = int(
        subprocess.check_output(
            ["psql", worker_dsn, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", sql],
            text=True,
        )
        .strip()
        .splitlines()[-1]
    )
    return SyncContinuity(member_email, password, guest_email, password, guest_id)


class Local:
    def __init__(self, args, stack):
        self.owner = os.getpid()
        self.stack = stack
        self.binary = args.local_binary.resolve(strict=True)
        self.notify = stack.enter_context(
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        )
        target = "setjoind-" + os.urandom(12).hex()
        self.notify.bind("\0" + target)
        self.notify.settimeout(0.1)
        self.sockets = {}
        self.ports = {}
        for name in (args.listeners or ",".join(CATALOG)).split(","):
            if name not in CATALOG or name in self.sockets:
                raise ValueError("invalid listener set")
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            self.ports[name] = sock.getsockname()[1]
            self.sockets[name] = sock
        if "http" not in self.ports:
            raise ValueError("missing primary HTTP listener")
        fixture = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        config = fixture / "config.env"
        config.write_text("# isolated activation fixture\n")
        config.chmod(0o600)
        app, worker = (os.environ[k] for k in ("DB_APP_DSN", "DB_WORKER_DSN"))
        application, background = urlsplit(app), urlsplit(worker)
        for parsed, role in [
            (application, "setjoin_app"),
            (background, "setjoin_worker"),
        ]:
            if (
                parsed.scheme not in ("postgres", "postgresql")
                or parsed.hostname != "127.0.0.1"
                or parsed.username != role
                or "_e2e_" not in parsed.path
                or parsed.query not in ("", "sslmode=disable")
            ):
                raise ValueError(
                    "requires isolated loopback app and worker test credentials"
                )
        if application.port != background.port or application.path != background.path:
            raise ValueError("fixture databases differ")
        # No delivery runs. Reserve an inert endpoint for the storage adapter.
        storage = stack.enter_context(socket.socket())
        storage.bind(("127.0.0.1", 0))
        self.env = {
            "NOTIFY_SOCKET": "@" + target,
            "CONFIG_PATH": str(config),
            "GATEWAY_LISTEN": f"127.0.0.1:{self.ports['http']}",
            "DB_DSN": app,
            "DB_DIRECT_DSN": app,
            "DB_WORKER_DSN": worker,
            "WORM_MODE": "",
            "JWT_SECRET": os.urandom(32).hex(),
            "JWT_SIGNING_ALG": "ES256",
            "DB_ENCRYPTION_KEY": os.urandom(32).hex(),
            "AUDIT_HMAC_KEY": os.urandom(32).hex(),
            "S3_ACCESS_KEY": "fixture",
            "S3_SECRET_KEY": os.urandom(32).hex(),
            "S3_ENDPOINT": f"http://127.0.0.1:{storage.getsockname()[1]}",
            "S3_BUCKET": "fixture",
            "TLS_CERT": str(TLS / "cert.pem"),
            "TLS_KEY": str(TLS / "key.pem"),
            "RUST_WORKERS_ON": "http-tls,http-h2c" if "https" in self.ports else "",
        }
        if "federation" in self.ports:
            self.env.update(
                FEDERATION_LOCAL_DOMAIN="zulu.test",
                FEDERATION_CERT=str(args.peer_dir / "zulu.crt"),
                FEDERATION_KEY=str(args.peer_dir / "zulu.key"),
            )
        for name, port in self.ports.items():
            self.env["SETJOIND_SOCKET_" + name.upper()] = f"127.0.0.1:{port}"
        self.worker_dsn = worker
        self.launch(list(self.sockets))

    def sync_continuity(self):
        return seed_sync_continuity(self.worker_dsn, self.stack)

    def launch(self, order):
        fds = [self.sockets[name].fileno() for name in order]
        started = time.time()
        self.child = subprocess.Popen(
            [sys.executable, "-c", LAUNCH, self.binary, *map(str, fds)],
            env=dict(
                self.env, LISTEN_FDS=str(len(fds)), LISTEN_FDNAMES=":".join(order)
            ),
            pass_fds=fds,
        )
        self.stack.callback(stop_child, self.child)
        if ledger := os.environ.get("GOFREE_RESOURCE_LEDGER"):
            with Path(ledger).open("a") as output:
                print(
                    f"{started} {self.child.pid} {self.binary} --subsystems=all "
                    f"parent={self.owner} ports={self.ports} config={self.env['CONFIG_PATH']}",
                    file=output,
                )
        self.wait_notify(b"READY=1")

    def wait_notify(self, value):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                assert self.notify.recv(1024) == value
                return
            except socket.timeout:  # noqa: UP041 - distinct from TimeoutError on Python 3.9
                self.check()
        raise TimeoutError(value)

    def check(self):
        if self.child.poll() is not None:
            raise RuntimeError(f"unexpected setjoind exit {self.child.returncode}")

    def pid(self):
        self.check()
        return self.child.pid

    def start(self):
        self.stop_at = time.monotonic()
        self.child.terminate()
        self.wait_notify(b"STOPPING=1")

    def wait_drained(self):
        assert self.child.wait(timeout=self.stop_at + 30 - time.monotonic()) == 0
        elapsed = time.monotonic() - self.stop_at
        print(f"STOPPING=1 observed, SIGTERM to exit {elapsed:.3f}s", flush=True)
        assert elapsed < 30
        return elapsed

    def finish(self):
        self.wait_drained()
        self.launch(list(reversed(self.sockets)))

    def stalled_drain(self, traffic):
        # Withhold the remaining byte on the replacement process. Exhaust
        # the 25s cooperative budget but stay inside the 30s hard deadline.
        with traffic.pending("http") as stream:
            self.start()
            assert self.wait_drained() >= 25
            assert stream.recv(1) == b""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--disposable-guest", action="store_true")
    mode.add_argument("--local-binary", type=Path)
    parser.add_argument("--ports")
    parser.add_argument("--listeners")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--stalled-drain", action="store_true")
    parser.add_argument("--skip-sync", action="store_true")
    parser.add_argument("--sync-worker-dsn")
    parser.add_argument("--tls-ca", type=Path, default=TLS / "cert.pem")
    parser.add_argument("--peer-dir", type=Path, default=PEERS)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    if args.local_binary and (args.command or args.ports or args.staged):
        parser.error("local mode takes --listeners and no command")
    if args.disposable_guest and (args.listeners or args.stalled_drain):
        parser.error("--listeners and --stalled-drain apply only to the local fixture")
    with ExitStack() as stack:
        manager = Local(args, stack) if args.local_binary else Package(args, stack)
        traffic = Traffic(manager.ports, args.tls_ca, args.peer_dir)
        sync = None if args.skip_sync else manager.sync_continuity()
        exercise(traffic, manager, staged=args.staged, sync=sync)
        if args.stalled_drain:
            manager.stalled_drain(traffic)


if __name__ == "__main__":
    main()
