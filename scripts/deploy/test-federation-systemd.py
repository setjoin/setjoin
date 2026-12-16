#!/usr/bin/env python3
"""Native federation socket activation under a disposable capability-empty systemd unit.
Requires root, systemd, psql, the assigned disposable TEST_DB_DSN, and a built setjoind.
Only this task's unit, temporary directory and peer-domain fixture are changed.
"""

import argparse
import json
import os
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
from pathlib import Path

from systemd_fixture import health, registered, render, show, write_private

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "server/crates/protocols/federation/oracle"


def run(*args, **kwargs):
    return subprocess.run(
        args, check=True, capture_output=True, text=True, **kwargs
    ).stdout.strip()


def sql(dsn, statement):
    return run("psql", "-XAt", "-v", "ON_ERROR_STOP=1", dsn, input=statement)


def frame(connection, payload):
    data = payload.encode()
    connection.sendall(struct.pack("!I", len(data)) + data)


def read_frame(connection):
    def read(n):
        data = b""
        while len(data) < n:
            block = connection.recv(n - len(data))
            if not block:
                raise AssertionError("unexpected federation EOF")
            data += block
        return data

    length = struct.unpack("!I", read(4))[0]
    assert 0 < length <= 16 << 20, length
    return read(length).decode()


def verify_unbindable_socket(binary):
    """An occupied peer listener must not take down the required HTTP listener."""
    if os.geteuid() != 0:
        raise RuntimeError("requires a disposable systemd guest")
    with tempfile.TemporaryDirectory(
        prefix="gofree-fed2-optional-", dir="/opt"
    ) as path:
        directory = Path(path)
        directory.chmod(0o755)
        shutil.copyfile(binary, directory / "setjoind")
        (directory / "setjoind").chmod(0o755)
        (directory / "config.env").write_text(
            "FEDERATION_LOCAL_DOMAIN=zulu.test\n"
            f"FEDERATION_CERT={ORACLE}/certs/zulu.crt\nFEDERATION_KEY={ORACLE}/certs/zulu.key\n"
        )
        with socket.socket() as occupied, socket.socket() as reservation:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            reservation.bind(("127.0.0.1", 0))
            http = reservation.getsockname()
            units = render(
                directory,
                "http,protocols,workers",
                http[1],
                federation=occupied.getsockname()[1],
            )
            reservation.close()
            with registered(units):
                service = f"{directory.name}.service"
                run("systemctl", "start", service)
                with socket.create_connection(http, timeout=10) as connection:
                    health(connection)
                assert (
                    show(f"{directory.name}-federation.socket", "ActiveState")
                    == "failed"
                )
                logs = run("journalctl", "-u", service, "--no-pager", "-o", "cat")
                assert "activated socket named federation missing" in logs, logs


def verify(binary):
    os.umask(0o077)
    if os.geteuid() != 0:
        raise RuntimeError("requires root and a running systemd manager")
    run("systemctl", "show", "--property=Version", "--value")
    dsn = os.environ["TEST_DB_DSN"]
    app_dsn = os.environ["DB_APP_DSN"]
    worker_dsn = os.environ["DB_WORKER_DSN"]
    # This rehearsal is deliberately tied to FED2's assigned disposable DB.
    if not dsn.endswith("/gofree_e2e_fed2"):
        raise RuntimeError(
            "TEST_DB_DSN must name the assigned gofree_e2e_fed2 database"
        )
    peer = "alpha.test"
    # Refuse existing peer state rather than borrowing or overwriting it.
    assert (
        sql(
            dsn,
            "SELECT count(*) FROM federation_allowlist WHERE peer_domain='alpha.test'",
        )
        == "0"
    )
    prior = sql(
        dsn, "SELECT enabled FROM feature_toggles WHERE key='feature.federation'"
    )
    with tempfile.TemporaryDirectory(
        prefix="gofree-fed2-systemd-", dir="/opt"
    ) as directory:
        directory = Path(directory)
        directory.chmod(0o755)
        name = directory.name
        service = f"{name}.service"
        print(
            f"Owned resources: {directory}, {service}; assigned DB peer {peer}; removed on exit",
            flush=True,
        )
        executable = directory / "setjoind"
        shutil.copyfile(binary, executable)
        executable.chmod(0o755)
        for file in ("zulu.crt", "zulu.key", "alpha.crt", "alpha.key", "ca-zulu.crt"):
            shutil.copyfile(ORACLE / "certs" / file, directory / file)
            (directory / file).chmod(
                0o644
            )  # Public oracle keys, never production identities.
        credentials = directory / "db-credentials.env"
        # Worker startup validates the connector codec on both generations.
        db_key = secrets.token_hex(32)
        write_private(
            credentials,
            f"DB_WORKER_DSN={worker_dsn}\nDB_ENCRYPTION_KEY={db_key}\n",
        )
        (directory / "config.env").write_text(
            f"DB_DSN={app_dsn}\nDB_DIRECT_DSN={app_dsn}\n"
            "WORM_MODE=\nFEDERATION_LOCAL_DOMAIN=zulu.test\n"
            f"FEDERATION_CERT={directory}/zulu.crt\nFEDERATION_KEY={directory}/zulu.key\n"
        )
        with socket.socket() as reservation, socket.socket() as http:
            reservation.bind(("127.0.0.1", 0))
            http.bind(("127.0.0.1", 0))
            address = reservation.getsockname()
            units = render(
                directory,
                "http,protocols,workers",
                http.getsockname()[1],
                federation=address[1],
            )
        private = directory / "setjoind-auth.env"
        projection = private.read_text().splitlines()
        assert len(projection) == 2
        assert projection.count(f"DB_ENCRYPTION_KEY={db_key}") == 1
        assert all(db_key not in unit for unit in units.values())
        for env_file in directory.glob("*.env"):
            if env_file not in (private, credentials):
                assert db_key not in env_file.read_text()
        context = ssl.create_default_context(cafile=str(directory / "ca-zulu.crt"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(directory / "alpha.crt", directory / "alpha.key")
        anchor = (ORACLE / "certs/ca-alpha.crt").read_text().replace("'", "''")
        seeded = False
        try:
            sql(
                dsn,
                f"INSERT INTO federation_allowlist(peer_domain,peer_anchor,enabled) VALUES('{peer}','{anchor}',true); UPDATE feature_toggles SET enabled=true WHERE key='feature.federation';",
            )
            seeded = True
            with registered(units):
                run("systemctl", "start", service)
                requests = json.loads((ORACLE / "v2-requests.json").read_text())
                case = next(
                    c
                    for c in requests["cases"]
                    if c["name"] == "unknown_content_type_redacted"
                )
                message = json.loads(case["steps"][2]["body"])
                for generation in range(2):
                    with socket.create_connection(address, timeout=15) as connection:
                        connection.settimeout(15)
                        with context.wrap_socket(
                            connection, server_hostname="zulu.test"
                        ) as stream:
                            frame(stream, case["steps"][0]["body"])
                            hello = json.loads(read_frame(stream))
                            assert hello == {
                                "kind": "hello",
                                "payload": {
                                    "fromDomain": "zulu.test",
                                    "ver": 1,
                                    "resumeFromSeq": 0,
                                },
                            }
                            frame(stream, case["steps"][2]["body"])
                            assert json.loads(read_frame(stream)) == {
                                "kind": "ack",
                                "stanzaId": message["stanzaId"],
                                "payload": {"peerSeq": message["payload"]["peerSeq"]},
                            }
                            pid = int(
                                run(
                                    "systemctl",
                                    "show",
                                    service,
                                    "--property=MainPID",
                                    "--value",
                                )
                            )
                            status = dict(
                                line.split(":", 1)
                                for line in Path(f"/proc/{pid}/status")
                                .read_text()
                                .splitlines()
                                if ":" in line
                            )
                            assert int(status["Uid"].split()[0]) != 0
                            for field in (
                                "CapInh",
                                "CapPrm",
                                "CapEff",
                                "CapBnd",
                                "CapAmb",
                            ):
                                assert int(status[field], 16) == 0, (
                                    field,
                                    status[field],
                                )
                    if generation == 0:
                        run("systemctl", "restart", service)
                assert (
                    sql(
                        dsn,
                        "SELECT count(*) FROM federation_inbox WHERE peer_domain='alpha.test'",
                    )
                    == "1"
                )
        finally:
            if seeded:
                sql(
                    dsn,
                    "DELETE FROM federation_inbox WHERE peer_domain='alpha.test'; DELETE FROM federation_inbox_cursor WHERE peer_domain='alpha.test'; DELETE FROM federation_ingress_counters WHERE peer_domain='alpha.test'; DELETE FROM federation_allowlist WHERE peer_domain='alpha.test'; UPDATE feature_toggles SET enabled="
                    + ("true" if prior == "t" else "false")
                    + " WHERE key='feature.federation';",
                )
    print(
        "federation systemd: PASS (native TLS delivery, capability-empty activation, durable dedup across restart)"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve()
    verify_unbindable_socket(binary)
    verify(binary)
