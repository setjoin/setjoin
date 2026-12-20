#!/usr/bin/env python3
"""Exercise clean and quarantined delivery on disposable systemd sockets.
Only the assigned SMTP6 database and gofree-smtp6-* resources are used. S3 and
clamd are independent wire peers. Public fixture keys only.
"""

import argparse
import contextlib
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
from email import policy
from email.parser import BytesParser
from pathlib import Path

from systemd_fixture import registered, render, show

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "server/crates/protocols/smtp/oracle"
FTRL_WARNING = (
    "SMTP warning: inbound FTRL batching INCREASES MEMORY FOOTPRINT when ML scoring is active. "
    "Each inbound connection can retain up to 50 user models until the batch ends."
)


def run(*args, **kw):
    return subprocess.run(
        args, check=True, capture_output=True, text=True, **kw
    ).stdout.strip()


def sql(dsn, text):
    return run("psql", "-XAt", "-v", "ON_ERROR_STOP=1", dsn, "-c", text)


def quote(value):
    return "'" + value.replace("'", "''") + "'"


class Store(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if "location" in self.path:
            body = b'<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>'
        else:
            body = b'<ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></ListMultipartUploadsResult>'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        with self.server.lock:
            # The startup probe checks the bucket itself before any SMTP PUT.
            if self.path == "/mailblobs/":
                self.server.bucket_heads += 1
                body = b""
            else:
                body = self.server.blobs.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()

    def do_PUT(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with self.server.lock:
            self.server.puts.append(self.path)
            self.server.blobs[self.path] = body
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        # Independent loopback fixture: one ordinary question, always NXDOMAIN.
        end = query.index(b"\0", 12) + 5
        sock.sendto(
            query[:2] + b"\x81\x83" + query[4:6] + b"\0" * 6 + query[12:end],
            self.client_address,
        )


class Clam(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            command = self.rfile.readline()
            if not command:
                return
            if command == b"nPING\n":
                self.wfile.write(b"PONG\n")
                self.wfile.flush()
            elif command == b"nINSTREAM\n":
                data = bytearray()
                while True:
                    header = self.rfile.read(4)
                    assert len(header) == 4
                    length = int.from_bytes(header, "big")
                    if not length:
                        break
                    piece = self.rfile.read(length)
                    assert len(piece) == length
                    data.extend(piece)
                self.server.scans.append(bytes(data))
                self.wfile.write((self.server.reply + "\n").encode())
                self.wfile.flush()
            else:
                raise AssertionError(command)


@contextlib.contextmanager
def peer(server):
    thread = threading.Thread(
        target=server.serve_forever, name="gofree-smtp6-peer", daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def cases():
    scripts = json.loads((ORACLE / "security-joint-pipeline-requests.json").read_text())
    selected = [
        s for s in scripts if s["name"] in {"joint-av-clean", "joint-av-detected"}
    ]
    assert [s["name"] for s in selected] == ["joint-av-clean", "joint-av-detected"]
    assert [s["pipeline"]["clam_reply"] for s in selected] == [
        "stream: OK",
        "stream: Eicar.Test FOUND",
    ]
    return selected


def exchange(connection, reader, case):
    replies = [
        [b"220 mailserver ESMTP"],
        [
            b"250-mailserver",
            b"250-PIPELINING",
            b"250-8BITMIME",
            b"250-ENHANCEDSTATUSCODES",
            b"250-STARTTLS",
            b"250 SIZE 157286400",
        ],
        [b"250 OK", b"250 OK", b"354 Start mail input; end with <CRLF>.<CRLF>"],
        [b"250 OK"],
        [b"221 Bye"],
    ]
    for step, lines in zip(case["steps"], replies, strict=True):
        connection.sendall(step["send"].encode())
        for expected in lines:
            actual = reader.readline()
            assert actual == expected + b"\r\n", (case["name"], actual, expected)
    assert reader.read(1) == b""
    data = case["steps"][3]["send"].encode()
    assert data.endswith(b"\r\n.\r\n")
    return data[:-3].replace(b"\r\n..", b"\r\n.")


def blob_key(data):
    return "inbound/" + hashlib.sha256(data).hexdigest()


def observe(dsn, file):
    return json.loads(sql(dsn, (ORACLE / file).read_text()))


def compare_effects(dsn, case, data, expected):
    # The seed includes every mailbox and tag. Apply only the effects due
    # to this delivery. Any change to an unrelated mailbox fails equality.
    mail = BytesParser(policy=policy.default).parsebytes(data)
    assert not mail.defects
    message = str(mail["Message-ID"])
    detected = case["name"] == "joint-av-detected"
    mailbox = 9348021
    identity = {"mailbox_id": mailbox, "message_id": message}
    score = {"spam_score": 0.5, "spam_headers": ["MISSING_DATE"]}
    expected["messages"].append(
        {
            **identity,
            **score,
            "subject": str(mail["Subject"]),
            "from_name": "Visitor",
            "from_addr": "visitor@external.test",
            "to_addrs": [{"email": "alias@smtp1.test"}],
            "cc_addrs": [],
            "bcc_addrs": [],
            "body_text": "hello",
            "body_html": "",
            "size_bytes": len(data),
            "raw_ref": blob_key(data),
            "spf_result": "none",
            "dkim_result": "none",
            "dmarc_result": "none",
            "crypto_type": "none",
            "is_read": False,
            "is_draft": False,
            "is_deleted": False,
        }
    )
    expected["audit"].append(
        {"mailbox_id": mailbox, "actor_user_id": None, "action": "message_delivered"}
    )
    owner = next(row for row in expected["mailboxes"] if row["id"] == mailbox)
    owner["used_bytes"] += len(data)
    for op in ["created", "updated"] if detected else ["created"]:
        owner["jmap_email_state"] += 1
        owner["jmap_tag_state"] += 1
        expected["journal"].append(
            {
                "mailbox_id": mailbox,
                "state_seq": owner["jmap_email_state"],
                "op": op,
                "datatype": "email",
            }
        )
    tags = {
        row["name"]: row for row in expected["tags"] if row["mailbox_id"] == mailbox
    }
    if detected and "Quarantined" not in tags:
        tags["Quarantined"] = {
            "mailbox_id": mailbox,
            "name": "Quarantined",
            "total_count": 0,
            "unread_count": 0,
            "imap_uid_next": 1,
            "jmap_state": 0,
        }
        expected["tags"].append(tags["Quarantined"])
    for name in ["Inbox", "Other", "Quarantined"] if detected else ["Inbox", "Other"]:
        tag = tags[name]
        tag["imap_uid_next"] += 2 if name == "Inbox" else 1
        tag["jmap_state"] += 1
        if detected and name == "Inbox":
            tag["jmap_state"] += 1
        else:
            tag["total_count"] += 1
            tag["unread_count"] += 1
    actual = observe(dsn, "observe.sql")
    for state in [actual, expected]:
        state["tags"].sort(key=lambda row: (row["mailbox_id"], row["name"]))
    assert actual == expected, (case["name"], actual, expected)
    assert observe(dsn, "security-observe.sql") == [
        {
            **identity,
            **score,
            "is_external": True,
            "is_name_spoof": False,
            "smime_status": None,
            "smime_signer_email": None,
            "smime_signer_cn": None,
            "smime_issuer_cn": None,
        }
    ]
    assert observe(dsn, "pipeline-observe.sql") == {
        "held": [],
        "harvest": [],
        "locations": [] if detected else [{**identity, "name": "Inbox"}],
        "quarantine": [
            {
                **identity,
                "original_tag": "Inbox",
                "virus_name": "Eicar.Test",
                "reason_type": "virus",
                "reason": "Virus detected: Eicar.Test",
            }
        ]
        if detected
        else [],
    }
    assert observe(dsn, "imip-observe.sql") == {
        "attendees": [],
        "states": [],
        "rates": [],
    }


def reset_store(store):
    with store.lock:
        store.bucket_heads = 0
        store.puts = []
        store.blobs = {}


def check_store(store, raw):
    with store.lock:
        bucket_heads = store.bucket_heads
        puts = tuple(store.puts)
        blobs = store.blobs.copy()
    path = f"/mailblobs/{blob_key(raw)}"
    assert bucket_heads >= 1
    assert puts == (path,)
    assert blobs == {path: raw}


def check_smtps(port, fixture):
    context = ssl.create_default_context(cafile=fixture / "ca.pem")
    with (
        socket.create_connection(("127.0.0.1", port), timeout=10) as stream,
        context.wrap_socket(stream, server_hostname="localhost") as secure,
        secure.makefile("rb") as reader,
    ):
        assert reader.readline(512) == b"220 mailserver ESMTP\r\n"
        secure.sendall(b"QUIT\r\n")
        assert reader.readline(512) == b"221 Bye\r\n"


def check_startup_warning(service, invocation, pid):
    subprocess.run(["journalctl", "--sync"], check=True, timeout=30)
    logs = subprocess.run(
        [
            "journalctl",
            "--no-pager",
            "-o",
            "cat",
            f"_SYSTEMD_INVOCATION_ID={invocation}",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout
    assert show(service, "InvocationID") == invocation
    assert int(show(service, "MainPID")) == pid
    assert logs.count("INCREASES MEMORY FOOTPRINT") == 1, (
        "missing or duplicate startup FTRL batch warning"
    )
    assert logs.splitlines().count(FTRL_WARNING) == 1


def verify_variant(binary, implicit_tls, invocations):
    os.umask(0o077)
    dsn = os.environ["TEST_DB_DSN"]
    app_dsn = os.environ["DB_APP_DSN"]
    worker_dsn = os.environ["DB_WORKER_DSN"]
    assert dsn.endswith("/gofree_e2e_smtp6") and os.environ.get("REQUIRE_DB") == "1"
    assert os.geteuid() == 0
    run("systemctl", "show", "--property=Version", "--value")
    scripts = cases()
    link_key = hmac.digest(
        scripts[0]["pipeline"]["link_secret"].encode(),
        b"link-protect-v2: link-protect token hmac key",
        "sha256",
    ).hex()
    previous = sql(dsn, "SELECT jsonb_object_agg(key,enabled) FROM feature_toggles")
    with (
        tempfile.TemporaryDirectory(prefix="gofree-smtp6-systemd-", dir="/opt") as path,
        peer(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Store)) as store,
        peer(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Clam)) as clam,
        peer(socketserver.UDPServer(("127.26.5.26", 53), DNS)),
    ):
        store.lock = threading.Lock()
        directory = Path(path)
        directory.chmod(0o755)
        executable = directory / "setjoind"
        shutil.copyfile(binary, executable)
        executable.chmod(0o755)
        service = f"{directory.name}.service"
        resolver = directory / "resolv.conf"
        resolver.write_text("nameserver 127.26.5.26\noptions timeout:1 attempts:1\n")
        resolver.chmod(0o644)
        print("Owned SMTP resources", directory, "(removed on exit)", flush=True)
        fixture = ROOT / "server/tests/conformance/directory-sync/ldap-fixture"
        for original, target in [("server.pem", "cert.pem"), ("server.p8", "key.pem")]:
            shutil.copyfile(fixture / original, directory / target)
            (directory / target).chmod(0o644)
        reservations = []
        for _ in range(4 if implicit_tls else 3):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            reservations.append(sock)
        ports = [s.getsockname()[1] for s in reservations]
        assert len(set(ports)) == len(ports)
        http_port, smtp, submission = ports[:3]
        smtps_addr = f"127.0.0.1:{ports[3]}" if implicit_tls else ""
        config = directory / "config.env"
        config.write_text(
            f"DB_ENCRYPTION_KEY={'22' * 32}\nAUDIT_HMAC_KEY={'33' * 32}\n"
            f"DB_DSN={app_dsn}\nDB_DIRECT_DSN={app_dsn}\n"
            "WORM_MODE=\n"
            f"SMTP_TLS_CERT_FILE={directory}/cert.pem\n"
            f"SMTP_TLS_KEY_FILE={directory}/key.pem\n"
            "IMAP_ADDR=\nIMAP_TLS_ADDR=\n"
            f"SMTP_INBOUND_ADDR=127.0.0.1:{smtp}\n"
            f"SMTP_SUBMISSION_ADDR=127.0.0.1:{submission}\n"
            f"SMTP_INBOUND_TLS_ADDR={smtps_addr}\n"
            f"CLAMAV_ADDR=127.0.0.1:{clam.server_address[1]}\n"
            "SANDBOX_FAIL_MODE=\n"
            "JWT_SECRET=smtp6-joint-secret-32-bytes-minimum\n"
            f"SMTP_LINK_PROTECT_KEY={link_key}\nSMTP_LINK_PROTECT_VERSION=2\n"
            "INTERNAL_DOMAINS=smtp1.test\nPROTECTED_DOMAINS=smtp1.test\n"
            f"S3_ENDPOINT=http://127.0.0.1:{store.server_address[1]}\n"
            "S3_SECURE=false\nS3_BUCKET=mailblobs\n"
            "S3_ACCESS_KEY=smtp6-fixture\nS3_SECRET_KEY=smtp6-fixture\n"
        )
        credentials = directory / "db-credentials.env"
        credentials.write_text(f"DB_WORKER_DSN={worker_dsn}\n")
        credentials.chmod(0o600)
        units = render(directory, "http,protocols,workers", http_port, smtp=True)
        incoming = [f"{directory.name}-smtp.socket"]
        if implicit_tls:
            incoming.append(f"{directory.name}-smtps.socket")
        assert set(units) == {
            service,
            f"{directory.name}.socket",
            *incoming,
            f"{directory.name}-submission.socket",
        }
        for unit in incoming:
            assert f"Service={service}" in units[unit].splitlines()
        units[service] += (
            f"\n[Service]\nBindReadOnlyPaths={resolver}:/etc/resolv.conf\n"
        )
        for sock in reservations:
            sock.close()
        with registered(units):
            try:
                for generation, case in enumerate(scripts):
                    sql(
                        dsn,
                        (ORACLE / "cleanup.sql").read_text()
                        + (ORACLE / "seed.sql").read_text(),
                    )
                    if case.get("setup_sql"):
                        sql(dsn, case["setup_sql"])
                    flags = dict(case["mail_auth"])
                    flags.pop("feature.spam_model_batch_load", None)
                    flags["feature.smtp_inbound"] = True
                    flags["feature.smtp_submission"] = True
                    # Pin the exercised runtime branches even when a feature
                    # is absent from the database and defaults on.
                    for key in (
                        "arc",
                        "dmarc",
                        "greylisting",
                        "journaling",
                        "retention",
                        "external_sender_first_time",
                    ):
                        flags.setdefault(f"feature.{key}", False)
                    values = ",".join(
                        f"({quote(k)},{str(v).lower()})" for k, v in flags.items()
                    )
                    sql(
                        dsn,
                        "UPDATE feature_toggles SET enabled=false;"
                        f"INSERT INTO feature_toggles(key,enabled) VALUES {values} "
                        "ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
                    )
                    assert (
                        sql(
                            dsn,
                            "SELECT NOT EXISTS (SELECT 1 FROM feature_toggles "
                            "WHERE key='feature.spam_model_batch_load')",
                        )
                        == "t"
                    )
                    baseline = observe(dsn, "observe.sql")
                    assert show(service, "ActiveState") == "inactive"
                    reset_store(store)
                    clam.scans = []
                    clam.reply = case["pipeline"]["clam_reply"]
                    run("systemctl", "start" if generation == 0 else "restart", service)
                    invocation = show(service, "InvocationID")
                    assert re.fullmatch(r"[0-9a-f]{32}", invocation)
                    assert int(invocation, 16) and invocation not in invocations
                    invocations.add(invocation)
                    pid = int(show(service, "MainPID"))
                    assert pid > 0
                    for unit in incoming:
                        assert show(unit, "ActiveState") == "active"
                    if implicit_tls:
                        check_smtps(ports[3], fixture)
                    with socket.create_connection(
                        ("127.0.0.1", smtp), timeout=20
                    ) as connection:
                        connection.settimeout(30)
                        with connection.makefile("rb") as reader:
                            raw = exchange(connection, reader, case)
                    assert clam.scans == [raw]
                    check_store(store, raw)
                    compare_effects(dsn, case, raw, baseline)
                    assert int(show(service, "MainPID")) == pid
                    status = dict(
                        line.split(":", 1)
                        for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                        if ":" in line
                    )
                    assert int(status["Uid"].split()[0]) != 0
                    for field in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
                        assert int(status[field], 16) == 0, (field, status[field])
                    with socket.create_connection(
                        ("127.0.0.1", submission), timeout=10
                    ) as connection:
                        connection.settimeout(10)
                        assert connection.recv(4096).startswith(
                            b"220 mailserver ESMTP submission ready"
                        )
                    check_startup_warning(service, invocation, pid)
                    print(
                        "SYSTEMD-SMTP-PASS",
                        case["name"],
                        "generation",
                        generation,
                        flush=True,
                    )
                    run("systemctl", "stop", service)
                    if case.get("teardown_sql"):
                        sql(dsn, case["teardown_sql"])
            except BaseException:
                print(
                    run(
                        "journalctl",
                        "-u",
                        service,
                        "--no-pager",
                        "-n",
                        "70",
                        "-o",
                        "cat",
                    ),
                    flush=True,
                )
                raise
            finally:
                sql(
                    dsn,
                    (ORACLE / "cleanup.sql").read_text()
                    + f"DELETE FROM feature_toggles WHERE NOT ({quote(previous)}::jsonb ? key); UPDATE feature_toggles f SET enabled=(v.value)::boolean FROM jsonb_each_text({quote(previous)}::jsonb) v WHERE f.key=v.key;",
                )
    print("SYSTEMD-SMTP-VARIANT-PASS inbound", len(incoming), flush=True)


def verify(binary):
    invocations = set()
    for implicit_tls in (False, True):
        verify_variant(binary, implicit_tls, invocations)
    assert len(invocations) == 4
    print(
        "SMTP systemd: PASS (default rendered sockets, protocol transcripts, capability-empty service, restart)"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    verify(parser.parse_args().binary.resolve())
