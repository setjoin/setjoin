"""Backup process/worker seams. Only the explicit disposable test database is used."""

import contextlib
import fcntl
import hashlib
import hmac
import http.server
import io
import json
import os
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

from db_snapshot import snapshot

ACCESS = "mctl4-fixture-access"
SECRET = "mctl4-fixture-secret"
HMAC_KEY = b"gofree-mctl4-dump-auth-key-00000000"


def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def pg_env(dsn):
    u = urllib.parse.urlsplit(dsn)
    return os.environ | {"PGPASSWORD": urllib.parse.unquote(u.password or "")}


def clean_dsn(dsn):
    u = urllib.parse.urlsplit(dsn)
    assert (
        u.scheme in ("postgres", "postgresql")
        and u.hostname in ("127.0.0.1", "localhost")
        and (u.path.startswith("/gofree_") or u.path.endswith("_test"))
    ), "requires an explicit loopback disposable test database"
    return urllib.parse.urlunsplit(
        (
            u.scheme,
            urllib.parse.quote(u.username or "") + "@" + u.hostname + ":" + str(u.port),
            u.path,
            u.query,
            "",
        )
    )


def sql(dsn, statement):
    return subprocess.check_output(
        ["psql", clean_dsn(dsn), "-XAt", "-v", "ON_ERROR_STOP=1", "-c", statement],
        env=pg_env(dsn),
        text=True,
    ).strip()


class S3:
    def __init__(self, *, oss_bucket=None):
        self.oss_bucket = oss_bucket
        self.objects = {}
        self.requests = []
        self.errors = []
        self.fail = set()
        self.before = None

    def __enter__(self):
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, status, body=b"", headers=None):
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def handle_object(self):
                try:
                    uri = urllib.parse.urlsplit(self.path)
                    path = uri.path
                    auth = self.headers.get("Authorization", "")
                    oss = auth.startswith("OSS4-")
                    if oss:
                        m = re.fullmatch(
                            r"OSS4-HMAC-SHA256 Credential=([^/]+)/([^,]+),(?:AdditionalHeaders=([^,]+),)?Signature=([0-9a-f]{64})",
                            auth,
                        )
                        assert m, "missing OSS4 authorization"
                        access, scope, additional, signature = m.groups()
                        assert access == ACCESS and scope.endswith(
                            "/oss/aliyun_v4_request"
                        )
                        signed = ";".join(
                            sorted(
                                {
                                    k.lower()
                                    for k in self.headers
                                    if k.lower().startswith("x-oss-")
                                    or k.lower() in ("content-type", "content-md5")
                                }
                                | set((additional or "").split(";")) - {""}
                            )
                        )
                        payload = self.headers["x-oss-content-sha256"]
                        algorithm = "OSS4-HMAC-SHA256"
                        timestamp = self.headers["x-oss-date"]
                        date, region, _, _ = scope.split("/")
                        key = mac(
                            mac(
                                mac(
                                    mac(("aliyun_v4" + SECRET).encode(), date.encode()),
                                    region.encode(),
                                ),
                                b"oss",
                            ),
                            b"aliyun_v4_request",
                        )
                        signed_line = additional or ""
                    else:
                        m = re.fullmatch(
                            r"AWS4-HMAC-SHA256 Credential=([^/]+)/([^,]+), ?SignedHeaders=([^,]+), ?Signature=([0-9a-f]{64})",
                            auth,
                        )
                        assert m, "missing SigV4 authorization"
                        access, scope, signed, signature = m.groups()
                        assert access == ACCESS and scope.endswith("/s3/aws4_request")
                        payload = self.headers.get(
                            "x-amz-content-sha256", hashlib.sha256(b"").hexdigest()
                        )
                        algorithm = "AWS4-HMAC-SHA256"
                        timestamp = self.headers["x-amz-date"]
                        date, region, _, _ = scope.split("/")
                        key = mac(
                            mac(
                                mac(
                                    mac(("AWS4" + SECRET).encode(), date.encode()),
                                    region.encode(),
                                ),
                                b"s3",
                            ),
                            b"aws4_request",
                        )
                        signed_line = signed
                    headers = "".join(
                        k + ":" + " ".join(self.headers[k].split()) + "\n"
                        for k in signed.split(";")
                    )
                    query = urllib.parse.urlencode(
                        sorted(
                            urllib.parse.parse_qsl(uri.query, keep_blank_values=True)
                        ),
                        quote_via=urllib.parse.quote,
                    )
                    canonical = f"{self.command}\n{path}\n{query}\n{headers}\n{signed_line}\n{payload}"
                    string = (
                        algorithm
                        + "\n"
                        + timestamp
                        + "\n"
                        + scope
                        + "\n"
                        + hashlib.sha256(canonical.encode()).hexdigest()
                    )
                    assert hmac.compare_digest(
                        mac(key, string.encode()).hex(), signature
                    ), "invalid object signature: " + canonical
                    if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                        body = b""
                        while True:
                            size = int(self.rfile.readline().split(b";")[0], 16)
                            if not size:
                                self.rfile.readline()
                                break
                            body += self.rfile.read(size)
                            assert self.rfile.read(2) == b"\r\n"
                    else:
                        body = self.rfile.read(
                            int(self.headers.get("Content-Length", 0))
                        )
                    if payload.startswith("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"):
                        decoded = b""
                        stream = io.BytesIO(body)
                        previous = signature
                        while True:
                            header = stream.readline().strip()
                            size, chunk_sig = header.split(b";chunk-signature=")
                            size = int(size, 16)
                            chunk = stream.read(size)
                            assert stream.read(2) == b"\r\n"
                            text = (
                                "AWS4-HMAC-SHA256-PAYLOAD\n"
                                + self.headers["x-amz-date"]
                                + "\n"
                                + scope
                                + "\n"
                                + previous
                                + "\n"
                                + hashlib.sha256(b"").hexdigest()
                                + "\n"
                                + hashlib.sha256(chunk).hexdigest()
                            )
                            assert (
                                mac(key, text.encode()).hex() == chunk_sig.decode()
                            ), "invalid stream signature"
                            previous = chunk_sig.decode()
                            decoded += chunk
                            if not size:
                                break
                        body = decoded
                        assert len(body) == int(
                            self.headers["x-amz-decoded-content-length"]
                        )
                    elif payload != "UNSIGNED-PAYLOAD":
                        assert hashlib.sha256(body).hexdigest() == payload
                    object_key = urllib.parse.unquote(path.lstrip("/"))
                    assert oss == (object_key.split("/", 1)[0] == service.oss_bucket), (
                        "wrong object signing protocol"
                    )
                    service.requests.append((self.command, object_key))
                    if service.before:
                        service.before(self.command, object_key)
                    if (self.command, object_key) in service.fail:
                        self.reply(
                            503,
                            b"<Error><Code>ServiceUnavailable</Code><Message>fixture unavailable</Message></Error>",
                        )
                        return
                    if uri.query.startswith("location"):
                        self.reply(
                            200, b"<LocationConstraint>us-east-1</LocationConstraint>"
                        )
                        return
                    if self.command == "PUT":
                        service.objects[object_key] = body
                        self.reply(
                            200,
                            headers={"ETag": '"' + hashlib.md5(body).hexdigest() + '"'},
                        )
                        return
                    if self.command == "DELETE":
                        service.objects.pop(object_key, None)
                        self.reply(204)
                        return
                    if object_key not in service.objects:
                        self.reply(
                            404,
                            b"<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>",
                        )
                        return
                    body = service.objects[object_key]
                    self.reply(
                        200,
                        body,
                        {
                            "ETag": '"' + hashlib.md5(body).hexdigest() + '"',
                            "Last-Modified": "Fri, 01 Jan 2021 00:00:00 GMT",
                            "Content-Type": "application/octet-stream",
                        },
                    )
                except (AssertionError, ValueError, KeyError, OSError, TypeError) as e:
                    service.errors.append(repr(e))
                    self.reply(500, b"fixture assertion failed")

            do_GET = do_HEAD = do_PUT = do_DELETE = handle_object

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.01)
        )
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        assert not self.errors, self.errors


def env_for(dsn, root):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("BACKUP_", "DB_", "MAILCTL_", "SETJOIN_"))
    }
    env.update(
        DB_DSN=dsn,
        DB_DIRECT_DSN=dsn,
        DB_OWNER_DSN=dsn,
        DB_DIRECT_OWNER_DSN=dsn,
        BACKUP_ACCESS_KEY=ACCESS,
        BACKUP_SECRET_KEY=SECRET,
        HOME=str(root),
        TMPDIR=str(root),
        # Gateway startup bootstraps its secret file; the default /etc/mail path need not exist.
        CONFIG_PATH=str(Path(root) / "config.env"),
        # Startup validates the identity connector secrets against these (public test keys).
        DB_ENCRYPTION_KEY="22" * 32,
        JWT_SECRET="mailctl-fixture-jwt-secret-32-bytes-min",
    )
    return env


def audit_pg_tools(root, env):
    bindir = root / "pg-tools"
    bindir.mkdir()
    audit = root / "pg-children.jsonl"
    for tool in ["pg_dump", "pg_restore"]:
        real = shutil.which(tool)
        assert real
        wrapper = bindir / tool
        wrapper.write_text(
            "#!"
            + sys.executable
            + "\nimport os,json,sys\n"
            + f'open({str(audit)!r},"a").write(json.dumps({{"tool":{tool!r},"argv":sys.argv[1:],"password_present":bool(os.environ.get("PGPASSWORD")),"proc":open("/proc/self/cmdline","rb").read().decode()}})+"\\n")\nos.execv({real!r},[{real!r},*sys.argv[1:]])\n'
        )
        wrapper.chmod(0o700)
    env["PATH"] = str(bindir) + os.pathsep + os.environ["PATH"]
    return audit


def assert_private_children(audit, dsn, tool):
    children = [json.loads(line) for line in audit.read_text().splitlines()]
    children = [
        c
        for c in children
        if c["tool"] == tool
        and any(
            a == clean_dsn(dsn) or a.endswith("=" + clean_dsn(dsn)) for a in c["argv"]
        )
    ]
    assert children, "no authenticated PostgreSQL child was observed"
    password = urllib.parse.unquote(urllib.parse.urlsplit(dsn).password or "")
    for c in children:
        assert c["password_present"] and password
        assert not any(
            a == password or "password=" in a.lower() or ":" + password + "@" in a
            for a in c["proc"].split("\0")
        ), "password leaked into child process listing"


class Control:
    def __init__(self, path, response):
        self.path = str(path)
        self.response = response
        self.requests = []

    def __enter__(self):
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                service.requests.append(
                    {
                        "path": self.path,
                        "body": raw.decode(),
                        "content-type": self.headers.get("Content-Type"),
                    }
                )
                body = json.dumps(service.response).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = socketserver.UnixStreamServer(self.path, Handler)
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.01)
        )
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        Path(self.path).unlink()


# Dropping and recreating `public` loses its ACL; a dump/restore of a database
# whose public schema only carries the default grants does not bring it back, so a
# failed restore used to leave later suites (the app role) without schema USAGE.
_PUBLIC_GRANTS = {}


def public_schema_grants(dsn):
    """GRANT statements that rebuild the current ACL of schema `public`."""
    return sql(
        dsn,
        "SELECT coalesce(string_agg(format('GRANT %s ON SCHEMA public TO %s;', a.privilege_type,"
        " CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE quote_ident(r.rolname) END), ' '), '')"
        " FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a"
        " LEFT JOIN pg_roles r ON r.oid=a.grantee WHERE n.nspname='public'",
    )


def restore_public_grants(dsn):
    if _PUBLIC_GRANTS.get(dsn):
        sql(dsn, "SET client_min_messages=warning; " + _PUBLIC_GRANTS[dsn])


def remember_public_grants(dsn):
    if dsn not in _PUBLIC_GRANTS:
        _PUBLIC_GRANTS[dsn] = public_schema_grants(dsn)


def orphan_rows(dsn):
    """Foreign keys (child -> parent) that some row violates.

    Suites that delete under session_replication_role=replica can leave such rows;
    pg_restore of a dump holding them fails when it validates the constraint.
    """
    statements = sql(
        dsn,
        "SELECT string_agg(format('SELECT %L WHERE EXISTS (SELECT 1 FROM %s c WHERE c.%I IS NOT NULL"
        " AND NOT EXISTS (SELECT 1 FROM %s p WHERE p.%I = c.%I));', c.conrelid::regclass::text || '.' || ca.attname"
        " || ' -> ' || c.confrelid::regclass::text, c.conrelid::regclass, ca.attname,"
        " c.confrelid::regclass, pa.attname, ca.attname), ' ')"
        " FROM pg_constraint c JOIN pg_attribute ca ON ca.attrelid=c.conrelid AND ca.attnum=c.conkey[1]"
        " JOIN pg_attribute pa ON pa.attrelid=c.confrelid AND pa.attnum=c.confkey[1]"
        " WHERE c.contype='f' AND array_length(c.conkey,1)=1 AND c.conparentid=0"
        " AND c.connamespace='public'::regnamespace",
    )
    if not statements:
        return []
    r = subprocess.run(
        ["psql", clean_dsn(dsn), "-XAtq", "-v", "ON_ERROR_STOP=1"],
        env=pg_env(dsn),
        input=statements + "\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    return [line for line in r.stdout.splitlines() if line]


def reset_public_fixture(dsn):
    remember_public_grants(dsn)
    # Cleanup has no application clients. Separate transactions avoid exhausting
    # a shared server's relation-lock table on the full partitioned schema.
    phases = [
        "SELECT format('DROP EXTENSION IF EXISTS %I CASCADE;',extname) FROM pg_extension WHERE extnamespace='public'::regnamespace",
        "SELECT format('DROP %s IF EXISTS %I.%I(%s) CASCADE;',CASE p.prokind WHEN 'p' THEN 'PROCEDURE' WHEN 'a' THEN 'AGGREGATE' ELSE 'FUNCTION' END,n.nspname,p.proname,pg_get_function_identity_arguments(p.oid)) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'",
        "SELECT format('DROP TABLE IF EXISTS %I.%I CASCADE;',n.nspname,c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','f') AND NOT c.relispartition",
    ]
    for query in phases:
        statements = sql(dsn, query)
        r = subprocess.run(
            ["psql", clean_dsn(dsn), "-Xq", "-v", "ON_ERROR_STOP=1"],
            env=pg_env(dsn),
            input="SET client_min_messages=error;\n" + statements + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == 0, r.stderr
    sql(
        dsn,
        "SET client_min_messages=warning; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION pg_database_owner",
    )
    restore_public_grants(dsn)


@contextlib.contextmanager
def preserve_database(dsn, root):
    """Keep the original dump outside root so a failed restore retains it."""
    fd, name = tempfile.mkstemp(
        prefix="gofree-mctl4-original-", suffix=".dump", dir="/tmp"
    )
    os.close(fd)
    saved = Path(name)
    try:
        subprocess.run(
            ["pg_dump", "--format=custom", "--file=" + str(saved), clean_dsn(dsn)],
            env=pg_env(dsn),
            check=True,
        )
        remember_public_grants(dsn)
        orphans = orphan_rows(dsn)
    except BaseException:
        saved.unlink(missing_ok=True)
        raise
    if orphans:
        # The snapshot above could never be restored: fail before touching anything.
        saved.unlink(missing_ok=True)
        raise RuntimeError(
            "refusing to run: the database holds rows that violate foreign keys left by an "
            "earlier suite (pg_restore of its snapshot would fail): "
            + "; ".join(orphans)
        )
    try:
        yield
    finally:
        pending = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        try:
            reset_public_fixture(dsn)
            r = subprocess.run(
                [
                    "pg_restore",
                    "--exit-on-error",
                    "--dbname=" + clean_dsn(dsn),
                    str(saved),
                ],
                env=pg_env(dsn),
                capture_output=True,
                text=True,
                check=False,
            )
            if r.returncode != 0:
                restore_public_grants(dsn)
                raise RuntimeError(
                    "the preserved database could not be restored (the public schema is left "
                    "empty with its grants re-applied; snapshot retained): " + r.stderr
                )
            saved.unlink()
        except BaseException:
            print("MCTL4_RETAINED_SNAPSHOT=" + str(saved), file=sys.stderr, flush=True)
            raise
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, pending)


def canonical_snapshot(dsn):
    data = snapshot(lambda q: sql(dsn, q))
    return {
        k: sorted(v, key=lambda row: json.dumps(row, sort_keys=True))
        for k, v in sorted(data.items())
    }


def independent_archive(dsn):
    """Produce a real custom-format import without using the CLI exporter."""
    raw = subprocess.check_output(
        ["pg_dump", "--format=custom", clean_dsn(dsn)], env=pg_env(dsn)
    )
    inventory = subprocess.check_output(["pg_restore", "--list"], input=raw)
    assert raw.startswith(b"PGDMP") and b"TABLE DATA public users" in inventory
    return raw, inventory


@contextlib.contextmanager
def exclusive_database():
    if not __debug__:
        raise RuntimeError("process checks require Python assertions")
    dsn = os.environ.get("TEST_DB_DSN")
    assert dsn, "TEST_DB_DSN required"
    clean_dsn(dsn)
    with open("/tmp/gofree-mctl4-backup.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield dsn


def canonical(value):
    """The signed v1 manifest and raw config snapshots use this byte format."""
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .encode()
    )


def config_bytes(dsn):
    """Read each JSONB value as text, exactly as stored, with its encrypted bit."""
    entries = json.loads(
        sql(
            dsn,
            "SELECT json_agg(json_build_array(key,value::text,encrypted) ORDER BY key) FROM system_config",
        )
    )
    return canonical(
        {
            key: {"value": value, "encrypted": encrypted}
            for key, value, encrypted in entries
        }
    )
