"""Isolated systemd fixtures rendered by the production installer library."""

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(*args, **kwargs):
    return subprocess.run(
        args, check=True, capture_output=True, text=True, **kwargs
    ).stdout.strip()


def show(unit, field):
    return run("systemctl", "show", unit, "--property", field, "--value")


def write_private(path, text):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600
        ):
            raise ValueError("invalid private fixture file")
        stream.write(text)


def stage_website(directory):
    # setjoind verifies the static manifest at boot even in DB-free HTTP mode.
    web = directory / "webmail"
    (web / "_app").mkdir(parents=True)
    web.chmod(0o755)
    (web / "_app").chmod(0o755)
    manifest = {"schemaVersion": 1, "buildId": "guest", "assets": []}
    for name, body in [
        ("index.html", b"setjoind guest\n"),
        ("_app/version.json", b'{"version":"guest"}'),
    ]:
        (web / name).write_bytes(body)
        (web / name).chmod(0o644)
        manifest["assets"].append(
            {
                "path": f"/{name}",
                "identityBytes": len(body),
                "identitySha256": hashlib.sha256(body).hexdigest(),
            }
        )
    target = web / "static-representations.v1.json"
    target.write_text(json.dumps(manifest))
    target.chmod(0o644)


def render(
    directory, subsystems, http, *, https=None, federation=None, hook=None, smtp=False
):
    """Use production projections and templates, then isolate all unit names and state."""
    stage_website(directory)
    config = directory / "config.env"
    config.chmod(0o600)
    credentials = directory / "db-credentials.env"
    private = directory / "setjoind-auth.env"
    env = {
        "PATH": os.environ["PATH"],
        "INSTALL_DIR": str(directory),
        "RUNTIME_DIR": str(directory),
        "CONFIG_ENV": str(config),
        "SETJOIND_ENV": str(directory / "setjoind.env"),
        "SETJOIND_AUTH_ENV": str(private),
        "GATEWAY_LISTEN": f"127.0.0.1:{http}",
        "FEDERATION_ENABLED": "true" if federation else "false",
        "IMAP_ADDR": "",
        "IMAP_TLS_ADDR": "",
        "TLS_AUTOCERT_CACHE_DIR": str(directory / "autocert"),
    }
    if not smtp:
        env.update(
            SMTP_INBOUND_ADDR="", SMTP_INBOUND_TLS_ADDR="", SMTP_SUBMISSION_ADDR=""
        )
    if https:
        env["GATEWAY_HTTPS_LISTEN"] = f"127.0.0.1:{https}"
    if federation:
        env["FEDERATION_LISTEN_ADDR"] = f"127.0.0.1:{federation}"
    if credentials.is_symlink():
        raise ValueError("unexpected fixture credential link")
    if credentials.is_file() and subsystems != "all":
        # A protocol worker can need the connector codec, but has no auth signer.
        settings = run(
            "python3",
            str(ROOT / "deploy/scripts/yaml-config.py"),
            "env-copy",
            str(credentials),
            "DB_WORKER_DSN",
            "DB_ENCRYPTION_KEY",
            env=env,
        )
        if not settings.startswith("DB_WORKER_DSN="):
            raise ValueError("missing fixture worker setting")
        write_private(private, settings + "\n")
    run(
        "bash",
        "-euo",
        "pipefail",
        "-c",
        """
        source "$1/scripts/lib-livekit.sh"
        configure_tls_front "$CONFIG_ENV"
        if [ "$3" = http ] && tls_front_enabled "$CONFIG_ENV"; then
            # The DB-free guest exercises the HTTPS front door only. cert-monitor
            # is a DB worker on the full node, never on this HTTP-only fixture.
            tls_front_set "$CONFIG_ENV" RUST_WORKERS_ON http-tls,http-h2c
        fi
        render_setjoind_env "$SETJOIND_ENV"
        if [ -f "$2" ]; then
            if [ "$3" = all ]; then
                render_setjoind_auth_env "$SETJOIND_AUTH_ENV" "$CONFIG_ENV" "$2"
            fi
        else
            printf '# DB-free fixture\\n' > "$SETJOIND_AUTH_ENV"
            chmod 0600 "$SETJOIND_AUTH_ENV"
        fi
        render_tls_front_env "$RUNTIME_DIR/tls.env" "$CONFIG_ENV"
        render_federation_env "$RUNTIME_DIR/federation.env" "$CONFIG_ENV" "$2"
        render_smtp_env "$RUNTIME_DIR/smtp.env" "$CONFIG_ENV" "$2"
        if [ -f "$2" ]; then
            render_storage_env "$RUNTIME_DIR/storage.env" "$CONFIG_ENV"
        fi
        render_setjoind_unit "$1/setjoind.service.template" "$RUNTIME_DIR/setjoind.service"
    """,
        "render",
        str(ROOT / "deploy"),
        str(credentials),
        subsystems,
        env=env,
    )
    name = directory.name
    mapping = {
        "setjoind.service": f"{name}.service",
        "setjoind.socket": f"{name}.socket",
    }
    for file in sorted(directory.glob("setjoin-*.socket")):
        mapping[file.name] = file.name.replace("setjoin-", f"{name}-", 1)
    units = {}
    for original, target in mapping.items():
        text = (directory / original).read_text()
        for source, replacement in mapping.items():
            text = text.replace(source, replacement)
        if original.endswith(".service"):
            assert f"ExecStart={directory}/setjoind --subsystems=all\n" in text
            text = text.replace("--subsystems=all", f"--subsystems={subsystems}")
            text = text.replace("User=setjoin\n", "User=nobody\n").replace(
                "Group=setjoin\n", "Group=nogroup\n"
            )
            text = text.replace("Wants=postgresql.service\n", "").replace(
                " postgresql.service", ""
            )
            text = text.replace(
                "RuntimeDirectory=setjoin\n", f"RuntimeDirectory={name}-runtime\n"
            )
            # The fixture must neither create nor grant access to installed state.
            text = (
                "\n".join(
                    line
                    for line in text.splitlines()
                    if not line.startswith(
                        (
                            "StateDirectory=",
                            "StateDirectoryMode=",
                            "ReadWritePaths=-/var/lib/setjoin/",
                        )
                    )
                )
                + "\n"
            )
            if hook:
                text += f"\n[Service]\nExecStopPost=/bin/sh {hook}\n"
        units[target] = text
    return units


@contextmanager
def registered(units):
    """Only files created with O_EXCL in this invocation are ever removed."""
    installed = []
    print(f"Owned temporary systemd units {list(units)}", flush=True)
    try:
        for target, text in units.items():
            dest = Path("/run/systemd/system") / target
            with dest.open("x") as stream:
                installed.append(dest)
                stream.write(text)
            dest.chmod(0o644)
        run("systemctl", "daemon-reload")
        yield
    finally:
        errors = []
        for dest in sorted(installed, key=lambda p: p.suffix != ".socket"):
            try:
                run("systemctl", "stop", dest.name)
                if show(dest.name, "ActiveState") == "failed":
                    run("systemctl", "reset-failed", dest.name)
            except subprocess.CalledProcessError as exc:
                errors.append(str(exc))
            dest.unlink()
        run("systemctl", "daemon-reload")
        if errors:
            raise RuntimeError(errors)


def check_process(service):
    pid = int(show(service, "MainPID"))
    assert pid > 0
    info = Path(f"/proc/{pid}/status").read_text()
    status = dict(line.split(":", 1) for line in info.splitlines() if ":" in line)
    assert int(status["Uid"].split()[0]) != 0
    for field in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert int(status[field], 16) == 0, field
    return pid


def health(connection, timeout=12):
    connection.settimeout(timeout)
    connection.sendall(
        b"GET /_gateway/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    data = bytearray()
    while block := connection.recv(4096):
        data.extend(block)
    assert data.startswith(b"HTTP/1.1 200 ") and data.endswith(b"ok\n"), bytes(data)


def queued_restart(binary, setup=None):
    """Prove HTTP or HTTPS queuing while ExecStopPost holds the service down."""
    if os.geteuid() != 0:
        raise RuntimeError("requires root in a disposable systemd guest")
    run("systemctl", "show", "--property=Version", "--value")
    # Keep fixture executables under /opt because Ubuntu can mount /run noexec.
    with tempfile.TemporaryDirectory(prefix="setjoind-test-", dir="/opt") as folder:
        root = Path(folder)
        print(f"Owned fixture directory {root}", flush=True)
        root.chmod(0o755)
        executable = root / "setjoind"
        shutil.copyfile(binary, executable)
        executable.chmod(0o755)
        service = f"{root.name}.service"
        listener = f"{root.name}.socket"
        gate = root / "stopping"
        hook = root / "hold-stop"
        hook.write_text(
            f"for attempt in $(seq 1 300); do\n test -e '{gate}' || exit 0\n sleep 0.05\ndone\nexit 1\n"
        )
        hook.chmod(0o644)
        config = root / "config.env"
        config.write_text("")
        context = setup(root, config) if setup else None

        def response(stream, timeout=12):
            stream.settimeout(timeout)
            if context:
                with context.wrap_socket(stream, server_hostname="localhost") as tls:
                    health(tls, timeout)
            else:
                health(stream, timeout)

        with (
            socket.socket() as plain,
            socket.socket() as secure,
            socket.socket() as occupied,
        ):
            plain.bind(("127.0.0.1", 0))
            secure.bind(("127.0.0.1", 0))
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            http = plain.getsockname()
            address = secure.getsockname() if context else http
            units = render(
                root,
                "http",
                http[1],
                hook=hook,
                https=address[1] if context else None,
                federation=occupied.getsockname()[1] if context else None,
            )
            plain.close()
            secure.close()
            with registered(units):
                try:
                    listeners = [listener]
                    if context:
                        listeners.append(f"{root.name}-https.socket")
                    run("systemctl", "start", *listeners)
                    with socket.create_connection(address, timeout=10) as connection:
                        response(connection, timeout=60)
                    with ThreadPoolExecutor(max_workers=3) as pool:
                        list(
                            pool.map(
                                lambda _: run("systemctl", "start", service), range(3)
                            )
                        )
                    assert show(service, "ActiveState") == "active"
                    pid = check_process(service)
                    activation = {
                        unit: show(unit, "InvocationID") for unit in listeners
                    }
                    assert all(activation.values())
                    if context:
                        assert (
                            show(f"{root.name}-federation.socket", "ActiveState")
                            == "failed"
                        )
                        environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
                        assert f"TLS_CERT={root}/cert.pem".encode() in environ
                        keys = {item.partition(b"=")[0] for item in environ}
                        assert (
                            not {
                                b"DB_OWNER_DSN",
                                b"DB_DIRECT_OWNER_DSN",
                                b"JWT_SECRET",
                                b"S3_SECRET_KEY",
                            }
                            & keys
                        )
                    gate.touch()
                    run("systemctl", "--no-block", "restart", service)
                    deadline = time.monotonic() + 35
                    while show(service, "SubState") != "stop-post":
                        if time.monotonic() >= deadline:
                            raise AssertionError("service never reached stop-post")
                        time.sleep(0.05)
                    assert show(service, "MainPID") == "0"
                    with socket.create_connection(address, timeout=10) as queued:
                        gate.unlink()
                        response(queued)
                    next_pid = check_process(service)
                    assert next_pid != pid
                    assert activation == {
                        unit: show(unit, "InvocationID") for unit in listeners
                    }
                    with socket.create_connection(address, timeout=10) as connection:
                        response(connection)
                    print(
                        f"setjoind {'HTTPS' if context else 'HTTP'} queued restart PASS "
                        f"(PIDs {pid}, {next_pid}, socket IDs {activation})"
                    )
                finally:
                    gate.unlink(missing_ok=True)
