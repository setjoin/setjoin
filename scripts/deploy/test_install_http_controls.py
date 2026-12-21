#!/usr/bin/env python3
"""Independent process and wire controls for test-install-http.py."""

import http.client
import os
import select
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve()
if not __debug__:
    raise RuntimeError("installer controls require Python assertions")

PATHS = ("/_gateway/healthz", "/not-a-route")
SUCCESS = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n"
MISSING = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
LARGE = b"x" * 65537


def serve_once(server, path, response, mode=""):
    with server.accept()[0] as peer:
        peer.settimeout(3)
        with peer.makefile("rb") as request:
            assert request.readline() == f"GET {path} HTTP/1.1\r\n".encode()
            assert http.client.parse_headers(request)["Connection"].lower() == "close"
        if mode == "stalled":
            signal.pause()
        if mode == "cumulative":
            time.sleep(0.35)
        if mode == "trickle":
            for byte in response:
                peer.sendall(bytes([byte]))
                time.sleep(0.05)
        else:
            peer.sendall(response)


def live_peer(mode):
    def stop(_sig, _frame):
        os._exit(3 if mode == "bad-exit" else 0)

    handlers = {"ignore": signal.SIG_IGN, "unhandled": signal.SIG_DFL}
    signal.signal(signal.SIGTERM, handlers.get(mode, stop))
    if mode == "bystander":
        while ping := os.read(0, 1):
            os.write(1, ping)
        return
    if mode == "exit":
        return
    if mode == "silent":
        signal.pause()
    if mode.startswith(("report:", "eof:")):
        os.write(2, mode.split(":", 1)[1].encode())
        if mode.startswith("report:"):
            signal.pause()
        return
    if mode == "overflow":
        os.write(2, LARGE)
        signal.pause()
    if mode.startswith("foreign:"):
        address = f"127.0.0.1:{mode[8:]}"
        print(f"setjoind: listening on {address}", file=sys.stderr, flush=True)
        signal.pause()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        print(f"setjoind: listening on 127.0.0.1:{port}", file=sys.stderr, flush=True)
        if mode == "exit-after-report":
            return
        if mode == "flood":
            os.write(2, LARGE * 4)
        if mode == "cancel":
            HERE.with_suffix(".ready").write_text(f"{os.getpid()} {os.getppid()}")
            signal.pause()
        response = {
            "oversized": SUCCESS + LARGE,
            "headers": b"HTTP/1.1 200 OK\r\nX: " + LARGE,
            "chunks": CHUNKED + b"3;" + LARGE,
            "partial": SUCCESS[:-1],
            "bad-body": SUCCESS[:-3] + b"no\n",
            "redirect": SUCCESS.replace(b"200 OK", b"302 Found"),
            "encoded-health": SUCCESS.replace(
                b"200 OK", b"200 OK\r\nContent-Encoding: gzip"
            ),
        }.get(mode, SUCCESS)
        try:
            serve_once(server, PATHS[0], response, mode)
            second = SUCCESS if mode == "wrong-404" else MISSING
            if mode == "encoded-404":
                second = MISSING.replace(b"Found", b"Found\r\nContent-Encoding: gzip")
            serve_once(server, PATHS[1], second, mode)
        except (BrokenPipeError, ConnectionResetError):
            pass
        signal.pause()


def foreign_peer(channel):
    # Independently serve the two valid routes, then count every raw byte in a
    # separate observation window, even if the request is truncated or invalid.
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        channel.sendall(server.getsockname()[1].to_bytes(2, "big"))
        serve_once(server, PATHS[0], SUCCESS)
        serve_once(server, PATHS[1], MISSING)
        channel.sendall(b"R")
        received = 0
        while True:
            readable, _, _ = select.select([server, channel], [], [], 10)
            if server in readable:
                with server.accept()[0] as peer:
                    peer.settimeout(2)
                    while block := peer.recv(8192):
                        received += len(block)
            else:
                assert channel in readable and channel.recv(1) == b"?"
                channel.sendall(str(received).encode())
                return


def stop_if_running(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=45)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
            raise


def check_foreign(reject):
    channel, remote = socket.socketpair()
    with channel, remote:
        channel.settimeout(10)
        fd = remote.fileno()
        peer = subprocess.Popen(
            [sys.executable, "-B", HERE, "--foreign", str(fd)], pass_fds=(fd,)
        )
        try:
            port = int.from_bytes(channel.recv(2, socket.MSG_WAITALL), "big")
            for path, status in zip(PATHS, (200, 404)):
                client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    client.request("GET", path, headers={"Connection": "close"})
                    response = client.getresponse()
                    assert response.status == status
                    assert response.read() == (b"ok\n" if status == 200 else b"")
                finally:
                    client.close()
            assert channel.recv(1) == b"R"
            reject(f"foreign:{port}", "foreign listener")
            # Also simulate an ownership change between connect and send.
            ids = iter(("original", "original", "replacement"))
            reject(f"foreign:{port}", "listener replaced", owner=lambda *_: next(ids))
            channel.sendall(b"?")
            assert channel.recv(16) == b"0"
            assert peer.wait(timeout=5) == 0
        finally:
            stop_if_running(peer)


def self_test(helper):
    def check_failure(reason, action):
        try:
            action()
        except helper.Failure as exc:
            if not any(part in str(exc) for part in reason.split("|")):
                raise AssertionError((reason, str(exc))) from exc
        else:
            raise AssertionError(f"expected {reason}")

    def probe(mode, **kwargs):
        helper.probe(
            [sys.executable, "-B", HERE, "--peer", mode],
            {"PATH": os.environ["PATH"]},
            **kwargs,
        )

    def reject(mode, reason, **kwargs):
        check_failure(reason, lambda: probe(mode, **kwargs))

    probe("flood")
    check_foreign(reject)
    early = "server stderr closed early|premature server exit"
    reject("exit", early)
    reject("exit-after-report", early + "|listener|server exited before TERM")
    reject("silent", "deadline", limit=0.4)
    reject("overflow", "oversized startup output")
    for port in ("0", "-1", "+80", "080", "65536", "8x", "9 "):
        reject(f"report:setjoind: listening on 127.0.0.1:{port}\n", "invalid listener")
    reject("report:setjoind: listening on 0.0.0.0:1234\n", "invalid listener")
    reject("eof:setjoind: auth listening on 127.0.0.1:1\n", early)
    reject("eof:setjoind: listening on 127.0.0.1:1", early)
    for mode in ("oversized", "headers", "chunks"):
        reject(mode, "oversized HTTP")
    for mode in ("stalled", "trickle", "cumulative"):
        start = time.monotonic()
        reject(mode, "deadline", limit=0.6)
        assert time.monotonic() - start < 2
    reject("partial", "invalid response length")
    reject("bad-body", "health body mismatch")
    reject("redirect", "unexpected HTTP status")
    reject("wrong-404", "unexpected HTTP status")
    reject("encoded-health", "unexpected content encoding")
    reject("encoded-404", "unexpected content encoding")
    reject("bad-exit", "server shutdown failed")
    reject("unhandled", "unhandled SIGTERM")
    reject("ignore", "server required KILL", grace=0.25)
    helper.validate_reply(CHUNKED + b"3\r\nok\n\r\n0\r\n\r\n", 200)
    for raw in (
        b"HTTP/1.0 200 OK\r\n\r\nok\n",
        SUCCESS.replace(b"Length: 3", b"Length: 3\r\nContent-Length: 3"),
        CHUNKED + b"3\r\nok\n\r\n",
        CHUNKED + b"Oops\r\n0\r\n\r\n",
        CHUNKED + b"3\r\nok\nxx0\r\n\r\n",
        CHUNKED + b"3\r\nok\n\r\n0\r\n\r\n" + MISSING,
    ):
        check_failure("invalid", lambda raw=raw: helper.validate_reply(raw, 200))

    with tempfile.TemporaryDirectory() as tmp:
        table = Path(tmp) / "tcp"

        def lookup(platform="linux"):
            return helper.listener(os.getpid(), 80, platform=platform, table=table)

        check_failure("Linux procfs", lambda: lookup("unsupported"))
        check_failure("ownership unavailable", lookup)
        row = "0: 0100007F:0050 x 0A x x x x x 123\n"
        for text in ("bad", row + row, row.replace("0A", "01")):
            table.write_text(text)
            check_failure("missing or ambiguous", lookup)
        table.write_text(row)
        with patch.object(helper, "owned_sockets", side_effect=PermissionError):
            check_failure("ownership unavailable", lookup)

    def alarm(pid, port):
        signal.raise_signal(signal.SIGALRM)
        return helper.listener(pid, port)

    reject("ok", "deadline", owner=alarm)
    reap = helper.reap

    def late_alarm(child, grace):
        signal.raise_signal(signal.SIGALRM)
        reap(child, grace)

    with patch.object(helper, "reap", late_alarm):
        probe("ok")
    print("installer HTTP controls: PASS")


@contextmanager
def unrelated_peer(fake):
    # Same executable, independent parent. It must answer before and after
    # cancellation of the installer and its entire child chain.
    peer = subprocess.Popen(
        [fake, "--peer", "bystander"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env={"PATH": os.environ["PATH"]},
    )

    def ping():
        assert peer.poll() is None
        peer.stdin.write(b"?")
        peer.stdin.flush()
        assert select.select([peer.stdout], [], [], 3)[0]
        assert peer.stdout.read(1) == b"?"

    try:
        ping()
        yield
        ping()
    finally:
        stop_if_running(peer)
        peer.stdin.close()
        peer.stdout.close()


def check_shell(binary):
    script = HERE.parents[2] / "deploy/scripts/test-install-front-door.sh"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fake = root / "--test server"
        fake.write_bytes(HERE.read_bytes())
        fake.chmod(0o700)
        env = dict(os.environ, TMPDIR=tmp, SETJOIND_BIN=str(binary))
        env["REQUIRE_SYSTEMD"] = "0"
        (root / "nonexec").touch()
        shadow = root / "bin"
        shadow.mkdir()
        (shadow / "missing").symlink_to(binary)
        env["PATH"] = str(shadow) + os.pathsep + env["PATH"]
        for bad, reason in (
            (".", b"not an executable file"),
            ("nonexec", b"not an executable file"),
            ("missing", b"missing server binary"),
            ("--self-test", b"missing server binary"),
        ):
            cmd = ["bash", script, bad]
            result = subprocess.run(
                cmd, cwd=root, env=env, capture_output=True, timeout=20, check=False
            )
            assert result.returncode != 0 and reason in result.stderr
        for sig in (signal.SIGINT, signal.SIGTERM):
            marker = fake.with_suffix(".ready")
            cmd = ["bash", script, fake.name]
            with unrelated_peer(fake):
                child = subprocess.Popen(
                    cmd, env=env, cwd=root, stdout=subprocess.DEVNULL
                )
                try:
                    end = time.monotonic() + 15
                    while time.monotonic() < end:
                        assert child.poll() is None
                        if marker.exists() and len(marker.read_text().split()) == 2:
                            break
                        time.sleep(0.025)
                    pids = marker.read_text().split()
                    assert len(pids) == 2
                    child.send_signal(sig)
                    assert child.wait(timeout=10) == 128 + sig
                    assert all(not Path(f"/proc/{pid}").exists() for pid in pids)
                    assert not list(root.glob("gofree-t13-front-door.*"))
                    marker.unlink()
                finally:
                    stop_if_running(child)

        # Substitute only the helper invocation. All rendering still uses the
        # real interpreter and the normal shell EXIT cleanup must run once.
        shim = shadow / "python3"
        shim.write_text(
            "#!/bin/sh\n"
            'case "$2" in */test-install-http.py) echo injected >&2; exit 37;; esac\n'
            f'exec {shlex.quote(sys.executable)} "$@"\n'
        )
        shim.chmod(0o700)
        result = subprocess.run(
            ["bash", script, fake.name],
            cwd=root,
            env=env,
            capture_output=True,
            timeout=20,
            check=False,
        )
        assert result.returncode == 37 and b"injected" in result.stderr
        assert b"not a child" not in result.stderr
        assert b"install front door: PASS" not in result.stdout
        assert not list(root.glob("gofree-t13-front-door.*"))
    print("installer HTTP shell cancellation: PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["--subsystems=http"]:
        assert os.environ["GATEWAY_LISTEN"] == "127.0.0.1:0"
        assert os.environ["GATEWAY_TRUSTED_PROXIES"] == "127.0.0.1"
        assert os.environ["WORM_MODE"] == ""
        assert os.environ["LLVM_PROFILE_FILE"].endswith("/door-%p.profraw")
        assert set(os.environ) <= {
            "GATEWAY_LISTEN",
            "GATEWAY_TRUSTED_PROXIES",
            "WORM_MODE",
            "LLVM_PROFILE_FILE",
            "PATH",
            "LC_CTYPE",
        }
        live_peer("cancel")
    elif sys.argv[1] == "--peer":
        live_peer(sys.argv[2])
    elif sys.argv[1] == "--foreign":
        with socket.socket(fileno=int(sys.argv[2])) as control:
            foreign_peer(control)
    elif sys.argv[1] == "--check-shell":
        check_shell(Path(sys.argv[2]).resolve(strict=True))
    else:
        raise SystemExit("unknown installer HTTP control")
