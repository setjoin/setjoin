#!/usr/bin/env python3
"""Probe only the HTTP listener owned by the installer fixture's child."""

import argparse
import errno
import http.client
import io
import os
import re
import selectors
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from socket_handoff import owned_sockets

LIMIT = 64 * 1024
LOOPBACK = "127.0.0.1"
REPORT = re.compile(rb"setjoind: listening on 127\.0\.0\.1:([1-9][0-9]{0,4})")


class Failure(RuntimeError):
    """Only fixed, non-sensitive diagnostics reach the installer log."""


def listener(pid, port, *, platform=sys.platform, table=Path("/proc/net/tcp")):
    """Match ports::listens_here and reject an ambiguous listener set."""
    if platform != "linux":
        raise Failure("Linux procfs required")
    address = f"0100007F:{port:04X}"
    try:
        rows = (line.split() for line in table.read_text().splitlines())
        matches = [r for r in rows if len(r) > 3 and r[1] == address and r[3] == "0A"]
        if len(matches) != 1 or len(matches[0]) < 10:
            raise Failure("missing or ambiguous listener")
        inode = matches[0][9]
        if not re.fullmatch("[1-9][0-9]*", inode):
            raise Failure("invalid listener inode")
        if f"socket:[{inode}]" not in owned_sockets(pid):
            raise Failure("foreign listener")
        return inode
    except OSError as exc:
        raise Failure("listener ownership unavailable") from exc


class Wire(io.BytesIO):
    """HTTPResponse sees only a bounded, complete in-memory response."""

    def makefile(self, mode):
        return self

    def close(self):
        if not self.closed:
            self.consumed = self.tell()
        super().close()


def validate_reply(raw, status):
    headers, separator, body = raw.partition(b"\r\n\r\n")
    bad_lines = re.search(rb"(?<!\r)\n|\r(?!\n)", headers)
    if not separator or not headers.startswith(b"HTTP/1.1 ") or bad_lines:
        raise Failure("invalid HTTP/1.1 framing")
    wire = Wire(raw)
    try:
        with http.client.HTTPResponse(wire) as reply:
            reply.begin()
            if reply.version != 11 or reply.status != status:
                raise Failure("unexpected HTTP status")
            if "Content-Encoding" in reply.headers:
                raise Failure("unexpected content encoding")
            lengths = reply.headers.get_all("Content-Length", [])
            transfers = reply.headers.get_all("Transfer-Encoding", [])
            if reply.headers.defects or len(lengths) > 1 or len(transfers) > 1:
                raise Failure("invalid HTTP headers")
            if transfers:
                if lengths or not reply.chunked:
                    raise Failure("invalid chunk framing")
                check_chunks(body)
            elif lengths and lengths != [str(len(body))]:
                raise Failure("invalid response length")
            content = reply.read()
    except (http.client.HTTPException, ValueError) as exc:
        raise Failure("invalid HTTP response") from exc
    if wire.consumed != len(raw):
        raise Failure("trailing response bytes")
    if status == 200 and content != b"ok\n":
        raise Failure("health body mismatch")


def check_chunks(body):
    # HTTPResponse tolerates truncated trailers and skips chunk delimiters.
    # The two fixture routes emit ordinary chunks without extensions or trailers.
    pos = 0
    while True:
        end = body.find(b"\r\n", pos)
        if end < 0 or not re.fullmatch(rb"[0-9a-fA-F]{1,16}", body[pos:end]):
            raise Failure("invalid chunk size")
        size = int(body[pos:end], 16)
        pos = end + 2 + size
        if body[pos : pos + 2] != b"\r\n":
            raise Failure("invalid chunk framing")
        pos += 2
        if size == 0:
            if pos != len(body):
                raise Failure("invalid chunk termination")
            return


class Observer:
    """One deadline covers discovery and both requests, including stderr drain."""

    def __init__(self, limit):
        self.deadline = time.monotonic() + limit
        self.cancelled = self.expired = self.closing = False
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
            signal.signal(sig, self.interrupt)

    def interrupt(self, sig, _frame):
        # Never raise across Popen assignment or while reaping. A pending alarm
        # delivered after disarming cannot interrupt or invalidate cleanup.
        if sig == signal.SIGALRM:
            if not self.closing:
                self.expired = True
        else:
            self.cancelled = True

    def check(self, until):
        if self.cancelled:
            raise Failure("cancelled")
        if self.expired or time.monotonic() >= min(self.deadline, until):
            raise Failure("probe deadline exceeded")
        if self.child.poll() is not None:
            raise Failure("premature server exit")

    def events(self, until):
        self.check(until)
        data = b""
        ready = False
        wait = min(0.025, max(0, min(self.deadline, until) - time.monotonic()))
        for key, _ in self.poller.select(wait):
            if key.fileobj is self.child.stderr:
                data = os.read(key.fd, 8192)
                if not data:
                    raise Failure("server stderr closed early")
            else:
                ready = True
        self.check(until)
        return data, ready

    def port(self):
        until = time.monotonic() + 10
        left = LIMIT
        pending = b""
        while left:
            data, _ = self.events(until)
            block = data[:left]
            left -= len(block)
            *lines, pending = (pending + block).split(b"\n")
            for line in lines:
                if line.startswith(b"setjoind: listening on"):
                    match = REPORT.fullmatch(line)
                    if not match or int(match[1]) > 65535:
                        raise Failure("invalid listener announcement")
                    return int(match[1])
        raise Failure("oversized startup output")

    def request(self, path, status, port, verify):
        until = time.monotonic() + 2
        target = (LOOPBACK, port)
        message = f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        pending = memoryview(message.encode("ascii"))
        raw = bytearray()
        with socket.socket() as peer:
            peer.setblocking(False)
            verify(until)
            if peer.connect_ex(target) not in (0, errno.EINPROGRESS):
                raise Failure("loopback connect failed")
            self.poller.register(peer, selectors.EVENT_WRITE)
            try:
                while True:
                    _, ready = self.events(until)
                    if not ready:
                        continue
                    if pending:
                        if peer.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                            raise Failure("loopback connect failed")
                        if peer.getpeername() != target:
                            raise Failure("wrong loopback peer")
                        verify(until)
                        try:
                            written = peer.send(pending)
                        except BlockingIOError:
                            continue
                        if not written:
                            raise Failure("short HTTP write")
                        pending = pending[written:]
                        if not pending:
                            self.poller.modify(peer, selectors.EVENT_READ)
                        continue
                    try:
                        data = peer.recv(min(8192, LIMIT + 1 - len(raw)))
                    except BlockingIOError:
                        continue
                    if not data:
                        break
                    if len(raw) + len(data) > LIMIT:
                        raise Failure("oversized HTTP response")
                    raw.extend(data)
            finally:
                self.poller.unregister(peer)
        verify(until)
        validate_reply(bytes(raw), status)
        self.check(until)

    def run(self, child, owner):
        self.child = child
        with selectors.DefaultSelector() as self.poller:
            os.set_blocking(child.stderr.fileno(), False)
            self.poller.register(child.stderr, selectors.EVENT_READ)
            port = self.port()
            inode = owner(child.pid, port)

            def verify(until):
                self.check(until)
                if owner(child.pid, port) != inode:
                    raise Failure("listener replaced")
                self.check(until)

            self.request("/_gateway/healthz", 200, port, verify)
            self.request("/not-a-route", 404, port, verify)


def reap(child, grace):
    if child.poll() is not None:
        raise Failure("server exited before TERM")
    child.terminate()
    try:
        # Drain the private pipe while the server settles, without accumulating
        # shutdown logs. EOF leaves only the final bounded wait.
        end = time.monotonic() + grace
        with selectors.DefaultSelector() as poller:
            poller.register(child.stderr, selectors.EVENT_READ)
            while child.poll() is None and time.monotonic() < end:
                if poller.select(0.025) and not os.read(child.stderr.fileno(), 8192):
                    break
        child.wait(timeout=max(0, end - time.monotonic()))
    except (OSError, subprocess.TimeoutExpired) as exc:
        child.kill()
        child.wait(timeout=5)
        raise Failure("server required KILL") from exc
    if child.returncode == -signal.SIGTERM:
        raise Failure("unhandled SIGTERM")
    if child.returncode != 0:
        raise Failure("server shutdown failed")


def probe(command, env, *, limit=14, grace=35, owner=listener):
    if sys.platform != "linux":
        raise Failure("Linux procfs required")
    observer = Observer(limit)
    problems = []
    child = None
    try:
        signal.setitimer(signal.ITIMER_REAL, limit)
        child = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
        )
        observer.run(child, owner)
    except (Failure, OSError) as exc:
        problems.append(str(exc) if isinstance(exc, Failure) else "probe I/O failed")
    finally:
        observer.closing = True
        signal.setitimer(signal.ITIMER_REAL, 0)
        if child is not None:
            try:
                with child.stderr:
                    reap(child, grace)
            except Failure as exc:
                problems.append(str(exc))
            except (OSError, subprocess.TimeoutExpired):
                problems.append("server reap failed")
    if observer.cancelled:
        problems.append("cancelled")
    if observer.expired:
        problems.append("probe deadline exceeded")
    if problems:
        raise Failure(", ".join(dict.fromkeys(problems)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path)
    mode.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        from test_install_http_controls import self_test

        self_test(sys.modules[__name__])
        return
    binary = args.binary
    if not (binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK)):
        raise Failure("expected an absolute executable file")
    probe(
        [binary, "--subsystems=http"],
        {
            "PATH": os.environ["PATH"],
            "GATEWAY_LISTEN": "127.0.0.1:0",
            "GATEWAY_TRUSTED_PROXIES": os.environ["GATEWAY_TRUSTED_PROXIES"],
            "WORM_MODE": "",
            "LLVM_PROFILE_FILE": os.environ["LLVM_PROFILE_FILE"],
        },
    )


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        sys.exit(f"installer HTTP: {error}")
