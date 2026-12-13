"""ARCH-042 additive restart checks shared by local and systemd fixtures."""

import http.client
import json
import os
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

from systemd_fixture import health

CATALOG = (
    "http",
    "https",
    "imap",
    "imaps",
    "smtp",
    "smtps",
    "submission",
    "federation",
)


def descriptors(pid, ports):
    """Check the original launch environment without logging service settings."""
    proc = Path(f"/proc/{pid}")
    data = (proc / "environ").read_bytes().split(b"\0")
    activation = dict(
        item.split(b"=", 1)
        for item in data
        if item.startswith((b"LISTEN_PID=", b"LISTEN_FDS=", b"LISTEN_FDNAMES="))
    )
    assert int(activation[b"LISTEN_PID"]) == pid
    assert int(activation[b"LISTEN_FDS"]) == len(ports)
    names = activation[b"LISTEN_FDNAMES"].decode().split(":")
    assert sorted(names) == sorted(ports), "wrong activated listener set"
    sockets = {
        name: os.readlink(proc / "fd" / str(fd)) for fd, name in enumerate(names, 3)
    }
    assert all(value.startswith("socket:[") for value in sockets.values())
    assert len(set(sockets.values())) == len(names)
    return sockets


def owned_sockets(pid):
    sockets = set()
    for path in Path(f"/proc/{pid}/fd").iterdir():
        try:
            sockets.add(os.readlink(path))
        except FileNotFoundError:
            # Unrelated files may close during directory iteration.
            continue
    return sockets


def federation_hello(stream):
    # Read-only exchange from the native federation oracle, no mailbox writes.
    hello = b'{"kind":"hello","payload":{"fromDomain":"alpha.test","ver":1}}'
    stream.sendall(struct.pack("!I", len(hello)) + hello)
    with stream.makefile("rb") as reader:
        size = struct.unpack("!I", reader.read(4))[0]
        assert 0 < size <= 16384
        response = reader.read(size)
        assert len(response) == size
        assert json.loads(response) == {
            "kind": "hello",
            "payload": {"fromDomain": "zulu.test", "ver": 1, "resumeFromSeq": 0},
        }


def mail_noop(name, stream):
    with stream.makefile("rb") as reader:
        greeting = reader.readline(4096)
        if name in ("imap", "imaps"):
            assert greeting.startswith(b"* OK [CAPABILITY "), name
            stream.sendall(b"a NOOP\r\n")
            assert reader.readline(4096) == b"a OK NOOP completed\r\n", name
        else:
            suffix = b" submission ready" if name == "submission" else b""
            assert greeting == b"220 mailserver ESMTP" + suffix + b"\r\n", name
            stream.sendall(b"NOOP\r\n")
            assert reader.readline(4096) == b"250 OK\r\n", name


class Traffic:
    """Use only an explicitly supplied loopback catalog and fixture trust roots."""

    def __init__(self, ports, tls_ca, peer_dir):
        if not __debug__:
            raise RuntimeError("handoff checks require assertions enabled")
        assert "http" in ports and set(ports) <= set(CATALOG)
        assert all(0 < port < 65536 for port in ports.values())
        assert len(set(ports.values())) == len(ports)
        self.ports = ports
        self.attempted = dict.fromkeys(ports, 0)
        self.refused = 0
        self.lock = threading.Lock()
        self.tls = {}
        if {"https", "imaps", "smtps"}.intersection(ports):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=tls_ca)
            for name in ("https", "imaps", "smtps"):
                self.tls[name] = (context, "localhost")
        if "federation" in ports:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_verify_locations(cafile=peer_dir / "ca-zulu.crt")
            context.load_cert_chain(peer_dir / "alpha.crt", peer_dir / "alpha.key")
            self.tls["federation"] = (context, "zulu.test")

    def connect(self, name):
        # No retries. A single refused or timed-out connection fails the run.
        with self.lock:
            self.attempted[name] += 1
        try:
            return socket.create_connection(("127.0.0.1", self.ports[name]), timeout=10)
        except ConnectionRefusedError:
            with self.lock:
                self.refused += 1
                print(
                    f"{name}: refused={self.refused} attempted={self.attempted}",
                    flush=True,
                )
            raise

    @contextmanager
    def stream(self, name, conn):
        with conn:
            conn.settimeout(60)
            if name in self.tls:
                context, host = self.tls[name]
                with context.wrap_socket(conn, server_hostname=host) as tls:
                    yield tls
            else:
                yield conn

    def exchange(self, name, conn):
        with self.stream(name, conn) as stream:
            if name in ("http", "https"):
                health(stream, 60)
            elif name == "federation":
                federation_hello(stream)
            else:
                mail_noop(name, stream)

    def batch(self, pool, stack):
        # Connect every socket before allowing a replacement to start. A
        # successful TCP handshake alone is not a successful protocol exchange.
        return {
            name: pool.submit(
                self.exchange, name, stack.enter_context(self.connect(name))
            )
            for name in self.ports
        }

    @contextmanager
    def pending(self, name):
        # 100 Continue proves the old process is reading this request. An
        # incomplete document is rejected before device verification or writes.
        with self.stream(name, self.connect(name)) as stream:
            stream.sendall(
                b"POST /api/telemetry HTTP/1.1\r\nHost: localhost\r\n"
                b"Content-Type: application/json\r\nContent-Length: 1\r\n"
                b"Expect: 100-continue\r\nConnection: close\r\n\r\n"
            )
            with stream.makefile("rb") as reader:
                status = reader.readline(512).lower()
                assert status == b"http/1.1 100 continue\r\n", (name, status)
                assert reader.readline(512) == b"\r\n", name
            yield stream


@contextmanager
def in_flight(traffic, pool, completed):
    """Keep accepted requests open across unpacking, even on a slow guest.

    Stagger two requests per front door. Each must finish inside the HTTP
    server's 30-second read budget. One stays active across each rotation.
    """
    names = set(traffic.ports) & {"http", "https"}
    active = {name: 0 for name in names}
    lock = threading.Lock()
    release = threading.Event()

    def hold(name, delay):
        if release.wait(delay):
            return 0
        count = 0
        while not release.is_set():
            with traffic.pending(name) as stream:
                with lock:
                    active[name] += 1
                release.wait(16)
                with lock:
                    active[name] -= 1
                stream.sendall(b"{")
                with http.client.HTTPResponse(stream) as response:
                    response.begin()
                    assert response.status == 400, (name, response.status)
                    assert b"invalid JSON" in response.read(), name
            count += 1
        return count

    requests = [
        (name, pool.submit(hold, name, delay)) for name in names for delay in (0, 8)
    ]

    def check():
        for _, future in requests:
            if future.done():
                future.result()
        with lock:
            return active.copy()

    try:
        while not all(check().values()):
            time.sleep(0.01)
        yield check
        assert all(check().values()), "lost the in-flight request during handoff"
    finally:
        release.set()
        completed.extend(requests)


def exercise(traffic, manager, *, staged=False):
    """Manager retains the listeners and runs exactly one package transaction."""
    old = manager.pid()
    original = descriptors(old, traffic.ports)
    held = set(original.values())
    assert held <= owned_sockets(manager.owner)
    completed = {name: 0 for name in traffic.ports}
    stop = threading.Event()

    def sample(name):
        # Continue fresh exchanges throughout slow package transactions.
        # Keep SMTP and SMTPS below their shared 20/minute admission budget.
        interval = 0.5 if name in ("http", "https") else 3
        if name in ("smtp", "smtps"):
            interval = 20
        count = 0
        while not stop.wait(interval):
            traffic.exchange(name, traffic.connect(name))
            count += 1
        return count

    def verify(batch):
        for name, future in batch.items():
            future.result()
            completed[name] += 1

    pending = []
    with (
        ThreadPoolExecutor(max_workers=2 * len(traffic.ports) + 4) as pool,
        ExitStack() as stack,
    ):
        verify(traffic.batch(pool, stack))
        stack.callback(stop.set)
        samples = {name: pool.submit(sample, name) for name in traffic.ports}
        with in_flight(traffic, pool, pending) as active:
            manager.start()
            if staged:
                manager.finish()
                assert manager.pid() == old, "staging restarted the service"
                assert descriptors(old, traffic.ports) == original
            else:
                # The active requests keep the old process alive while the
                # listener copies are dropped. PID 1 must still own them all.
                deadline = time.monotonic() + 600
                while held & owned_sockets(old):
                    manager.check()
                    active()
                    if time.monotonic() >= deadline:
                        raise AssertionError("listeners still held by old process")
                    time.sleep(0.05)
                assert held <= owned_sockets(manager.owner)
            at_handoff = active()
            assert all(at_handoff.values()), "requests must stay active through handoff"
            queued = traffic.batch(pool, stack)
            if not staged:
                assert held.isdisjoint(owned_sockets(old))
                assert all(not future.done() for future in queued.values())
        if not staged:
            manager.finish()
        drained = {}
        for name, future in pending:
            drained[name] = drained.get(name, 0) + future.result()
        assert all(drained.values())
        verify(queued)
        new = manager.pid()
        assert (old == new) == staged
        assert descriptors(new, traffic.ports) == original
        assert held <= owned_sockets(manager.owner)
        verify(traffic.batch(pool, stack))
        stop.set()
        sampled = {name: future.result() for name, future in samples.items()}
    assert all(count == 3 for count in completed.values())
    assert all(
        total == completed[name] + sampled[name] + drained.get(name, 0)
        for name, total in traffic.attempted.items()
    ), "not every attempted connection was verified"
    print(
        json.dumps(
            {
                "oldPid": old,
                "newPid": new,
                "ownerPid": manager.owner,
                "sockets": original,
                "staged": staged,
                "completed": completed,
                "sampled": sampled,
                "activeAtHandoff": at_handoff,
                "bodiesCompleted": drained,
                "attempted": traffic.attempted,
                "refused": traffic.refused,
            }
        ),
        flush=True,
    )
