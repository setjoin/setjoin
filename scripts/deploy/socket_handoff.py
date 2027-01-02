"""ARCH-042 additive restart checks shared by local and systemd fixtures."""

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path

from systemd_fixture import health

CONNECT_TIMEOUT = 10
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
            return socket.create_connection(
                ("127.0.0.1", self.ports[name]), timeout=CONNECT_TIMEOUT
            )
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
                b"POST /device/checkin HTTP/1.1\r\nHost: localhost\r\n"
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
                    assert b"device_id is required" in response.read(), name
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


_WS_MAGIC = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _origin_header(traffic, name):
    scheme = "https" if name == "https" else "http"
    return (
        f"127.0.0.1:{traffic.ports[name]}",
        f"{scheme}://127.0.0.1:{traffic.ports[name]}",
    )


def _recv_exact(sock, buf, size):
    while len(buf) < size:
        chunk = sock.recv(max(4096, size - len(buf)))
        if not chunk:
            raise EOFError("unexpected EOF on stream")
        buf.extend(chunk)
    out = bytes(buf[:size])
    del buf[:size]
    return out


def _http_json(
    traffic, name, method, path, *, body=None, token=None, headers=None, connected=None
):
    host, origin = _origin_header(traffic, name)
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    req = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        f"Origin: {origin}",
        "Connection: close",
    ]
    if token:
        req.append(f"Authorization: Bearer {token}")
    if body is not None:
        req.append("Content-Type: application/json")
        req.append(f"Content-Length: {len(raw)}")
    for k, v in (headers or {}).items():
        req.append(f"{k}: {v}")
    payload = ("\r\n".join(req) + "\r\n\r\n").encode("ascii") + raw
    with traffic.stream(name, traffic.connect(name)) as stream:
        if connected is not None:
            # A cancelled latch rejects a late connection before it can send.
            connected.set_result(None)
        stream.sendall(payload)
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            data = response.read()
            hdrs = {k.lower(): v for k, v in response.getheaders()}
            parsed = json.loads(data.decode("utf-8")) if data.strip() else None
            return response.status, hdrs, parsed


class _WsClient:
    """Minimal RFC 6455 WebSocket client over Traffic.connect/stream."""

    @staticmethod
    def _open_handshake(traffic, name, path, token):
        host, origin = _origin_header(traffic, name)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1(key.encode("ascii") + _WS_MAGIC).digest()
        ).decode("ascii")
        conn = traffic.connect(name)
        cm = traffic.stream(name, conn)
        sock = cm.__enter__()
        buf = bytearray()
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Origin: {origin}\r\n"
            f"Cookie: access_token={token}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        try:
            sock.sendall(handshake)
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise EOFError("WebSocket handshake interrupted")
                buf.extend(chunk)
        except Exception:
            cm.__exit__(None, None, None)
            raise
        head_end = buf.index(b"\r\n\r\n")
        head = buf[:head_end].decode("latin-1")
        del buf[: head_end + 4]
        return cm, sock, buf, head.split("\r\n"), expected_accept

    @classmethod
    def probe_status(cls, traffic, name, path, token):
        cm, _sock, _buf, lines, _ = cls._open_handshake(traffic, name, path, token)
        cm.__exit__(None, None, None)
        return lines[0]

    def __init__(self, traffic, name, path, token):
        self._cm, self._sock, self._buf, lines, expected_accept = self._open_handshake(
            traffic, name, path, token
        )
        assert lines[0].startswith("HTTP/1.1 101 "), lines[0]
        hdrs = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        assert hdrs.get("sec-websocket-accept") == expected_accept, hdrs

    def _send_frame(self, opcode, payload):
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def send_json(self, obj):
        self._send_frame(0x1, json.dumps(obj).encode("utf-8"))

    def recv_json(self, timeout=15):
        deadline = time.monotonic() + timeout
        fragmented = bytearray()
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("timed out waiting for WebSocket frame")
            self._sock.settimeout(rem)
            try:
                b0, b1 = _recv_exact(self._sock, self._buf, 2)
            except EOFError:
                return None
            opcode = b0 & 0x0F
            fin = bool(b0 & 0x80)
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", _recv_exact(self._sock, self._buf, 2))[0]
            elif length == 127:
                length = struct.unpack("!Q", _recv_exact(self._sock, self._buf, 8))[0]
            mask_key = _recv_exact(self._sock, self._buf, 4) if masked else b""
            data = _recv_exact(self._sock, self._buf, length) if length else b""
            if masked:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                return None
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x0, 0x1):
                fragmented.extend(data)
                if fin:
                    out = json.loads(fragmented.decode("utf-8"))
                    fragmented.clear()
                    return out

    def wait_for(self, predicate, timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError("missing expected WebSocket frame")
            frame = self.recv_json(rem)
            assert frame is not None, "WebSocket closed before expected frame arrived"
            if predicate(frame):
                return frame

    def attach(self, scopes, request_id):
        self.send_json({"@type": "ScopeAttach", "id": request_id, "scopes": scopes})
        return self.wait_for(
            lambda f: (
                f.get("@type") == "ScopeAttachResponse"
                and f.get("requestId") == request_id
            )
        )

    def drain_until_closed(self, timeout=45):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                frame = self.recv_json(max(0.2, deadline - time.monotonic()))
            except (EOFError, ConnectionResetError, BrokenPipeError, OSError):
                return
            if frame is None:
                return
        raise AssertionError("WebSocket stream stayed open after old process exited")

    def close(self):
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self._cm.__exit__(None, None, None)
        except OSError:
            pass


class _SseClient:
    """Minimal chunked SSE client over Traffic.connect/stream."""

    def __init__(self, traffic, name, path, token, last_event_id=None):
        host, origin = _origin_header(traffic, name)
        req = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}",
            f"Origin: {origin}",
            f"Authorization: Bearer {token}",
            "Accept: text/event-stream",
            "Connection: close",
        ]
        if last_event_id:
            req.append(f"Last-Event-ID: {last_event_id}")
        self._conn = traffic.connect(name)
        self._cm = traffic.stream(name, self._conn)
        self._sock = self._cm.__enter__()
        self._sock.sendall(("\r\n".join(req) + "\r\n\r\n").encode("ascii"))
        self._resp = http.client.HTTPResponse(self._sock)
        self._resp.begin()
        self.status = self._resp.status
        self.headers = {k.lower(): v for k, v in self._resp.getheaders()}
        self._buf = bytearray()

    def _read_chunk(self):
        data = self._resp.read1(4096)
        if not data:
            raise EOFError("SSE stream closed")
        self._buf.extend(data)

    def next_event(self, timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError("timed out waiting for SSE event")
            self._sock.settimeout(rem)
            raw = bytes(self._buf)
            sep = raw.find(b"\n\n")
            if sep == -1:
                try:
                    self._read_chunk()
                except EOFError:
                    return None
                continue
            block = raw[:sep].decode("utf-8")
            del self._buf[: sep + 2]
            event_name, event_id, data_lines = None, None, []
            for line in block.splitlines():
                if not line or line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event_name = line[6:].strip()
                elif line.startswith("id:"):
                    event_id = line[3:].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[5:].strip())
            if event_name or data_lines:
                payload = json.loads("\n".join(data_lines)) if data_lines else None
                return event_name, event_id, payload

    def wait_for(self, predicate, timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError("missing expected SSE event")
            ev = self.next_event(rem)
            assert ev is not None, "SSE stream closed before expected event arrived"
            if predicate(*ev):
                return ev

    def drain_until_closed(self, timeout=45):
        deadline = time.monotonic() + timeout
        self._sock.settimeout(5)
        while time.monotonic() < deadline:
            try:
                if not self._resp.read1(4096):
                    return
            except socket.timeout:  # noqa: UP041 - distinct from TimeoutError on Python 3.9
                continue
            except (
                EOFError,
                ConnectionResetError,
                BrokenPipeError,
                OSError,
                http.client.HTTPException,
            ):
                return
        raise AssertionError("SSE stream stayed open after old process exited")

    def close(self):
        try:
            with suppress(OSError, http.client.HTTPException):
                self._resp.close()
        finally:
            with suppress(OSError):
                self._cm.__exit__(None, None, None)


class SyncContinuity:
    """Verify authenticated member and mailbox-less guest SSE/WS sync across handoff."""

    def __init__(
        self, member_email, member_password, guest_email, guest_password, guest_user_id
    ):
        self.member_creds = {"email": member_email, "password": member_password}
        self.guest_creds = {"email": guest_email, "password": guest_password}
        self.guest_user_id = int(guest_user_id)
        self.scheme = "http"
        self.channel_id = None
        self.member_token = None
        self.guest_token = None
        self.ws_member = None
        self.sse_guest = None
        self.sse_member = None
        self.sse_id = None
        self.msg1 = None
        self.msg2 = None
        self.msg3 = None
        self.connections = 0
        self.wakeups = {
            "memberBefore": 0,
            "guestBefore": 0,
            "memberAfter": 0,
            "guestAfter": 0,
        }
        self.guest_mailbox_denied = False
        self.sse_reconnected = False

    def _connect(self, traffic):
        self.connections += 1
        return traffic.connect(self.scheme)

    def _http(self, traffic, method, path, *, body=None, token=None, connected=None):
        self.connections += 1
        return _http_json(
            traffic,
            self.scheme,
            method,
            path,
            body=body,
            token=token,
            connected=connected,
        )

    def _ws(self, traffic, token):
        self.connections += 1
        return _WsClient(traffic, self.scheme, "/jmap/ws", token)

    def _ws_status(self, traffic, token):
        self.connections += 1
        return _WsClient.probe_status(traffic, self.scheme, "/jmap/ws", token)

    def _sse(self, traffic, path, token, last_event_id=None):
        self.connections += 1
        return _SseClient(
            traffic, self.scheme, path, token, last_event_id=last_event_id
        )

    def _login(self, traffic, creds):
        status, _, doc = self._http(traffic, "POST", "/auth/login", body=creds)
        assert status == 200 and doc and doc.get("access_token"), (status, doc)
        return doc["access_token"]

    def _post_message(self, traffic, label, *, connected=None):
        status, _, doc = self._http(
            traffic,
            "POST",
            f"/api/chat/channels/{self.channel_id}/messages",
            body={"body": label},
            token=self.member_token,
            connected=connected,
        )
        assert status in (200, 201) and doc and "seq" in doc, (status, doc)
        return int(doc["messageId"]), int(doc["seq"])

    def _since(self, traffic, token, seq):
        status, hdrs, doc = self._http(
            traffic,
            "GET",
            f"/api/chat/channels/{self.channel_id}/messages/since?seq={seq}",
            token=token,
        )
        assert status == 200 and isinstance(doc, list), (status, doc)
        cursor = int(hdrs["x-setjoin-chat-cursor"])
        return cursor, [(int(row["messageId"]), int(row["seq"])) for row in doc]

    def _wait_channel_wakeup(self, ws):
        target = str(self.channel_id)
        return ws.wait_for(
            lambda f: (
                f.get("@type") == "SyncWakeup"
                and (f.get("event") or {}).get("scopeKind") == "channel"
                and (f.get("event") or {}).get("scopeId") == target
            )
        )

    def _wait_sse_channel_wakeup(self, sse):
        target = str(self.channel_id)
        return sse.wait_for(
            lambda name, _eid, data: (
                name == "sync_wakeup"
                and isinstance(data, dict)
                and data.get("scopeKind") == "channel"
                and data.get("scopeId") == target
            )
        )

    def before_handoff(self, traffic):
        self.member_token = self._login(traffic, self.member_creds)
        self.guest_token = self._login(traffic, self.guest_creds)
        status, _, created = self._http(
            traffic,
            "POST",
            "/api/chat/channels",
            body={
                "name": f"handoff-sync-{os.getpid()}-{int(time.time())}",
                "visibility": "private",
            },
            token=self.member_token,
        )
        assert status == 201 and created and "channelId" in created, (status, created)
        self.channel_id = int(created["channelId"])
        m_status, _, _ = self._http(
            traffic,
            "POST",
            f"/api/chat/channels/{self.channel_id}/members",
            body={"userId": self.guest_user_id},
            token=self.member_token,
        )
        assert m_status in (200, 201, 204), m_status

        scope = [{"scopeKind": "channel", "scopeId": str(self.channel_id)}]
        self.ws_member = self._ws(traffic, self.member_token)
        m_ack = self.ws_member.attach(scope, "m-1")
        assert m_ack.get("attached") == scope and not m_ack.get("denied"), m_ack

        guest_ws_status = self._ws_status(traffic, self.guest_token)
        assert guest_ws_status.startswith("HTTP/1.1 403 "), guest_ws_status
        self.guest_mailbox_denied = True

        self.sse_guest = self._sse(
            traffic, "/jmap/eventsource?types=*&ping=5", self.guest_token
        )
        assert self.sse_guest.status == 200, self.sse_guest.status
        time.sleep(0.25)

        self.sse_member = self._sse(
            traffic, "/jmap/eventsource?types=*&ping=5", self.member_token
        )
        assert self.sse_member.status == 200, self.sse_member.status
        ev = self.sse_member.next_event()
        assert ev and ev[0] == "state" and isinstance(ev[2], dict), ev
        self.sse_id = ev[1]

        self.msg1 = self._post_message(traffic, "before-handoff")
        self._wait_channel_wakeup(self.ws_member)
        self.wakeups["memberBefore"] += 1
        self._wait_sse_channel_wakeup(self.sse_guest)
        self.wakeups["guestBefore"] += 1

    def commit_during_handoff(self, traffic, *, connected=None):
        self.msg2 = self._post_message(traffic, "during-handoff", connected=connected)
        assert self.msg2[1] > self.msg1[1]

    def after_handoff(self, traffic, staged):
        try:
            scope = [{"scopeKind": "channel", "scopeId": str(self.channel_id)}]
            if not staged:
                self.ws_member.drain_until_closed()
                self.ws_member.close()
                self.sse_guest.drain_until_closed()
                self.sse_guest.close()
                self.sse_member.drain_until_closed()
                self.sse_member.close()
                self.ws_member = self._ws(traffic, self.member_token)
                m_ack = self.ws_member.attach(scope, "m-2")
                assert m_ack.get("attached") == scope and not m_ack.get("denied"), m_ack
                self.sse_guest = self._sse(
                    traffic, "/jmap/eventsource?types=*&ping=5", self.guest_token
                )
                assert self.sse_guest.status == 200, self.sse_guest.status
                time.sleep(0.25)
                self.sse_member = self._sse(
                    traffic,
                    "/jmap/eventsource?types=*&ping=5&closeafter=state",
                    self.member_token,
                    last_event_id=self.sse_id,
                )
                assert self.sse_member.status == 200, self.sse_member.status
                ev2 = self.sse_member.next_event()
                assert ev2 and ev2[0] == "state", ev2
                self.sse_reconnected = True
            else:
                self.sse_member.close()

            for token in (self.member_token, self.guest_token):
                cursor, rows = self._since(traffic, token, self.msg1[1])
                assert rows == [self.msg2], (rows, self.msg1, self.msg2)
                assert cursor >= self.msg2[1], (cursor, self.msg2)

            self.msg3 = self._post_message(traffic, "after-handoff")
            assert self.msg3[1] > self.msg2[1]
            self._wait_channel_wakeup(self.ws_member)
            self.wakeups["memberAfter"] += 1
            self._wait_sse_channel_wakeup(self.sse_guest)
            self.wakeups["guestAfter"] += 1

            for token in (self.member_token, self.guest_token):
                cursor3, rows3 = self._since(traffic, token, self.msg2[1])
                assert rows3 == [self.msg3], (rows3, self.msg3)
                assert cursor3 >= self.msg3[1], (cursor3, self.msg3)
                cursor_all, all_rows = self._since(traffic, token, 0)
                assert all_rows == [self.msg1, self.msg2, self.msg3], all_rows
                assert cursor_all >= self.msg3[1]
        finally:
            self.close()

    def close(self):
        for name in ("ws_member", "sse_guest", "sse_member"):
            stream = getattr(self, name)
            if stream is not None:
                stream.close()
                setattr(self, name, None)

    def summary(self):
        return {
            "channelId": self.channel_id,
            "seqs": [self.msg1[1], self.msg2[1], self.msg3[1]],
            "wakeups": self.wakeups,
            "connections": self.connections,
            "guestMailboxDenied": self.guest_mailbox_denied,
            "sseReconnected": self.sse_reconnected,
        }


def _queue_sync_post(pool, sync, traffic):
    """Prove the sync connection is queued before the old bodies can drain."""
    connected = Future()
    post = pool.submit(sync.commit_during_handoff, traffic, connected=connected)
    done, _ = wait(
        (connected, post), timeout=CONNECT_TIMEOUT, return_when=FIRST_COMPLETED
    )
    if not done:
        connected.cancel()
        post.cancel()
        raise TimeoutError("sync POST did not connect during handoff")
    if post in done:
        post.result()
        raise AssertionError("sync POST completed before handoff")
    connected.result()
    return post


def exercise(traffic, manager, *, staged=False, sync=None):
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
    # One sampler and one queued exchange per port, four HTTP(S) body
    # holders and a worker that can connect the sync POST while all are busy.
    workers = 2 * len(traffic.ports) + 4 + int(sync is not None)
    with (
        ThreadPoolExecutor(max_workers=workers) as pool,
        ExitStack() as stack,
    ):
        verify(traffic.batch(pool, stack))
        stack.callback(stop.set)
        samples = {name: pool.submit(sample, name) for name in traffic.ports}
        with in_flight(traffic, pool, pending) as active:
            if sync is not None:
                stack.callback(sync.close)
                sync.before_handoff(traffic)
            manager.start()
            during_sync = None
            if staged:
                manager.finish()
                assert manager.pid() == old, "staging restarted the service"
                assert descriptors(old, traffic.ports) == original
                during_sync = (
                    pool.submit(sync.commit_during_handoff, traffic)
                    if sync is not None
                    else None
                )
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
                if sync is not None:
                    during_sync = _queue_sync_post(pool, sync, traffic)
                    manager.check()
                    assert held <= owned_sockets(manager.owner)
                    assert all(not future.done() for future in queued.values())
        if not staged:
            manager.finish()
        if during_sync is not None:
            during_sync.result()
        if sync is not None:
            sync.after_handoff(traffic, staged)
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
    sync_extra = sync.connections if sync is not None else 0
    sync_scheme = sync.scheme if sync is not None else None
    assert all(count == 3 for count in completed.values())
    assert all(
        total
        == completed[name]
        + sampled[name]
        + drained.get(name, 0)
        + (sync_extra if name == sync_scheme else 0)
        for name, total in traffic.attempted.items()
    ), "not every attempted connection was verified"
    summary = {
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
    if sync is not None:
        summary["syncContinuity"] = sync.summary()
    print(json.dumps(summary), flush=True)
