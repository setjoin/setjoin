"""Offline controls for #803 and deploy/DOX.md's disposable guest handoff.

The replacement cannot serve a queued request until the old bodies drain.
Use the real pool, body holders, HTTP parser and sync POST with in-memory peers.
"""

import io
import json
import threading
import unittest
from concurrent.futures import FIRST_COMPLETED, wait
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import socket_handoff as handoff


class Wire(io.BytesIO):
    def __init__(self, guest):
        super().__init__()
        self.guest = guest

    def settimeout(self, seconds):
        pass

    def sendall(self, payload):
        if payload == b"{":
            self.guest.released.set()
            self.write(b"HTTP/1.1 400 Bad Request\r\n\r\ndevice_id is required")
        else:
            self.guest.posts.append(payload)
            self.write(self.guest.reply)

    def makefile(self, mode):
        if not self.guest.released.wait(5):
            raise AssertionError("response awaited before releasing old requests")
        self.seek(0)
        return self


class FakeGuest(handoff.Traffic):
    owner = 1

    def __init__(self, *, staged=False):
        self.ports = {name: port for port, name in enumerate(handoff.CATALOG, 8000)}
        self.attempted = dict.fromkeys(self.ports, 0)
        self.refused = 0
        self.tls = {}
        self.lock = threading.Lock()
        self.staged = staged
        self.started = False
        self.finished = False
        self.released = threading.Event()
        self.dialing = threading.Event()
        self.accept = threading.Event()
        self.worker = threading.local()
        self.posts = []
        self.reply = b'HTTP/1.1 201 Created\r\n\r\n{"messageId": 2, "seq": 2}'
        self.wires = []
        self.connect_error = None
        self.rollback = False
        self.connected_before_release = False

    def pid(self):
        return 3 if self.finished and not self.staged else 2

    def start(self):
        self.started = True

    def check(self):
        if self.finished or self.released.is_set():
            raise AssertionError("old bodies drained before handoff")

    def finish(self):
        if not self.staged and not self.released.wait(5):
            raise AssertionError("replacement started with held bodies")
        if self.rollback:
            raise RuntimeError("package rolled back")
        self.finished = True

    def connect(self, name):
        with self.lock:
            self.attempted[name] += 1
        if getattr(self.worker, "sync", False):
            self.dialing.set()
            if not self.accept.wait(5):
                raise AssertionError("test did not unblock the sync connection")
            if self.connect_error:
                raise self.connect_error
            self.connected_before_release = not self.released.is_set()
        wire = Wire(self)
        self.wires.append(wire)
        return wire

    def pending(self, name):
        return self.connect(name)

    def exchange(self, name, conn):
        with conn:
            if self.started and not self.staged and not self.released.wait(5):
                raise AssertionError("queued exchange starved")


class FakeSync(handoff.SyncContinuity):
    def __init__(self):
        super().__init__("", "", "", "", 1)
        self.channel_id = 7
        self.msg1 = (1, 1)
        self.streams = (Mock(), Mock(), Mock())

    def before_handoff(self, traffic):
        self.ws_member, self.sse_guest, self.sse_member = self.streams

    def commit_during_handoff(self, traffic, **kwargs):
        traffic.worker.sync = True
        try:
            super().commit_during_handoff(traffic, **kwargs)
        finally:
            traffic.worker.sync = False

    def after_handoff(self, traffic, staged):
        self.msg3 = (3, 3)
        self.close()


class HandoffControls(unittest.TestCase):
    def setUp(self):
        self.guest = FakeGuest()
        self.sync = FakeSync()

    def exercise(self):
        guest = self.guest
        sockets = guest.ports.copy()
        output = io.StringIO()

        def owned(pid):
            return set(sockets.values()) if pid == guest.owner else set()

        try:
            with (
                patch.object(handoff, "descriptors", return_value=sockets),
                patch.object(handoff, "owned_sockets", owned),
                redirect_stdout(output),
            ):
                handoff.exercise(guest, guest, staged=guest.staged, sync=self.sync)
        except Exception:
            self.assertEqual(output.getvalue(), "")
            raise
        finally:
            self.assertTrue(guest.released.is_set())
            self.assertTrue(all(wire.closed for wire in guest.wires))
            if self.sync:
                for stream in self.sync.streams:
                    stream.close.assert_called_once_with()
        return json.loads(output.getvalue())

    def test_full_pool_latches_only_the_sync_connection_before_drain(self):
        def slow_connect(futures, *, timeout, return_when):
            try:
                self.assertTrue(self.guest.dialing.wait(3))
                self.assertEqual(timeout, 10)
                self.assertEqual(return_when, FIRST_COMPLETED)
                self.assertFalse(any(f.done() for f in futures))
                self.assertFalse(self.guest.released.is_set())
            finally:
                self.guest.accept.set()
            return wait(futures, timeout=timeout, return_when=return_when)

        for attempt in range(2):
            with (
                self.subTest(attempt=attempt),
                patch.object(handoff, "wait", slow_connect),
            ):
                self.guest = FakeGuest()
                self.sync = FakeSync()
                summary = self.exercise()
                self.assertTrue(self.guest.connected_before_release)
                self.assertEqual(len(self.guest.posts), 1)
                head, body = self.guest.posts[0].split(b"\r\n\r\n")
                self.assertTrue(head.startswith(b"POST /api/chat/channels/7/messages "))
                self.assertEqual(json.loads(body), {"body": "during-handoff"})
                expected = dict.fromkeys(handoff.CATALOG, 3)
                self.assertEqual(summary["completed"], expected)
                self.assertEqual(summary["syncContinuity"]["seqs"], [1, 2, 3])
                self.assertEqual(summary["syncContinuity"]["connections"], 1)

    def test_late_connection_after_timeout_cannot_post(self):
        def expire(futures, *, timeout, return_when):
            self.assertTrue(self.guest.dialing.wait(3))
            self.assertFalse(any(f.done() for f in futures))
            return set(), set(futures)

        # No clock race. The dial returns only after cancellation starts cleanup.
        self.guest.accept = self.guest.released
        with (
            patch.object(handoff, "wait", expire),
            self.assertRaisesRegex(TimeoutError, "did not connect"),
        ):
            self.exercise()
        self.assertFalse(self.guest.finished)
        self.assertFalse(self.guest.connected_before_release)
        self.assertEqual(self.guest.posts, [])

    def test_refused_connection_preserves_the_error_and_stops(self):
        self.guest.accept.set()
        self.guest.connect_error = ConnectionRefusedError("sync refused")
        with self.assertRaisesRegex(ConnectionRefusedError, "sync refused"):
            self.exercise()
        self.assertFalse(self.guest.finished)
        self.assertEqual(self.guest.posts, [])

    def test_worker_completion_without_connection_is_not_evidence(self):
        self.sync.commit_during_handoff = Mock()
        with self.assertRaisesRegex(AssertionError, "completed before handoff"):
            self.exercise()
        self.assertFalse(self.guest.finished)
        self.assertEqual(self.guest.posts, [])

    def test_connected_post_still_needs_a_valid_response_after_drain(self):
        self.guest.accept.set()
        self.guest.reply = b"HTTP/1.1 503 Unavailable\r\n\r\n{}"
        with self.assertRaisesRegex(AssertionError, "503"):
            self.exercise()
        self.assertTrue(self.guest.connected_before_release)
        self.assertTrue(self.guest.finished)
        self.assertIsNone(self.sync.msg3)

    def test_rollback_cannot_publish_a_successful_handoff(self):
        self.guest.accept.set()
        self.guest.rollback = True
        with self.assertRaisesRegex(RuntimeError, "package rolled back"):
            self.exercise()
        self.assertTrue(self.guest.connected_before_release)
        self.assertEqual(self.guest.pid(), 2)
        self.assertIsNone(self.sync.msg3)

    def test_staging_preserves_pid_and_waits_for_sync_response(self):
        self.guest = FakeGuest(staged=True)
        self.guest.accept.set()
        summary = self.exercise()
        self.assertEqual(summary["oldPid"], summary["newPid"])
        self.assertEqual(summary["syncContinuity"]["seqs"], [1, 2, 3])

    def test_no_sync_cannot_report_sync_evidence(self):
        self.sync = None
        summary = self.exercise()
        self.assertNotIn("syncContinuity", summary)
        self.assertFalse(self.guest.dialing.is_set())


if __name__ == "__main__":
    unittest.main()
