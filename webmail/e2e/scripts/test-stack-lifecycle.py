"""Exercise the real disposable stack entry in a private, service-free checkout."""

import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent


class StackLifecycle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="stack-lifecycle-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.script = self.root / "webmail/e2e/scripts/start-test-stack.sh"
        self.script.parent.mkdir(parents=True)
        for name in ("start-test-stack.sh", "check-stack-ports.py"):
            shutil.copyfile(SCRIPTS / name, self.script.parent / name)
        self.put("webmail/build/index.html", "fixture")
        # A copy with no real database tools or loader. Mark the first DB contact.
        self.put(
            "scripts/ci/e2e-test-db-guard.sh",
            "e2e_validate_test_db() { :; }\ne2e_validate_test_db_cluster() { :; }\n",
        )
        self.put("scripts/load-test-schema.sh", "exit 0\n")
        self.put("bin/psql", "exit 0\n")
        self.put("bin/pg_isready", 'touch "$TMPDIR/pg-contact"\n')
        self.put("bin/lsof", "exit 1\n")
        self.put("bin/docker", "exit 1\n")
        self.put("bin/curl", "exit 1\n")
        self.put("bin/weed", "exit 1\n")
        self.env = {
            "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"],
            "TMPDIR": str(self.root),
            "HOME": str(self.root),
            "E2E_DB_NAME": "probe_e2e",
            "E2E_SKIP_WEBMAIL_BUILD": "1",
            "E2E_SKIP_SEED": "1",
        }
        # Pick a free group instead of depending on the developer's default ports.
        for base in range(12280, 19000, 31):
            ports = [
                base + n
                for n in (
                    0,
                    1,
                    2,
                    3,
                    4,
                    5,
                    6,
                    539,
                    546,
                    556,
                    10006,
                    10539,
                    10546,
                    10556,
                )
            ]
            try:
                for port in ports:
                    with socket.socket() as sock:
                        sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            break
        else:
            self.fail("No local port group available")
        for n, key in enumerate(
            (
                "GATEWAY",
                "IMAP",
                "SMTP_INBOUND",
                "SMTP_SUBMISSION",
                "LIVEKIT",
                "LIVEKIT_TCP",
                "S3",
            )
        ):
            self.env[f"E2E_{key}_PORT"] = str(base + n)
        self.state = self.root / f"setjoin-e2e-probe_e2e-{base}/running"

    def put(self, name, script):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("#!/bin/bash\n" + script)
        file.chmod(0o700)
        return file

    def run_stack(self, **overrides):
        return subprocess.run(
            ["bash", self.script],
            env={**self.env, **overrides},
            capture_output=True,
            text=True,
            check=False,
            timeout=8,
        )

    def test_conflicts_stop_before_database_contact(self):
        def refused(reason, **overrides):
            result = self.run_stack(**overrides)
            if (
                result.returncode == 0
                or reason not in result.stderr
                or "PostgreSQL" in result.stdout
                or "Webmail build" in result.stdout
            ):
                self.fail(
                    f"Expected early port refusal for {reason}, got {result.returncode} {result.stderr}"
                )

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            refused(f"TCP {port}", E2E_GATEWAY_PORT=str(port))
            refused(f"TCP {port}", E2E_S3_VOLUME_PORT=str(port - 10000))
            if not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                self.fail("Existing TCP listener disturbed")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            first = min(port - 5, 65525)
            refused(
                f"UDP {port}",
                E2E_MEET_LIVE="1",
                E2E_LIVEKIT_RTC_PORT_START=str(first),
                E2E_LIVEKIT_RTC_PORT_END=str(first + 10),
            )
            if udp.getsockname()[1] != port:
                self.fail("Existing UDP listener disturbed")
        refused("invalid", E2E_S3_PORT="9e3")
        refused("invalid", E2E_GATEWAY_PORT="08080")
        refused("invalid", E2E_S3_FILER_PORT="55536")
        refused("duplicate", E2E_IMAP_PORT=str(int(self.env["E2E_S3_PORT"]) + 10000))
        refused("11 UDP ports", E2E_MEET_LIVE="1", E2E_LIVEKIT_RTC_PORT_END="50009")
        refused("11 UDP ports", E2E_MEET_LIVE="1", E2E_LIVEKIT_RTC_PORT_END="49999")
        self.assertFalse((self.root / "pg-contact").exists())

    def test_stale_health_response_cannot_replace_the_new_listener(self):
        self.put(
            "bin/weed",
            'if [[ $1 == shell ]]; then touch "$TMPDIR/bucket"; exit 0; fi\nexec sleep 30\n',
        )
        self.put("bin/curl", "exit 0\n")
        result = self.run_stack()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SeaweedFS did not bind", result.stderr)
        self.assertFalse((self.root / "bucket").exists())
        self.assertFalse(self.state.exists())

    def test_storage_exit_aborts_before_bucket_creation(self):
        self.put(
            "bin/weed",
            'if [[ $1 == shell ]]; then touch "$TMPDIR/bucket"; fi\nexit 7\n',
        )
        result = self.run_stack()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SeaweedFS exited", result.stderr)
        self.assertFalse((self.root / "bucket").exists())
        self.assertFalse(self.state.exists())

    def test_second_launch_leaves_first_intact_and_term_reaps_storage(self):
        self.put(
            "bin/weed", 'trap "" TERM\necho "$$" > "$TMPDIR/weed.pid"\nexec sleep 40\n'
        )
        with subprocess.Popen(
            ["bash", self.script],
            env=self.env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                pidfile = self.root / "weed.pid"
                deadline = time.monotonic() + 6
                while (
                    not pidfile.exists()
                    and proc.poll() is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)
                pid = int(pidfile.read_text())
                self.assertEqual(
                    int((self.state / "supervisor.pid").read_text()), proc.pid
                )
                self.assertEqual(len(list(self.state.glob("weed.*"))), 1)
                second = self.run_stack()
                self.assertNotEqual(second.returncode, 0)
                self.assertIn("busy", second.stderr)
                self.assertIsNone(proc.poll())
                os.kill(pid, 0)
            finally:
                proc.terminate()
                proc.wait(timeout=12)
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
