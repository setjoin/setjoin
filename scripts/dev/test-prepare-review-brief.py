"""Local change brief tests. All commits and fixtures live under one temp root."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).with_name("prepare-review-brief.py").resolve()
SCOPE = "setjoin/retro-test"


class ReviewBrief(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, env=self.env, text=True
        ).strip()

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="review-fixture-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_ALLOW_PROTOCOL="file",
        )
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "core.autocrlf", "false")
        self.code = self.repo / "runner.sh"
        self.ref = "MEET_LIVE_UI_" + 'DSN="$E2E_DB_DSN"'
        self.base = self.commit(self.ref + "\necho before\n")
        self.head = self.commit(self.ref + "\necho after\n")
        self.context = {
            "scope": SCOPE,
            "base": self.base,
            "head": self.head,
            "requirements": "One invocation",
            "standards": "Local evidence",
            "callers": self.ref,
            "checks": "One pass and one negative control",
        }

    def commit(self, text):
        self.code.write_bytes(text.encode())
        self.git("add", "--", self.code.name)
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def prepare(self, *, raw=None, target="brief.txt"):
        source = self.root / "inputs.json"
        source.write_bytes(
            raw if raw is not None else json.dumps(self.context).encode()
        )
        return subprocess.run(
            [
                sys.executable,
                "-B",
                TOOL,
                "--scope",
                SCOPE,
                "--base",
                self.base,
                "--head",
                self.head,
                "--context",
                source,
                "--output",
                self.root / target,
            ],
            cwd=self.repo,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=12,
        )

    def rejected(self, **kwargs):
        number = len(list(self.root.glob("*.txt")))
        kwargs.setdefault("target", f"rejected-{number}.txt")
        result = self.prepare(**kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("sensitive-fixture", result.stdout + result.stderr)
        self.assertFalse((self.root / kwargs["target"]).exists())

    def test_clean_delta_redacts_references_and_preserves_changes(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.root / "brief.txt"
        body = path.read_bytes()
        for value in (
            self.base,
            self.head,
            "runner.sh",
            "<redacted>",
            "+echo after",
            "-echo before",
        ):
            self.assertIn(value.encode(), body)
        self.assertNotIn(self.ref.encode(), body)
        self.assertIn(hashlib.sha256(body).hexdigest(), result.stdout)
        self.assertNotEqual(self.prepare().returncode, 0)
        self.assertEqual(body, path.read_bytes())

    def test_caller_reference_keeps_the_shell_continuation(self):
        self.context["callers"] = self.ref + " \\\n  run_pw"
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        body = (self.root / "brief.txt").read_text()
        self.assertIn("<redacted> \\\n  run_pw", body)
        self.assertNotIn(self.ref, body)
        self.context["callers"] = self.ref + " sensitive-fixture"
        self.rejected()

    def test_refuses_incomplete_inputs_revision_drift_and_dirty_trees(self):
        for raw in (b"", b"{", b"[]", b"\xff", b"{}", b"\0"):
            self.rejected(raw=raw)
        for k in self.context:
            with self.subTest(field=k):
                original = self.context[k]
                self.context[k] = "different" if k in ("scope", "base", "head") else " "
                self.rejected()
                self.context[k] = original
        self.rejected(target="repo/brief.txt")
        self.code.write_text("pending change")
        self.rejected()
        self.git("restore", "runner.sh")
        (self.repo / "new.txt").touch()
        self.rejected()

    def test_rejects_credentials_without_logging_the_value(self):
        fields = (
            "APP_DSN",
            "ENC_KEY",
            "DB_ENCRYPTION_KEY",
            "JWT_SIGNING_KEY",
            "SESSION_COOKIE",
            "DATABASE_URL",
            "DB_PASS",
            "PASSWORD",
            "token",
        )
        for prefix in (
            *(field + "=" for field in fields),
            "api_key" + ": ",
            "api-key" + ": ",
            "Authorization: " + "Bearer ",
            "-----BEGIN " + "PRIVATE KEY-----",
            "postgres" + "ql://test:",
            "/home/" + "person/",
        ):
            with self.subTest(prefix=prefix):
                self.context["checks"] = prefix + "sensitive-fixture@example.invalid"
                self.rejected()

    def test_credential_context_never_leaks_in_the_packet(self):
        field = "DEMO_PASSWORD"
        private = f"{field}=sensitive-fixture"
        self.base = self.context["base"] = self.commit(private + "\necho initial\n")
        self.head = self.context["head"] = self.commit(private + "\necho current\n")
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("sensitive-fixture", (self.root / "brief.txt").read_text())
        self.assertNotIn("sensitive-fixture", result.stdout + result.stderr)

    def test_rejects_credentials_without_a_full_value_redaction(self):
        for value in (
            "<redacted>sensitive-fixture",
            "  <redacted>more",
            "prefix\u001b[0m",
        ):
            self.context["checks"] = "PASSWORD" + "=" + value
            self.rejected()

    def test_path_inventory_is_never_treated_as_diff_context(self):
        for name in ("@@ heading", " leading space"):
            with self.subTest(name=name):
                self.base = self.context["base"] = self.head
                (self.repo / name).write_text("fixture")
                self.git("add", "--", name)
                self.head = self.context["head"] = self.commit(
                    self.ref + "\necho after\n"
                )
                self.rejected()

    def test_sensitive_and_binary_changes_cannot_be_omitted(self):
        for text in (
            self.ref + " added",
            "password" + "=sensitive-fixture",
            "binary\x00body",
        ):
            self.head = self.context["head"] = self.commit(text)
            self.rejected()


if __name__ == "__main__":
    unittest.main()
