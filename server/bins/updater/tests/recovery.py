#!/usr/bin/env python3
"""Native recovery process contract; each run owns only its temporary install."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

BINARY = str(Path(sys.argv[1]).resolve())
from unit_fixture import registrations

CASE = os.environ.get("REL3_RECOVERY_CASE", "inspection")
GOLDEN = Path(__file__).with_name("goldens") / ("recovery-" + CASE + ".json")


def write(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw.encode() if isinstance(raw, str) else raw)
    path.chmod(mode)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


with tempfile.TemporaryDirectory(prefix="gofree-rel3-recovery-") as tmp:
    root = Path(tmp)
    install = root / "install"
    old = install / "releases" / "old"
    artifacts = {}
    for name in ("setjoind", "mailctl"):
        raw = ("old " + name).encode()
        write(old / name, raw, 0o500)
        artifacts[name] = digest(raw)
    write(old / "webmail/index.html", "old webmail", 0o400)
    artifacts["webmail"] = digest(
        b"f\0index.html\0" + digest(b"old webmail").encode() + b"\0"
    )
    write(
        old / "adoption.json",
        json.dumps(
            {
                "schema_version": 1,
                "release_id": "old",
                "database_schema": 178,
                "config_sha256": "a" * 64,
                "artifacts": artifacts,
            }
        ),
        0o400,
    )
    (install / "current").symlink_to("releases/old")
    write(root / "bin/systemctl", "#!/bin/sh\necho active\n", 0o700)
    env = os.environ | {
        "PATH": str(root / "bin") + ":" + os.environ["PATH"],
        "REL3_INSTALL_ROOT": str(install),
        "REL3_JOURNAL_DIR": str(root / "journal"),
        "REL3_EVIDENCE_DIR": str(root / "evidence"),
        "REL3_DSN_FILE": str(root / "dsn"),
    }

    if CASE == "unavailable-units":
        (root / "bin/systemctl").unlink()
        env["PATH"] = str(root / "bin")

    def run(*args, input=None, stdin=None):
        flags = [
            "recover",
            "--install-root",
            str(install),
            "--state-dir",
            str(root / "journal"),
            "--evidence-dir",
            str(root / "evidence"),
            "--dsn-file",
            str(root / "dsn"),
        ]
        return subprocess.run(
            [BINARY, *flags, *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            input=input,
            stdin=stdin,
            check=False,
        )

    if CASE == "arguments":
        # Syntax errors use the CLI usage exit. A well-formed command
        # whose reason violates policy is an operational error.
        for args in [
            [],
            ["unknown"],
            ["status", "extra"],
            ["status", "--bad"],
            ["evidence", "--reason"],
            ["activate-previous"],
            ["activate-previous", "--reason", "   "],
            ["activate-previous", "--reason", "operator rollback", "--force=invalid"],
        ]:
            response = run(*args, input="")
            assert response.returncode == 2, (args, response.returncode)
            assert "usage: setjoin-recovery" in response.stderr, args
        short = run("evidence", "--reason", "short", input="")
        assert short.returncode == 1, short.returncode
        assert "recovery reason must be 8..1024 trimmed bytes" in short.stderr
        assert not any((root / "evidence").glob("*.json"))
        print("REL3 recovery argument checks passed")
        sys.exit(0)
    elif CASE in ("activation", "stale-pid", "changed-pid"):
        import shutil

        shutil.copytree(old, install / "releases/new")
        adopted = json.loads((install / "releases/new/adoption.json").read_text())
        adopted["release_id"] = "new"
        write(install / "releases/new/adoption.json", json.dumps(adopted), 0o400)
        (install / "current").unlink()
        (install / "current").symlink_to("releases/new")
        (install / "previous").symlink_to("releases/old")
        write(
            root / "bin/systemctl",
            '#!/bin/sh\nprintf "%s\\n" "$*" >> "'
            + str(root / "host.log")
            + '"\n[ "$1" != is-active ] || echo active\n',
            0o700,
        )
        denied = run("activate-previous", "--reason", "operator rollback", input="")
        forced_pipe = run(
            "activate-previous", "--reason", "operator rollback", "--force", input=""
        )
        assert denied.returncode == forced_pipe.returncode == 1
        assert "break-glass recovery is not authorized" in denied.stderr, denied.stderr
        assert "break-glass recovery is not authorized" in forced_pipe.stderr, (
            forced_pipe.stderr
        )
        # Only an actual terminal can authorize interactive recovery.
        for device in ("/dev/null", "/dev/zero"):
            with open(device) as dev:
                refused = run(
                    "activate-previous",
                    "--reason",
                    "operator rollback",
                    "--force",
                    stdin=dev,
                )
            assert (
                refused.returncode == 1
                and "break-glass recovery is not authorized" in refused.stderr
            ), (device, refused.stderr)
            assert (install / "current").readlink() == Path("releases/new")
        import pty

        master, slave = pty.openpty()
        try:
            with registrations(root, fault=CASE):
                activated = run(
                    "activate-previous",
                    "--reason",
                    "operator rollback",
                    "--force",
                    stdin=slave,
                )
        finally:
            os.close(master)
            os.close(slave)
        if CASE != "activation":
            assert (
                activated.returncode != 0 and "process identity" in activated.stderr
            ), activated.stderr
            assert "restart setjoind.service" in (root / "host.log").read_text()
            assert (install / "current").readlink() == Path("releases/old")
            print("refused unverifiable service restart " + CASE)
            sys.exit(0)
        assert activated.returncode == 0, activated.stderr
        assert (install / "current").readlink() == Path("releases/old")
        assert (install / "previous").readlink() == Path("releases/new")
        files = []
        for p in sorted((root / "evidence").glob("*.json")):
            e = json.loads(p.read_text())
            e["recorded_at"] = "<time>"
            files.append(e)
        files.sort(key=lambda e: e["phase"])
        observed = {
            "current": "old",
            "previous": "new",
            "evidence": files,
            "host": (root / "host.log").read_text().splitlines(),
        }
    else:
        status = run("status", "--json")
        assert status.returncode == 0, status.stderr
        text = run("status")
        assert text.returncode == 0, text.stderr
        snapshot = run("evidence", "--reason", "operator inspection")
        assert snapshot.returncode == 0, snapshot.stderr
        path = Path(snapshot.stdout.strip())
        assert path.parent == root / "evidence"
        assert path.stat().st_mode & 0o777 == 0o600
        assert digest(path.read_bytes())[:12] in path.name
        evidence = json.loads(path.read_text())
        evidence["recorded_at"] = "<time>"
        observed = {
            "status": json.loads(status.stdout),
            "text": text.stdout,
            "evidence": evidence,
        }
    assert observed == json.loads(GOLDEN.read_text())["observed"], observed
    print("REL3 recovery " + CASE + " passed")
