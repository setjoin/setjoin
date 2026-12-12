#!/usr/bin/env python3
"""Exercise first installation, failed admission and idempotent adoption."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())
case = os.environ.get("REL3_ADOPTION_CASE", "adoption")
with tempfile.TemporaryDirectory(prefix="setjoind-adoption-") as tmp:
    root = Path(tmp)
    install = root / "install"
    install.mkdir()
    for name in ["setjoind", "mailctl"]:
        (install / name).write_text(name)
        (install / name).chmod(0o755)
    (install / "webmail").mkdir()
    (install / "webmail/index.html").write_text("webmail")
    config = root / "config.env"
    config.write_text("SECRET=fixture\n")
    config.chmod(0o600)
    args = [
        binary,
        "adopt-current-layout",
        "--install-root",
        str(install),
        "--config-file",
        str(config),
    ]
    for extra in [
        ["setjoin-server", "setjoin-auth"],
        ["mailserverd"],
        ["authserverd"],
        ["setjoin-auth"],
        ["setjoin-server"],
        ["setjoin-gateway"],
    ]:
        for name in extra:
            (install / name).write_text("obsolete")
        denied = subprocess.run(
            args, capture_output=True, text=True, timeout=20, check=False
        )
        assert denied.returncode != 0, f"admitted obsolete executable {extra}"
        assert (
            not (install / "current").is_symlink()
            and not (install / "releases").exists()
        )
        for name in extra:
            (install / name).unlink()
    for name in ["setjoind", "mailctl", "webmail/index.html"]:
        path = install / name
        path.rename(install / "missing")
        denied = subprocess.run(
            args, capture_output=True, text=True, timeout=20, check=False
        )
        assert denied.returncode != 0 and not (install / "current").is_symlink()
        (install / "missing").rename(path)
    first = subprocess.run(
        args, capture_output=True, text=True, timeout=20, check=False
    )
    assert first.returncode == 0, first.stderr
    current = install / "current"
    if case == "adoption-managed-tamper":
        manifest = json.loads(
            (
                Path(__file__).parents[3]
                / "crates/release-format/tests/fixtures/updater-manifests.json"
            ).read_text()
        )["samples"][0]["manifest"]
        manifest["release_id"] = current.readlink().name
        (current / "adoption.json").unlink()
        (current / "manifest.json").write_text(json.dumps(manifest))
        (current / "manifest.digest").write_text("bad digest\n")
        (current / "installed.evidence.json").write_text("{}")
        (current / "setjoind").write_text("tampered executable")
    before = current.readlink()
    repeat = subprocess.run(
        args, capture_output=True, text=True, timeout=20, check=False
    )
    if case == "adoption-managed-tamper":
        # #506 (owner-approved security fix 2026-11-05): frozen Go accepted this; Rust refuses.
        assert repeat.returncode != 0, (
            "tampered managed current was adopted: " + repeat.stdout
        )
        assert (
            "refusing to adopt" in repeat.stderr
            and "installed digest differs" in repeat.stderr
        ), "tampered managed current was adopted (no content refusal): " + repeat.stderr
        assert current.readlink() == before
        print("managed tamper refused")
        sys.exit(0)
    assert repeat.returncode == 0 and first.stdout == repeat.stdout, repeat.stderr
    assert current.readlink() == before
    adopted = json.loads((current / "adoption.json").read_text())
    assert adopted["database_schema"] > 178
    assert adopted["schema_version"] == 1
    assert adopted["release_id"] == current.readlink().name
    assert adopted["config_sha256"] == hashlib.sha256(config.read_bytes()).hexdigest()
    assert set(adopted["artifacts"]) == {"setjoind", "mailctl", "webmail"}
    for name in ["setjoind", "mailctl"]:
        assert adopted["artifacts"][name] == hashlib.sha256(name.encode()).hexdigest()
    assert (current / "webmail/index.html").read_text() == "webmail"
    assert not (install / "previous").exists()
    assert not list(install.glob("*.prev"))
    assert b"SECRET=fixture" not in b"".join(
        p.read_bytes() for p in current.rglob("*") if p.is_file()
    )
    modes = {
        str(p.relative_to(current)): p.stat().st_mode & 0o777
        for p in current.rglob("*")
    }
    assert modes == {
        "setjoind": 0o555,
        "mailctl": 0o555,
        "webmail": 0o555,
        "webmail/index.html": 0o444,
        "adoption.json": 0o444,
    }, modes
    print("immutable adoption and repeat passed")
