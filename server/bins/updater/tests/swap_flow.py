"""Installer process contract over the same isolated DB/fixture as updater run."""

import json
import shutil
import subprocess


def run(root, install, env, binary, sql, rid):
    libexec = root / "libexec"
    units = root / "units"
    libexec.mkdir()
    units.mkdir()
    old = b'#!/bin/sh\necho old-updater "$@"\n'
    recovery = b'#!/bin/sh\necho old-recovery "$@"\n'
    prior_unit = b"[Service]\nExecStart=/usr/libexec/setjoin-updater\n"
    for path, raw, mode in [
        (libexec / "setjoin-updater", old, 0o755),
        (libexec / "setjoin-recovery", recovery, 0o755),
        (units / "setjoin-updater.service", prior_unit, 0o644),
    ]:
        path.write_bytes(raw)
        path.chmod(mode)
    source = root / "rust-updater"
    shutil.copyfile(binary, source)
    source.chmod(0o755)
    unit = root / "unit-source"
    unit.write_text("[Service]\nExecStart=/usr/libexec/setjoin-updater run\n")
    args = [
        binary,
        "install",
        "--binary",
        str(source),
        "--state-dir",
        str(root / "swap-journal"),
        "--libexec-dir",
        str(libexec),
        "--unit-source",
        str(unit),
        "--systemd-dir",
        str(units),
        "--dsn-file",
        str(root / "dsn"),
    ]
    denied = subprocess.run(
        args, env=env, capture_output=True, text=True, timeout=20, check=False
    )
    assert (
        denied.returncode == 1
        and "update is in progress (database state=approved)" in denied.stderr
    ), denied.stderr
    assert (libexec / "setjoin-updater").read_bytes() == old
    assert not (libexec / "setjoin-updater.prev").exists()
    # Even a terminal-looking foreign record must survive an install attempt untouched.
    state = root / "swap-journal"
    foreign = state / "snapshot.json"
    foreign.write_text('{"reconciled":true}')
    denied = subprocess.run(
        args, env=env, capture_output=True, text=True, timeout=20, check=False
    )
    assert denied.returncode == 1 and "foreign journal" in denied.stderr, denied.stderr
    assert foreign.read_text() == '{"reconciled":true}'
    assert (libexec / "setjoin-updater").read_bytes() == old
    assert (libexec / "setjoin-recovery").read_bytes() == recovery
    assert (units / "setjoin-updater.service").read_bytes() == prior_unit
    foreign.unlink()
    sql(
        "UPDATE upgrade_intents SET state='verified',state_generation=9,claimed_at=now(),executor_id='setjoin-updater',lease_id=gen_random_uuid(),completed_at=now() WHERE release_id='"
        + rid
        + "'"
    )
    accepted = subprocess.run(
        args, env=env, capture_output=True, text=True, timeout=20, check=False
    )
    assert accepted.returncode == 0, accepted.stderr
    assert (libexec / "setjoin-updater").read_bytes() == source.read_bytes()
    assert not list(libexec.glob("*.prev")) and not list(units.glob("*.prev"))
    assert (units / "setjoin-updater.service").read_bytes() == unit.read_bytes()
    assert (
        libexec / "setjoin-recovery"
    ).read_bytes() == b'#!/bin/sh\nexec /usr/libexec/setjoin-updater recover "$@"\n'
    alias = subprocess.run(
        [
            str(libexec / "setjoin-updater"),
            "recover",
            "--state-dir",
            str(state),
            "--install-root",
            str(install),
            "status",
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert alias.returncode == 0, alias.stderr
    assert json.loads(alias.stdout)["current"] == "old"
    print(
        "REL3 swap: active DB and foreign journal refused, native installation verified"
    )
