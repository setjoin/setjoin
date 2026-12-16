"""Shared receipt-locked activation and migration handoff state machine."""

import contextlib
import errno
import fcntl
import json
import os
from pathlib import Path
import select
import stat
import time

LIMIT = 16 * 1024
PHASES = ("staged", "draining", "applying", "activating", "confirming")


def receive(child, event, sha, timeout, *, require, parse, remedy, eof_label="mailctl"):
    # An absolute deadline also covers peers sending an unterminated line.
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while len(raw) < LIMIT:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([child.stdout], [], [], left)[0], "handoff timeout")
        block = os.read(child.stdout.fileno(), LIMIT + 1 - len(raw))
        if not block:
            if child.wait(timeout=5) == 2:
                raise ValueError(remedy)
            raise ValueError(f"early EOF from {eof_label}")
        raw.extend(block)
        if b"\n" in block:
            break
    require(len(raw) <= LIMIT and raw.endswith(b"\n") and raw.count(b"\n") == 1, "invalid handoff framing")
    data = parse(raw)
    fields = {"event", "manifestSha256", "expected"}
    if event == "prepared":
        fields.update(("current", "requiresRecoveryPoint", "recoverySetId", "expiresAt"))
    require(
        data.keys() == fields
        and data["event"] == event
        and data["manifestSha256"] == sha
        and type(data["expected"]) is int,
        "unexpected handoff message",
    )
    return data


def send(child, event, sha, *, require, peer_label="mailctl"):
    require(child.poll() is None, f"{peer_label} exited during handoff")
    child.stdin.write((json.dumps({"event": event, "manifestSha256": sha}) + "\n").encode())
    child.stdin.flush()


@contextlib.contextmanager
def activation_lock(state_dir, owner_uid, ancestry, present, controlled, require):
    ancestry(state_dir)
    lock_path = state_dir / ".activation-lock"
    if present(lock_path):
        s = controlled(lock_path)
        require(stat.S_IMODE(s.st_mode) == 0o600, f"expected mode 0600 on {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        s = os.fstat(fd)
        require(
            stat.S_ISREG(s.st_mode)
            and s.st_nlink == 1
            and s.st_uid == owner_uid
            and stat.S_IMODE(s.st_mode) == 0o600,
            f"unsafe {lock_path}",
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                raise ValueError("package activation already in progress") from exc
            raise
        yield
    finally:
        os.close(fd)


def activate_locked(data, pending, active, dest, legacy, ops):
    require = ops["require"]
    present = ops["present"]
    read = ops["read"]
    parse = ops["parse"]
    atomic = ops["atomic"]
    unlink = ops["unlink"]
    point = ops["point"]
    instant = ops["instant"]
    check_proof = ops["check_proof"]
    drain = ops["drain"]
    restore_listeners = ops["restore_listeners"]
    ctl = ops["ctl"]
    confirm = ops["confirm"]
    publish = ops["publish"]
    running = ops["running"]
    executable = ops["executable"]
    socket_ids = ops["socket_ids"]
    active_path = ops["active_path"]
    listeners = ops["listeners"]
    root = ops["root"]
    pending_path = ops["pending_path"]
    blocked_path = ops["blocked_path"]
    fence_path = ops["fence_path"]
    service_name = ops["service_name"]
    remedy = ops["remedy"]
    recv = ops["receive"]
    snd = ops["send"]
    owner_ctx = ops["owner_ctx"]
    before_drain = ops.get("before_drain")
    after_schema_ready = ops.get("after_schema_ready")

    sha = data["manifestSha256"]
    head = data["schemaVersion"]
    names = listeners()
    phase = pending["phase"]
    fenced = present(fence_path)
    if fenced:
        require(
            parse(read(fence_path, private=True)) == {"manifestSha256": sha, "listeners": names},
            "maintenance listener set or package changed",
        )
    pid = running()
    switched = active == dest
    serving_target = switched and executable(pid, dest)
    if not switched and pid:
        require(executable(pid, active), "running executable differs from current")
    if phase == "staged":
        require(not switched and pid and not fenced, "staged upgrade requires a running source")
    if switched:
        require(phase in ("activating", "confirming"), "unexpected active generation")
    retained = {} if fenced else socket_ids(names)
    with owner_ctx(dest) as child:
        plan = recv(child, "prepared", sha, 1800)
        current = plan["current"]
        required = plan["requiresRecoveryPoint"]
        require(
            type(required) is bool
            and type(current) is int
            and plan["expected"] == head
            and pending["fromSchema"] <= current <= head
            and (phase not in ("staged", "draining") or current == pending["fromSchema"])
            and (phase not in ("activating", "confirming") or current == head),
            "unexpected source or target schema",
        )
        require(time.time() < instant(data["expiresAt"]), "expired package")
        if required:
            check_proof(plan)
            if before_drain is not None and phase == "staged":
                before_drain()
            try:
                drain(names, plan, pending)
            except ValueError as exc:
                # The live owner has verified this precise source under lock.
                # Before continue it cannot have run any SQL migrations. Once
                # continue is sent, only locked reconciliation can authorize a start.
                if (
                    str(exc) == remedy
                    and phase in ("staged", "draining")
                    and child.poll() is None
                    and active_path() == active
                    and current == pending["fromSchema"]
                    and not switched
                ):
                    if present(fence_path):
                        restore_listeners(names)
                    if not running():
                        ctl("start", service_name, timeout=90)
                    require(executable(running(), active), "source did not recover")
                    pending.update(phase="staged", recoverySetId=None)
                    atomic(pending_path, pending)
                raise
            fenced = True
            retained = {}
        else:
            require(
                plan["recoverySetId"] is None and plan["expiresAt"] is None,
                "unexpected recovery evidence",
            )
            if legacy or fenced or pending["recoverySetId"]:
                require(
                    current == head
                    and phase in ("applying", "activating", "confirming")
                    and pending["recoverySetId"]
                    and (switched or (fenced and not pid)),
                    "missing maintenance proof or interlock",
                )
        if not switched:
            pending["phase"] = "applying"
            atomic(pending_path, pending)
        if required:
            check_proof(plan)
        snd(child, "continue", sha)
        ready = recv(child, "schemaReady", sha, 3600)
        require(
            ready["expected"] == head and time.time() < instant(data["expiresAt"]),
            "unexpected provisioned schema or expired release",
        )
        require(os.readlink(root / "current") == "releases/" + active.name, "active generation changed")
        if not switched:
            pending["phase"] = "activating"
            atomic(pending_path, pending)
            if after_schema_ready is not None:
                after_schema_ready(pending, names)
            point("previous", active)
            point("current", dest)
        if fenced:
            restore_listeners(names)
        pending["phase"] = "confirming"
        atomic(pending_path, pending)
        if not serving_target:
            ctl("restart" if pid and not fenced else "start", service_name, timeout=225)
        confirm(dest, 0 if serving_target else pid, names, retained)
        snd(child, "activated", sha)
    publish(data["version"], advisory=data["advisory"])
    unlink(blocked_path)
    unlink(pending_path)
