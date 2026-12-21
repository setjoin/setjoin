"""Shared receipt-locked activation and migration handoff state machine."""

import contextlib
import errno
import fcntl
import json
import os
import re
import secrets
import select
import stat
import time
from concurrent.futures import ThreadPoolExecutor

LIMIT = 16 * 1024
PHASES = ("staged", "draining", "applying", "activating", "confirming")
EXIT_GATE = ".package-shutdown-gate"
EXIT_RECEIPT = ".package-shutdown"
DROPIN = "90-setjoin-shutdown.conf"
# Runs as the regular service user. Only the host can arm or release it.
STOP_COMMAND = (
    "for tick in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; "
    "do test -e /opt/setjoin/.package-shutdown-gate || exit 0; /bin/sleep 0.2; done; "
    "test ! -e /opt/setjoin/.package-shutdown-gate"
)
SERVICE_DROPIN = f"[Service]\nExecStopPost=/bin/sh -c '{STOP_COMMAND}'\n".encode()
SERVICE_FIELDS = (
    "InvocationID",
    "MainPID",
    "ExecMainPID",
    "ExecMainStartTimestampMonotonic",
    "ActiveState",
    "SubState",
    "ControlPID",
    "Result",
    "ExecMainCode",
    "ExecMainStatus",
    "ActiveExitTimestampMonotonic",
    "ExecMainExitTimestampMonotonic",
)
RECORD_FIELDS = {
    "attempt",
    "source",
    "schema",
    "target",
    "sockets",
    "before",
    "state",
    "stopped",
    "hook",
    "gate",
}
SHUTDOWN_STATES = (
    "bound",
    "restarting",
    "observed",
    "failed",
    "restarted",
    "confirmed",
)


def service_snapshot(ctl, service, timeout=5):
    # Individual show calls may straddle two different service invocations.
    raw = ctl("show", service, "-p", ",".join(SERVICE_FIELDS), timeout=timeout)
    rows = raw.splitlines()
    fields = dict(row.split("=", 1) for row in rows)
    if (
        len(raw) > LIMIT
        or len(rows) != len(SERVICE_FIELDS)
        or fields.keys() != set(SERVICE_FIELDS)
    ):
        raise ValueError("invalid shutdown observation")
    return fields


def _number(value):
    if not isinstance(value, str) or not re.fullmatch("[1-9][0-9]{0,18}", value):
        raise ValueError("invalid shutdown PID or timestamp")
    return int(value)


def _identity(sample):
    invocation = sample["InvocationID"]
    if not re.fullmatch("[0-9a-f]{32}", invocation) or int(invocation, 16) == 0:
        raise ValueError("invalid service invocation")
    return (
        invocation,
        _number(sample["ExecMainPID"]),
        _number(sample["ExecMainStartTimestampMonotonic"]),
    )


def _live(sample):
    identity = _identity(sample)
    if (sample["ActiveState"], sample["SubState"], sample["MainPID"]) != (
        "active",
        "running",
        sample["ExecMainPID"],
    ):
        raise ValueError("expected a running service invocation")
    return identity


def _clean_exit(source, stopped):
    if _live(source) != _identity(stopped):
        raise ValueError("source invocation changed")
    start = _number(stopped["ExecMainStartTimestampMonotonic"])
    leaving = _number(stopped["ActiveExitTimestampMonotonic"])
    exited = _number(stopped["ExecMainExitTimestampMonotonic"])
    _number(stopped["ControlPID"])
    if not (start <= leaving <= exited and exited - leaving <= 30_000_000):
        raise ValueError("invalid or late source shutdown")
    if (
        stopped["ActiveState"],
        stopped["SubState"],
        stopped["MainPID"],
        stopped["Result"],
        stopped["ExecMainCode"],
        stopped["ExecMainStatus"],
    ) != ("deactivating", "stop-post", "0", "success", "1", "0"):
        raise ValueError("source did not exit cleanly")


def restart_checked(ctl, service, source, observe, release, *, rejected=None):
    """Observe the exiting invocation before PID 1 resets its Result on start."""
    started = time.monotonic()
    last_not_stopped = started
    with ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(ctl, "restart", service, timeout=225)
        try:
            while True:
                poll_started = time.monotonic()
                remaining = started + 40 - poll_started
                if remaining <= 0 or job.done():
                    raise ValueError("missed source shutdown observation")
                sample = service_snapshot(ctl, service, min(remaining, 3))
                if _identity(sample) != _live(source):
                    raise ValueError("source invocation changed")
                if sample["SubState"] == "stop-post":
                    try:
                        _clean_exit(source, sample)
                    except ValueError:
                        if rejected:
                            rejected(sample)
                        raise
                    observe(sample)
                    # A stalled receipt fsync must not outlive the bounded stop hook.
                    # The hook can expire while a show response is in transit.
                    # Count from before the last pre-stop query, not its reply.
                    gate_deadline = min(started + 40, last_not_stopped + 4)
                    left = gate_deadline - time.monotonic()
                    if (
                        left <= 0
                        or service_snapshot(ctl, service, min(left, 3)) != sample
                        or job.done()
                    ):
                        raise ValueError("lost source shutdown observation")
                    break
                last_not_stopped = poll_started
                time.sleep(0.05)
        finally:
            release()
        if time.monotonic() >= gate_deadline:
            raise ValueError("shutdown observation gate expired")
        job.result(timeout=max(0, started + 225 - time.monotonic()))
        if time.monotonic() > started + 225:
            raise ValueError("restart deadline exceeded")


def _file_id(s):
    return f"{s.st_dev}:{s.st_ino}:{s.st_ctime_ns}"


def _checked_file(path, mode=0o600, identity=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(fd)
        if not (
            stat.S_ISREG(s.st_mode)
            and stat.S_IMODE(s.st_mode) == mode
            and s.st_uid == os.geteuid()
            and s.st_nlink == 1
            and s.st_size <= LIMIT
        ):
            raise ValueError("unsafe shutdown evidence")
        raw = f.read(LIMIT + 1)
        if len(raw) != s.st_size or (identity is not None and _file_id(s) != identity):
            raise ValueError("changed shutdown evidence")
        return raw


def _create(path, raw, mode=0o600):
    if len(raw) > LIMIT:
        raise ValueError("oversized shutdown evidence")
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        try:
            os.fchmod(fd, mode)
            f.write(raw)
            f.flush()
            os.fsync(fd)
            _sync_dir(path.parent)
            return _file_id(os.fstat(fd))
        except BaseException:
            if os.path.samestat(path.lstat(), os.fstat(fd)):
                path.unlink()
            raise


def _sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Shutdown:
    """Host-only evidence. Never extend the signed handoff or the v1 pending receipt."""

    def __init__(self, root, units, ctl, ancestry, atomic, unlink, parse):
        self.root, self.ctl, self.ancestry = root, ctl, ancestry
        self.atomic, self.unlink, self.parse = atomic, unlink, parse
        self.service = "setjoind.service"
        self.hook = units / (self.service + ".d") / DROPIN
        self.gate = root / EXIT_GATE
        self.path = root / EXIT_RECEIPT
        self.data = None
        self.hook_id = self.gate_id = None
        self.created_dir = None

    def present(self):
        return any(os.path.lexists(p) for p in (self.path, self.hook, self.gate))

    def _save(self, **changes):
        if self.parse(_checked_file(self.path)) != self.data:
            raise ValueError("shutdown evidence changed")
        updated = {**self.data, **changes}
        raw = json.dumps(updated, allow_nan=False).encode()
        if len(raw) > LIMIT:
            raise ValueError("oversized shutdown evidence")
        self.atomic(self.path, raw)
        self.data = updated

    def _reload(self, installed):
        self.ctl("daemon-reload")
        paths = self.ctl("show", self.service, "-p", "DropInPaths", "--value").split()
        post = self.ctl("show", self.service, "-p", "ExecStopPost", "--value")
        expected = "/etc/systemd/system/setjoind.service.d/" + DROPIN
        command = (
            f"path=/bin/sh ; argv[]=/bin/sh -c {STOP_COMMAND} ; ignore_errors=no ;"
        )
        effective = command in post and post.count("path=") == 1
        if paths.count(expected) != int(installed) or (
            not effective if installed else post
        ):
            raise ValueError("unexpected effective shutdown hook")

    def _release(self):
        if (
            not self.gate_id
            or _checked_file(self.gate, identity=self.gate_id)
            != self.data["attempt"].encode()
        ):
            raise ValueError("shutdown gate changed")
        self.unlink(self.gate)
        self.gate_id = None

    def cleanup(self):
        if not self.data:
            return
        try:
            if os.path.lexists(self.gate):
                self._release()
        finally:
            if os.path.lexists(self.hook):
                self.ancestry(self.hook.parent)
                if (
                    not self.hook_id
                    or _checked_file(self.hook, 0o644, self.hook_id) != SERVICE_DROPIN
                ):
                    raise ValueError("foreign shutdown hook")
                self.unlink(self.hook)
            if self.hook_id:
                self._reload(False)
                self.hook_id = None
                self._save(hook=None, gate=None)
            if self.created_dir and os.path.samestat(
                self.created_dir, self.hook.parent.lstat()
            ):
                if not any(self.hook.parent.iterdir()):
                    self.hook.parent.rmdir()
                    _sync_dir(self.hook.parent.parent)
                self.created_dir = None

    def recover(self, pending):
        # Run under the activation lock before registration, including on a retry.
        if not pending or pending["recoverySetId"] is not None:
            raise ValueError("orphaned shutdown evidence")
        # The candidate must already be reserved before any shutdown record exists.
        if pending["phase"] not in ("applying", "activating", "confirming"):
            raise ValueError("shutdown evidence conflicts with package phase")
        self.ancestry(self.root)
        data = self.parse(_checked_file(self.path))
        if (
            data.keys() != RECORD_FIELDS
            or not re.fullmatch("[0-9a-f]{32}", data["attempt"])
            or not re.fullmatch(
                re.escape(pending["fromReleaseId"]) + "-[0-9a-f]{64}", data["source"]
            )
            or type(data["schema"]) is not int
            or data["schema"] != pending["fromSchema"]
            or data["target"]
            != pending["toReleaseId"] + "-" + pending["manifestSha256"]
            or type(data["sockets"]) is not dict
            or not data["sockets"]
            or not all(type(v) is str and v for v in data["sockets"].values())
            or not all(
                v is None or re.fullmatch("[0-9]+:[0-9]+:[0-9]+", v)
                for v in (data["hook"], data["gate"])
            )
            or data["state"] not in SHUTDOWN_STATES
        ):
            raise ValueError("invalid or conflicting shutdown evidence")
        for key in ("before", "stopped"):
            sample = data[key]
            if (
                key == "stopped"
                and sample is None
                and data["state"] in ("bound", "restarting")
            ):
                continue
            if (
                type(sample) is not dict
                or sample.keys() != set(SERVICE_FIELDS)
                or not all(type(v) is str for v in sample.values())
            ):
                raise ValueError("invalid service evidence")
        _live(data["before"])
        self.data = data
        self.hook_id, self.gate_id = data["hook"], data["gate"]
        self.cleanup()
        if data["state"] not in ("bound", "restarted", "confirmed"):
            raise ValueError("failed or incomplete source shutdown")
        if data["state"] != "bound":
            _clean_exit(data["before"], data["stopped"])
        elif data["stopped"] is not None:
            raise ValueError("ambiguous source shutdown")

    def bind(self, pending, active, dest, pid, sockets, executable):
        if not self.data:
            if (
                pending["phase"] != "staged"
                or active == dest
                or not pid
                or self.present()
            ):
                raise ValueError("missing original shutdown evidence")
            before = service_snapshot(self.ctl, self.service)
            if _live(before)[1] != pid:
                raise ValueError("source changed before binding")
            self.data = {
                "attempt": secrets.token_hex(16),
                "source": active.name,
                "schema": pending["fromSchema"],
                "target": dest.name,
                "sockets": sockets,
                "before": before,
                "state": "bound",
                "stopped": None,
                "hook": None,
                "gate": None,
            }
            _create(self.path, json.dumps(self.data).encode())
        if self.data["sockets"] != sockets or self.data["target"] != dest.name:
            raise ValueError("shutdown target or listeners changed")
        source = self.root / "releases" / self.data["source"]
        self.ancestry(source)
        if active == dest:
            if os.readlink(self.root / "previous") != "releases/" + source.name:
                raise ValueError("previous release changed")
        elif active != source:
            raise ValueError("source release changed")
        if self.data["state"] != "bound":
            if (
                active != dest
                or pending["phase"] != "confirming"
                or not (
                    executable(pid, dest) if pid else self.data["state"] == "confirmed"
                )
            ):
                raise ValueError("unconfirmed target on shutdown retry")
            return
        self.check_source(pid, sockets, executable)
        if self.ctl("show", self.service, "-p", "ExecStopPost", "--value"):
            raise ValueError("foreign shutdown hook")
        if not os.path.lexists(self.hook.parent):
            self.hook.parent.mkdir(mode=0o755)
            self.created_dir = self.hook.parent.lstat()
        self.ancestry(self.hook.parent)
        _sync_dir(self.hook.parent.parent)
        self.hook_id = _create(self.hook, SERVICE_DROPIN, 0o644)
        self._save(hook=self.hook_id)
        self._reload(True)
        self.check_source(pid, sockets, executable)

    def check_source(self, pid, sockets, executable):
        before = self.data["before"]
        if (
            self.hook_id
            and _checked_file(self.hook, 0o644, self.hook_id) != SERVICE_DROPIN
        ):
            raise ValueError("shutdown hook changed")
        expected = _live(before)
        if (
            expected != _live(service_snapshot(self.ctl, self.service))
            or expected[1] != pid
            or sockets != self.data["sockets"]
            or not executable(pid, self.root / "releases" / self.data["source"])
        ):
            raise ValueError("original source or listener identity changed")

    def restart(self, pid, sockets, executable):
        self.check_source(pid, sockets, executable)
        self._save(state="restarting")
        self.gate_id = _create(self.gate, self.data["attempt"].encode())
        self._save(gate=self.gate_id)
        restart_checked(
            self.ctl,
            self.service,
            self.data["before"],
            lambda row: self._save(state="observed", stopped=row),
            self._release,
            rejected=lambda row: self._save(state="failed", stopped=row),
        )
        self.cleanup()
        self._save(state="restarted")

    def confirm(self, pid):
        if (
            self.data["state"] not in ("restarted", "confirmed")
            or self.data["hook"]
            or self.data["gate"]
        ):
            raise ValueError("source shutdown not proven")
        _clean_exit(self.data["before"], self.data["stopped"])
        identity = _live(service_snapshot(self.ctl, self.service))
        old_invocation, old_pid, _ = _live(self.data["before"])
        if (
            identity[0] == old_invocation
            or identity[1] == old_pid
            or identity[1] != pid
        ):
            raise ValueError("service invocation was not replaced")
        self._save(state="confirmed")

    def retire(self):
        if (
            self.data["state"] != "confirmed"
            or self.parse(_checked_file(self.path)) != self.data
        ):
            raise ValueError("shutdown evidence changed before cleanup")
        self.unlink(self.path)


def receive(child, event, sha, timeout, *, require, parse, remedy, eof_label="mailctl"):
    # An absolute deadline also covers peers sending an unterminated line.
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while len(raw) < LIMIT:
        left = deadline - time.monotonic()
        require(
            left > 0 and select.select([child.stdout], [], [], left)[0],
            "handoff timeout",
        )
        block = os.read(child.stdout.fileno(), LIMIT + 1 - len(raw))
        if not block:
            if child.wait(timeout=5) == 2:
                raise ValueError(remedy)
            raise ValueError(f"early EOF from {eof_label}")
        raw.extend(block)
        if b"\n" in block:
            break
    require(
        len(raw) <= LIMIT and raw.endswith(b"\n") and raw.count(b"\n") == 1,
        "invalid handoff framing",
    )
    data = parse(raw)
    fields = {"event", "manifestSha256", "expected"}
    if event == "prepared":
        fields.update(
            ("current", "requiresRecoveryPoint", "recoverySetId", "expiresAt")
        )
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
    child.stdin.write(
        (json.dumps({"event": event, "manifestSha256": sha}) + "\n").encode()
    )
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


def source_catalog(data, require):
    require(
        data.get("format") == "setjoin.package.v1"
        and type(data.get("schemaFloor")) is int
        and data["schemaFloor"] == 1
        and type(data.get("schemaVersion")) is int
        and 1 <= data["schemaVersion"] < 2**31
        and data.get("legacySources") == [],
        "unsupported package schema catalog",
    )
    catalog = {}
    for entry in data["files"]:
        match = re.fullmatch(
            r"sql/dbschema/V([0-9]+)__[A-Za-z0-9_]+\.sql", entry["path"]
        )
        if match:
            version = int(match[1])
            require(
                version not in catalog
                and re.fullmatch("[0-9a-f]{64}", entry["sha256"]),
                "invalid package migration identity",
            )
            catalog[version] = (entry["path"], entry["sha256"])
    ordered = sorted(catalog)
    require(
        len(ordered) == data["schemaVersion"]
        and all(version == expected for expected, version in enumerate(ordered, 1))
        and catalog[1][0] == "sql/dbschema/V001__baseline.sql",
        "unsupported package migration inventory",
    )
    return [catalog[version] for version in ordered]


def activate_locked(data, pending, active, dest, ops):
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
    shutdown = ops["shutdown"]

    sha = data["manifestSha256"]
    head = data["schemaVersion"]
    names = listeners()
    phase = pending["phase"]
    fenced = present(fence_path)
    if fenced:
        require(
            parse(read(fence_path, private=True))
            == {"manifestSha256": sha, "listeners": names},
            "maintenance listener set or package changed",
        )
    pid = running()
    switched = active == dest
    serving_target = switched and executable(pid, dest)
    if not switched and pid:
        require(executable(pid, active), "running executable differs from current")
    if phase == "staged":
        require(
            not switched and pid and not fenced,
            "staged upgrade requires a running source",
        )
    if switched:
        require(phase in ("activating", "confirming"), "unexpected active generation")
    retained = {} if fenced else socket_ids(names)
    with owner_ctx(dest) as child, contextlib.ExitStack() as hooks:
        plan = recv(child, "prepared", sha, 1800)
        current = plan["current"]
        required = plan["requiresRecoveryPoint"]
        require(
            type(required) is bool
            and type(current) is int
            and plan["expected"] == head
            and pending["fromSchema"] <= current <= head
            and (
                phase not in ("staged", "draining") or current == pending["fromSchema"]
            )
            and (phase not in ("activating", "confirming") or current == head),
            "unexpected source or target schema",
        )
        require(time.time() < instant(data["expiresAt"]), "expired package")
        additive = False
        if required:
            require(not shutdown.data, "unexpected additive shutdown evidence")
            check_proof(plan)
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
            if fenced or pending["recoverySetId"]:
                require(
                    not shutdown.data
                    and current == head
                    and phase in ("applying", "activating", "confirming")
                    and pending["recoverySetId"]
                    and (switched or (fenced and not pid)),
                    "missing maintenance proof or interlock",
                )
            else:
                additive = True
                hooks.callback(shutdown.cleanup)
                # Pin Rust package admission before any durable binding or
                # daemon reload. A crash without the companion proof blocks.
                if phase == "staged":
                    atomic(pending_path, {**pending, "phase": "applying"})
                shutdown.bind(pending, active, dest, pid, retained, executable)
                if shutdown.data["state"] != "bound" and pid:
                    require(serving_target, "inconsistent running target identity")
                require(
                    socket_ids(names) == retained,
                    "source sockets changed before migration",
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
        require(
            os.readlink(root / "current") == "releases/" + active.name,
            "active generation changed",
        )
        if additive and shutdown.data["state"] == "bound":
            shutdown.check_source(running(), socket_ids(listeners()), executable)
        if not switched:
            pending["phase"] = "activating"
            atomic(pending_path, pending)
            point("previous", active)
            point("current", dest)
        if fenced:
            restore_listeners(names)
        pending["phase"] = "confirming"
        atomic(pending_path, pending)
        if additive:
            if shutdown.data["state"] == "bound":
                shutdown.restart(running(), socket_ids(listeners()), executable)
            elif not pid:
                require(
                    shutdown.data["state"] == "confirmed", "missing prior confirmation"
                )
                ctl("start", service_name, timeout=225)
        elif not serving_target:
            ctl("restart" if pid and not fenced else "start", service_name, timeout=225)
        checked_pid = confirm(dest, 0 if serving_target else pid, names, retained)
        if additive:
            shutdown.confirm(checked_pid)
        require(
            time.time() < instant(data["expiresAt"]),
            "package expired during activation",
        )
        snd(child, "activated", sha)
    require(
        time.time() < instant(data["expiresAt"]), "package expired before publication"
    )
    publish(data["version"], advisory=data["advisory"])
    unlink(blocked_path)
    unlink(pending_path)
    if additive:
        shutdown.retire()
