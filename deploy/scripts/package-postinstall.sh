#!/usr/bin/env bash
# Private Debian/RPM hook. Repository authentication precedes running this
# script and its adjacent mailctl. Manual activation uses the independent copy.
set -euo pipefail

package_locked() {
  local operation="$1" incoming="${2:-}" catalog="${CATALOG_SH:-/usr/local/lib/setjoin/unit-catalog.sh}"
  python3 -I - "$operation" "$incoming" "$catalog" "${SETJOIN_SOCKETS[@]}" <<'PY'
import contextlib
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time
import uuid

ROOT = Path("/opt/setjoin")
RELEASES = ROOT / "releases"
PACKAGES = Path("/usr/lib/setjoin/packages")
CONFIG = Path("/etc/setjoin")
STATE = Path("/var/lib/setjoin")
UNITS = Path("/etc/systemd/system")
PENDING = ROOT / ".package-pending"
BLOCKED = ROOT / ".package-blocked"
FENCE = ROOT / ".package-maintenance"
SERVICE = "setjoind.service"
POLICY = CONFIG / "upgrade.env"
FORMAT = "setjoin.package-pending.v1"
REMEDY = "mailctl backup create && setjoinctl upgrade"
LIMIT = 16 * 1024
VERSION = r"[0-9]{4}\.(?:[1-9]|1[0-2])\.(?:0|[1-9][0-9]*)"
HASH = r"[0-9a-f]{64}"
ARCH = {"x86_64": "amd64", "aarch64": "arm64", "loongarch64": "loong64"}
PHASES = ("staged", "draining", "applying", "activating", "confirming")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
OP, INPUT, CATALOG, *SOCKETS = sys.argv[1:]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def controlled(path, directory=False):
    s = path.lstat()
    kind = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    require(kind and s.st_uid == 0 and not s.st_mode & 0o6022, f"unsafe {path}")
    return s


def ancestry(path):
    for directory in [*reversed(path.parents), path]:
        controlled(directory, True)


def read(path, limit=LIMIT, private=False):
    s = controlled(path)
    require(s.st_mode & 0o400 and s.st_size <= limit, f"unreadable or oversized {path}")
    if private:
        require(stat.S_IMODE(s.st_mode) == 0o600, f"expected mode 0600 on {path}")
    return path.read_bytes()


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), "duplicate JSON key")
    return data


def parse(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(data) is dict, "expected JSON object")
    return data


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, mode=0o600):
    if isinstance(data, dict):
        data = (json.dumps(data, allow_nan=False) + "\n").encode()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        try:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(out.name, path)
            sync(path.parent)
        finally:
            Path(out.name).unlink(missing_ok=True)


def unlink(path):
    path.unlink(missing_ok=True)
    sync(path.parent)


def point(name, release):
    path = ROOT / name
    if present(path):
        require(path.is_symlink(), f"unexpected {name} entry")
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        link = Path(tmp) / name
        link.symlink_to(release.relative_to(ROOT))
        os.replace(link, path)
        sync(ROOT)


def policy():
    if not present(POLICY):
        return True
    setting = None
    for line in read(POLICY).decode("ascii").split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        require(setting is None and line in ("AUTO_RESTART_ON_UPGRADE=true",
                                             "AUTO_RESTART_ON_UPGRADE=false"),
                "invalid or duplicate setting in upgrade.env")
        setting = line.endswith("=true")
    return setting is not False


def instant(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", value),
        "invalid UTC timestamp")
    date, _, fraction = value[:-1].partition(".")
    return dt.datetime.fromisoformat(date + "." + fraction[:6].ljust(6, "0") + "+00:00").timestamp()


def receipt():
    data = parse(read(PENDING, private=True))
    require(set(data) == {"format", "phase", "fromReleaseId", "fromSchema", "toReleaseId",
                          "manifestSha256", "recoverySetId"}
            and data["format"] == FORMAT and data["phase"] in PHASES
            and type(data["fromSchema"]) is int and data["fromSchema"] > 0
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", data["fromReleaseId"])
            and re.fullmatch(VERSION, data["toReleaseId"])
            and re.fullmatch(HASH, data["manifestSha256"])
            and (data["recoverySetId"] is None or valid_uuid(data["recoverySetId"])),
            "invalid package receipt")
    return data


def target(data):
    return RELEASES / (data["toReleaseId"] + "-" + data["manifestSha256"])


def valid_uuid(value):
    return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0


def publish(running, staged=None, advisory=None):
    # Copy only the public fields of the independently authenticated advisory.
    if advisory is not None:
        try:
            advisory = {k: advisory[k] for k in ("channel", "latestVersion", "publishedAt", "expiresAt")}
            require(advisory["channel"] in ("community", "enterprise")
                    and re.fullmatch(VERSION, advisory["latestVersion"])
                    and instant(advisory["publishedAt"]) <= time.time()
                    and instant(advisory["publishedAt"]) < instant(advisory["expiresAt"]), "bad advisory")
        except (TypeError, KeyError, ValueError):
            advisory = None
    atomic(STATE / "release-status.json", {
        "runningVersion": running if re.fullmatch(VERSION, running) else "0.0.0",
        "stagedVersion": staged["version"] if staged else None,
        "stagedManifestSha256": staged["manifestSha256"] if staged else None,
        "stagedExpiresAt": staged["expiresAt"] if staged else None,
        "advisory": advisory,
    }, 0o644)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inventory(root):
    ancestry(root)
    entries = {}
    for path in root.rglob("*"):
        if path.is_dir():
            controlled(path, True)
        else:
            s = controlled(path)
            entries[path.relative_to(root).as_posix()] = (stat.S_IMODE(s.st_mode), s.st_size, digest(path))
    return entries


def tree_hash(files):
    h = hashlib.sha256()
    for name, (mode, size, sha) in sorted(files.items()):
        h.update(f"{name}\0{mode:04o}\0{size}\0{sha}\n".encode())
    return h.hexdigest()


def manifest(path):
    raw = read(path / "release.json", 16 << 20)
    data = parse(raw)
    data["manifestSha256"] = hashlib.sha256(raw).hexdigest()
    return data


def verify(path, expected=None):
    ancestry(path)
    cli = path / "mailctl"
    info = controlled(cli)
    # Independently staged bytes have a previously authenticated digest.
    # Bind the executable to that receipt before asking it to verify the tree.
    if expected is not None:
        pinned = manifest(path)
        require(pinned["manifestSha256"] == expected, "staged manifest changed")
        record, = [r for r in pinned["files"] if r["path"] == "mailctl"]
        require(info.st_size == record["size"] and stat.S_IMODE(info.st_mode) == int(record["mode"], 8)
                and digest(cli) == record["sha256"], "staged mailctl changed")
    result = parse(sp.check_output([path / "mailctl", "package", "verify", "--package", path, "--json"],
                                   env=ENV, timeout=600))
    data = manifest(path)
    require(all(data[k] == result[k] for k in ("manifestSha256", "version", "arch", "sourceCommit",
                                                "schemaVersion", "webmailBuildId"))
            and re.fullmatch(VERSION, data["version"]) and data["arch"] == ARCH[os.uname().machine]
            and type(data["schemaVersion"]) is int and data["schemaVersion"] > 0
            and instant(data["publishedAt"]) <= time.time() < instant(data["expiresAt"]),
            "package identity or lifetime mismatch")
    data["advisory"] = result["advisory"]
    return data


def stage(path, data, dest):
    if present(dest):
        require(verify(dest, data["manifestSha256"])["manifestSha256"] == data["manifestSha256"], "different staged bytes")
        return
    files = inventory(path)
    reserve = data["minimumFreeBytes"]
    require(shutil.disk_usage(RELEASES).free >= reserve + sum(v[1] for v in files.values()) + (1 << 20),
            "insufficient space to stage package")
    tmp = Path(tempfile.mkdtemp(dir=RELEASES, prefix=".incoming-"))
    try:
        for name, (mode, _, _) in files.items():
            out = tmp / name
            out.parent.mkdir(parents=True, exist_ok=True)
            with (path / name).open("rb") as src, out.open("xb") as dst:
                shutil.copyfileobj(src, dst)
                dst.flush()
                os.fchmod(dst.fileno(), mode)
                os.fsync(dst.fileno())
        require(inventory(tmp) == files, "staged copy changed")
        require(verify(tmp, data["manifestSha256"])["manifestSha256"] == data["manifestSha256"], "staged manifest changed")
        for directory, _, _ in os.walk(tmp, topdown=False):
            os.chmod(directory, 0o755)
            sync(directory)
        os.rename(tmp, dest)
        sync(RELEASES)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def source_info(active, data):
    files = inventory(active)
    if "release.json" in files:
        old = manifest(active)
        require(active.name == old["version"] + "-" + old["manifestSha256"]
                and re.fullmatch(VERSION, old["version"]), "active release identity mismatch")
        for record in old["files"]:
            require(files.pop(record["path"], None) == (int(record["mode"], 8), record["size"], record["sha256"]),
                    "changed active release")
        require(files.keys() <= {"release.json", "release.json.sig", "advisory.json", "advisory.json.sig"},
                "unexpected active release files")
        return old["version"], old["schemaVersion"], False
    tree = tree_hash(files)
    matches = [r for r in data["legacySources"] if r["treeSha256"] == tree]
    require(len(matches) == 1, "unqualified pre-package source")
    return matches[0]["sourceReleaseId"], matches[0]["schemaVersion"], True


def ctl(*args, timeout=20):
    return sp.check_output(["systemctl", *args], env=ENV, timeout=timeout, text=True).strip()


def prop(unit, key):
    return ctl("show", unit, "-p", key, "--value")


def running():
    state = prop(SERVICE, "ActiveState")
    if state in ("inactive", "failed"):
        return 0
    pid = int(prop(SERVICE, "MainPID"))
    # A synchronously started Type=notify unit reaches running after READY=1.
    require(state == "active" and prop(SERVICE, "Type") == "notify"
            and prop(SERVICE, "SubState") == "running" and pid > 0, "service is not ready")
    return pid


def executable(pid, release):
    return pid and os.path.samefile(f"/proc/{pid}/exe", release / "setjoind")


def registration(legacy=False):
    command = 'source "$1"; check_setjoind_layout "$2" "$3" && '
    command += 'check_legacy_setjoind_registration' if legacy else 'check_setjoind_registration'
    sp.run(["bash", "-eu", "-c", command + ' "$2" "$3/current"', "check", CATALOG, UNITS, ROOT],
           env=ENV, check=True, timeout=15)


def listeners():
    names = [name for name in SOCKETS if present(UNITS / name)]
    require(names and names[0] == "setjoind.socket", "primary HTTP listener missing")
    for name in names:
        controlled(UNITS / name)
        require(ctl("is-enabled", name) == "enabled", f"listener disabled: {name}")
    return names


def socket_ids(names):
    ids = {}
    for name in names:
        require(prop(name, "SubState") in ("listening", "running"), f"inactive listener: {name}")
        ids[name] = prop(name, "InvocationID")
        require(ids[name], "missing socket invocation")
    return ids


def confirm(dest, old_pid, names, retained):
    require(os.readlink(ROOT / "current") == "releases/" + dest.name, "wrong active link")
    registration()
    pid = running()
    require(pid != old_pid and executable(pid, dest), "wrong service executable or PID")
    require(listeners() == names, "listener set changed")
    ids = socket_ids(names)
    require(not retained or ids == retained, "additive restart replaced listeners")
    listen = re.findall(r"^ListenStream=(.+)$", (UNITS / names[0]).read_text(), re.M)
    require(len(listen) == 1, "missing loopback endpoint")
    def get(endpoint, *flags):
        return sp.check_output(["curl", "--noproxy", "*", "--fail", "--silent", "--show-error",
                                "--max-time", "5", "--max-filesize", "65536", *flags,
                                "http://" + listen[0] + endpoint], env=ENV, timeout=7).strip()
    require(get("/_gateway/healthz") == b"ok" and get("/ready", "-o", "/dev/null", "-w", "%{http_code}") == b"200",
            "health or readiness failed")
    keys = parse(get("/.well-known/jwks.json")).get("keys")
    require(isinstance(keys, list) and keys and running() == pid, "unstable PID or empty JWKS")


def maintenance(names, enable):
    # Persist the block in /etc, including over reboot. Never disable a
    # listener or change the operator's enablement links.
    body = f"[Unit]\nConditionPathExists=!{FENCE}\n".encode()
    for name in [SERVICE, *names]:
        directory = UNITS / (name + ".d")
        path = directory / "90-setjoin-maintenance.conf"
        if enable:
            directory.mkdir(mode=0o755, exist_ok=True)
            controlled(directory, True)
            sync(UNITS)
        if present(path):
            require(read(path) == body, "foreign maintenance interlock")
        if enable:
            atomic(path, body, 0o644)
        elif present(path):
            unlink(path)
    ctl("daemon-reload")


def restore_listeners(names):
    maintenance(names, False)
    for name in names:
        ctl("start", name)
    socket_ids(names)
    unlink(FENCE)


def check_proof(prepared):
    try:
        valid = valid_uuid(prepared["recoverySetId"])
        left = instant(prepared["expiresAt"]) - time.time()
        require(valid and 0 < left <= 86400, REMEDY)
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError(REMEDY) from exc


def drain(names, prepared, pending):
    check_proof(prepared)
    pending.update(phase="draining", recoverySetId=prepared["recoverySetId"])
    atomic(PENDING, pending)
    atomic(FENCE, {"manifestSha256": pending["manifestSha256"], "listeners": names})
    maintenance(names, True)
    for name in [*names[1:], names[0], SERVICE]:
        check_proof(prepared)
        ctl("stop", name, timeout=50)
    for unit in [SERVICE, *names]:
        require(prop(unit, "ActiveState") == "inactive", "incomplete maintenance stop")
    require(prop(SERVICE, "Result") == "success", "service did not drain cleanly")
    check_proof(prepared)


OLD_UNIT = UNITS / "setjoin-updater.service"
OLD_BIN = Path("/usr/libexec/setjoin-updater")
OLD_RECOVERY = Path("/usr/libexec/setjoin-recovery")
OLD_CONFIG = Path("/etc/setjoin-updater")
JOURNAL = Path("/var/lib/setjoin-updater/journal")


def reconcile_legacy():
    # Only the predecessor understands its checksummed journal and database
    # reconciliation. Run its fixed idle check before and after fencing claims.
    if not any(present(p) for p in (OLD_UNIT, OLD_BIN, OLD_RECOVERY, OLD_CONFIG / "updater-dsn",
                                    OLD_CONFIG / "execution.json", JOURNAL / "rust-events.jsonl")):
        return
    controlled(OLD_UNIT)
    ancestry(OLD_BIN.parent)
    controlled(OLD_BIN)
    ancestry(OLD_CONFIG)
    ancestry(JOURNAL)
    execution = parse(read(OLD_CONFIG / "execution.json"))
    require(execution.get("version") == 1 and execution.get("enabled") is False,
            "disable legacy execution and reconcile outstanding work before adoption")
    def idle():
        sp.run([OLD_BIN, "check-swap"], check=True, env=ENV, timeout=30)
    idle()
    ctl("disable", "--now", OLD_UNIT.name, timeout=50)
    require(prop(OLD_UNIT.name, "ActiveState") == "inactive", "legacy service is still active")
    idle()
    # Preserve evidence and the original recovery keys independently of the
    # executable. V336 checks for live intents and approvals under the DB lock.
    archive = ROOT / ".legacy-evidence"
    archive.mkdir(mode=0o700, exist_ok=True)
    controlled(archive, True)
    require(stat.S_IMODE(archive.stat().st_mode) == 0o700, "unsafe evidence directory")
    for path in (JOURNAL / "rust-events.jsonl", OLD_UNIT, OLD_CONFIG / "execution.json"):
        if present(path):
            contents = read(path, 64 << 20)
            saved = archive / path.name
            if present(saved):
                require(read(saved, 64 << 20) == contents, "legacy evidence changed")
            else:
                atomic(saved, contents)
    atomic(archive / "idle", b"reconciled\n")


def retire_legacy():
    archive = ROOT / ".legacy-evidence"
    if not present(archive / "idle"):
        return
    # Recovery access, secret and HMAC files remain operator-owned. Never
    # delete the directory or other keys, including offline client trust.
    for path in (OLD_UNIT, OLD_BIN, OLD_RECOVERY,
                 OLD_CONFIG / "updater-dsn", OLD_CONFIG / "owner-dsn", OLD_CONFIG / "app-worker-dsn",
                 OLD_CONFIG / "probe-credential.json", OLD_CONFIG / "execution.json", JOURNAL / "rust-events.jsonl"):
        if present(path):
            if path.name == "rust-events.jsonl":
                require(digest(archive / path.name) == digest(path), "unreconciled journal")
            unlink(path)
    ctl("daemon-reload")
    unlink(archive / "idle")


def pin_legacy(names):
    unit = UNITS / SERVICE
    raw = read(unit)
    if b"SETJOIND_SOCKET_" not in raw:
        pins = []
        for name in names:
            socket = read(UNITS / name).decode()
            fd, = re.findall(r"^FileDescriptorName=(.+)$", socket, re.M)
            address, = re.findall(r"^ListenStream=(.+)$", socket, re.M)
            require(re.fullmatch(r"[a-z]+", fd) and re.fullmatch(r"[][0-9a-fA-F.:]+", address),
                    "invalid legacy socket")
            pins.append(f"Environment=SETJOIND_SOCKET_{fd.upper()}={address}\n")
        require(raw.count(b"[Service]\n") == 1, "invalid legacy service")
        atomic(unit, raw.replace(b"[Service]\n", b"[Service]\n" + "".join(pins).encode()), 0o644)
    registration()


def receive(child, event, sha, timeout):
    # An absolute deadline also covers peers sending an unterminated line.
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while len(raw) < LIMIT:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([child.stdout], [], [], left)[0], "handoff timeout")
        block = os.read(child.stdout.fileno(), LIMIT + 1 - len(raw))
        if not block:
            if child.wait(timeout=5) == 2:
                raise ValueError(REMEDY)
            raise ValueError("early EOF from mailctl")
        raw.extend(block)
        if b"\n" in block:
            break
    require(len(raw) <= LIMIT and raw.endswith(b"\n") and raw.count(b"\n") == 1, "invalid handoff framing")
    data = parse(raw)
    fields = {"event", "manifestSha256", "expected"}
    if event == "prepared":
        fields.update(("current", "requiresRecoveryPoint", "recoverySetId", "expiresAt"))
    require(data.keys() == fields and data["event"] == event and data["manifestSha256"] == sha
            and type(data["expected"]) is int, "unexpected handoff message")
    return data


def send(child, event, sha):
    require(child.poll() is None, "mailctl exited during handoff")
    child.stdin.write((json.dumps({"event": event, "manifestSha256": sha}) + "\n").encode())
    child.stdin.flush()


@contextlib.contextmanager
def owner(dest):
    # mailctl resolves the root-only direct owner store itself. Only the
    # operator's recovery profile is inherited. No service gets this env.
    keys = ("BACKUP_ENDPOINT", "BACKUP_REGION", "BACKUP_BUCKET", "BACKUP_ACCESS_KEY_FILE",
            "BACKUP_SECRET_KEY_FILE", "RECOVERY_PROTECTED_KEY_ID",
            "RECOVERY_SET_HMAC_KEY_FILE", "DB_ENCRYPTION_KEY_FILE", "DB_BACKUP_DSN")
    env = {**ENV, **{k: os.environ[k] for k in keys if k in os.environ}}
    with sp.Popen([dest / "mailctl", "schema", "apply", "--yes", "--handoff", "--package", dest],
                  env=env, stdin=sp.PIPE, stdout=sp.PIPE) as child:
        try:
            yield child
            child.stdin.close()
            require(child.wait(timeout=60) == 0 and not child.stdout.read(1), "final schema verification failed")
        finally:
            if child.poll() is None:
                child.kill()


@contextlib.contextmanager
def activation_lock():
    import errno
    import fcntl

    ancestry(STATE)
    lock_path = STATE / ".activation-lock"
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
            and s.st_uid == 0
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


def activate(data, pending, active, dest, legacy):
    with activation_lock():
        _activate_locked(data, pending, active, dest, legacy)


def _activate_locked(data, pending, active, dest, legacy):
    sha = data["manifestSha256"]
    head = data["schemaVersion"]
    names = listeners()
    phase = pending["phase"]
    fenced = present(FENCE)
    if fenced:
        require(parse(read(FENCE, private=True)) == {"manifestSha256": sha, "listeners": names},
                "maintenance listener set or package changed")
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
    with owner(dest) as child:
        plan = receive(child, "prepared", sha, 1800)
        current = plan["current"]
        required = plan["requiresRecoveryPoint"]
        require(type(required) is bool and type(current) is int and plan["expected"] == head
                and pending["fromSchema"] <= current <= head
                and (phase not in ("staged", "draining") or current == pending["fromSchema"])
                and (phase not in ("activating", "confirming") or current == head),
                "unexpected source or target schema")
        require(time.time() < instant(data["expiresAt"]), "expired package")
        if required:
            check_proof(plan)
            if legacy and phase == "staged":
                reconcile_legacy()
            try:
                drain(names, plan, pending)
            except ValueError as exc:
                # The live owner has verified this precise source under lock.
                # Before continue it cannot have run any SQL migrations. Once
                # continue is sent, only locked reconciliation can authorize a start.
                if (str(exc) == REMEDY and phase in ("staged", "draining")
                        and child.poll() is None and active_path() == active
                        and current == pending["fromSchema"] and not switched):
                    if present(FENCE):
                        restore_listeners(names)
                    if not running():
                        ctl("start", SERVICE, timeout=90)
                    require(executable(running(), active), "source did not recover")
                    pending.update(phase="staged", recoverySetId=None)
                    atomic(PENDING, pending)
                raise
            fenced = True
            retained = {}
        else:
            require(plan["recoverySetId"] is None and plan["expiresAt"] is None,
                    "unexpected recovery evidence")
            if legacy or fenced or pending["recoverySetId"]:
                require(current == head and phase in ("applying", "activating", "confirming")
                        and pending["recoverySetId"] and (switched or (fenced and not pid)),
                        "missing maintenance proof or interlock")
        if not switched:
            pending["phase"] = "applying"
            atomic(PENDING, pending)
        if required:
            check_proof(plan)
        send(child, "continue", sha)
        ready = receive(child, "schemaReady", sha, 3600)
        require(ready["expected"] == head and time.time() < instant(data["expiresAt"]),
                "unexpected provisioned schema or expired release")
        require(os.readlink(ROOT / "current") == "releases/" + active.name, "active generation changed")
        if not switched:
            pending["phase"] = "activating"
            atomic(PENDING, pending)
            if legacy:
                if pending["fromSchema"] < 336:
                    pin_legacy(names)
                retire_legacy()
            point("previous", active)
            point("current", dest)
        if fenced:
            restore_listeners(names)
        pending["phase"] = "confirming"
        atomic(PENDING, pending)
        if not serving_target:
            ctl("restart" if pid and not fenced else "start", SERVICE, timeout=225)
        confirm(dest, 0 if serving_target else pid, names, retained)
        send(child, "activated", sha)
    publish(data["version"], advisory=data["advisory"])
    unlink(BLOCKED)
    unlink(PENDING)


def active_path():
    link = os.readlink(ROOT / "current")
    require(re.fullmatch(r"releases/[A-Za-z0-9][A-Za-z0-9._-]*", link), "unsafe current link")
    path = ROOT / link
    ancestry(path)
    return path


def prepare_state():
    # Older installations gave the service the entire state directory.
    # Preserve writable subdirectories but reserve the parent for root.
    ancestry(STATE.parent)
    if present(STATE):
        s = STATE.lstat()
        require(stat.S_ISDIR(s.st_mode), "invalid state directory")
        if s.st_uid != 0 or s.st_mode & 0o022:
            import pwd
            require(s.st_uid == pwd.getpwnam("setjoin").pw_uid, "unexpected state owner")
            os.chown(STATE, 0, 0)
            os.chmod(STATE, 0o755)
    else:
        STATE.mkdir(mode=0o755)
    ancestry(STATE)
    for path in (ROOT, STATE, RELEASES):
        require(shutil.disk_usage(path).free >= 1 << 20, "insufficient receipt space")


def show():
    require(present(PENDING), "maintenance interlock without a package receipt")
    pending = receipt()
    phase = pending["phase"]
    dest = target(pending)
    data = manifest(dest)
    require(data["manifestSha256"] == pending["manifestSha256"]
            and time.time() < instant(data["expiresAt"]), "invalid or expired staged release")
    blocked = present(BLOCKED)
    print("package:", "blocked" if blocked else "pending", phase, pending["toReleaseId"])
    return int(blocked or phase != "staged" or present(FENCE))


def run():
    ancestry(ROOT)
    if OP == "status":
        return show()
    require(not present(ROOT / ".refresh-pending"), "finish upgrade.sh recover first")
    ancestry(CONFIG)
    if OP in ("bootstrap", "installed"):
        prepare_state()
        path = Path(INPUT)
        if OP == "installed":
            require(active_path() == path, "incorrect initial generation")
        data = verify(path, path.name.rsplit("-", 1)[1] if OP == "installed" else None)
        dest = RELEASES / (data["version"] + "-" + data["manifestSha256"])
        if OP == "bootstrap":
            require(not present(ROOT / "current") or active_path() == dest, "use setjoinctl upgrade")
            stage(path, data, dest)
            print(dest)
        else:
            require(active_path() == dest, "incorrect initial generation")
            publish(data["version"], advisory=data["advisory"])
        return 0
    auto = policy()
    pending = receipt() if present(PENDING) else None
    require(pending or not present(FENCE), "orphaned maintenance interlock")
    active = active_path()
    prepare_state()
    if OP == "manual":
        require(pending, "no staged package")
        path = target(pending)
    else:
        path = Path(INPUT)
        require(path.parent == PACKAGES and re.fullmatch(VERSION + "-(amd64|arm64|loong64)", path.name),
                "invalid package location")
        if pending and pending["phase"] != "staged":
            ancestry(path)
            controlled(path / "release.json")
            require(path.name == pending["toReleaseId"] + "-" + ARCH[os.uname().machine]
                    and digest(path / "release.json") == pending["manifestSha256"],
                    "resume the incomplete activation with setjoinctl upgrade")
    try:
        data = verify(path, pending["manifestSha256"] if OP == "manual" else None)
        version, sha = data["version"], data["manifestSha256"]
        dest = RELEASES / (version + "-" + sha)
        if OP == "manual":
            require(dest == path, "receipt and staged package differ")
        else:
            require(path.name == version + "-" + data["arch"], "package directory mismatch")
        old, schema, legacy = source_info(active, data)
        if legacy and b"SETJOIND_SOCKET_" not in read(UNITS / SERVICE):
            registration(legacy=True)
        else:
            registration()
        for name in ("setjoind", "setjoind-auth", "federation", "storage", "smtp", "tls"):
            path_env = CONFIG / (name + ".env")
            require(path_env.is_file() and not path_env.is_symlink(), "missing runtime projection")
        if pending and dest != target(pending):
            require(pending["phase"] == "staged" and not present(FENCE), "conflicting package receipt")
            pending = None
        if active == dest and not pending:
            confirm(dest, 0, listeners(), {})
            publish(version, advisory=data["advisory"])
            return 0
        if active != dest:
            require(legacy or tuple(map(int, old.split("."))) < tuple(map(int, version.split("."))),
                    "downgrade or conflicting active version")
            if pending:
                require((pending["fromReleaseId"], pending["fromSchema"]) == (old, schema),
                        "source differs from receipt")
        if not pending:
            pending = dict(format=FORMAT, phase="staged", fromReleaseId=old, fromSchema=schema,
                           toReleaseId=version, manifestSha256=sha, recoverySetId=None)
        if OP != "manual":
            stage(path, data, dest)
        atomic(PENDING, pending)
        receipt()
    except Exception:
        if present(PENDING) and (OP == "manual" or not present(target(receipt()))
                                 or time.time() >= instant(manifest(target(receipt()))["expiresAt"])):
            publish(receipt()["fromReleaseId"])
            atomic(BLOCKED, b"verification\n")
        raise
    if active != dest:
        publish(old, data, data["advisory"])
    if OP == "automatic" and not auto:
        require(pending["phase"] == "staged", "interrupted activation requires setjoinctl upgrade")
        unlink(BLOCKED)
        print("Verified package staged. Run setjoinctl upgrade.")
        return 0
    try:
        activate(data, pending, active, dest, legacy)
    except Exception:
        atomic(BLOCKED, b"activation\n")
        if time.time() >= instant(data["expiresAt"]):
            publish(old)
        raise
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run())
    except (OSError, ValueError, TypeError, KeyError, sp.SubprocessError) as error:
        print("package blocked:", error, file=sys.stderr)
        sys.exit(1)
PY
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  [[ $EUID == 0 && $# == 1 ]] || exit 2
  unset INSTALL_DIR SETJOIN_INSTALL_LOCK
  CATALOG_SH=/usr/local/lib/setjoin/unit-catalog.sh
  # shellcheck source=../generated/unit-catalog.sh
  source "$CATALOG_SH"
  lock_installation
  package_locked automatic "$1"
fi
