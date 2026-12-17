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
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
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
ACTIVATION_LIB = None
_ACTIVATION_MOD = None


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
    return pid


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


def legacy_lines(raw):
    text = raw.decode()
    # splitlines also treats lone CR and several control characters as line
    # breaks. Do not let them hide a setting inside another physical line.
    require(not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]|\r(?!\n)", text),
            "invalid legacy line ending")
    return text.splitlines(keepends=True)


def legacy_directives(raw):
    # The catalog checks directive identities. Keep the same simple, single-line
    # grammar when distinguishing actual pin assignments from comments.
    section = None
    for line in legacy_lines(raw):
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        require(not line.endswith("\\"), "invalid legacy continuation")
        if line.startswith("["):
            require(re.fullmatch(r"\[[A-Za-z][A-Za-z0-9-]*\]", line), "invalid legacy section")
            section = line
            continue
        key, sep, value = line.partition("=")
        require(section and sep and key.strip(), "invalid legacy directive")
        yield section, key.strip(), value.strip()


def legacy_registration(*, allow_unpinned=True):
    raw = read(UNITS / SERVICE)
    sockets = {name: read(UNITS / name) for name in SOCKETS if present(UNITS / name)}
    service = pinned = False
    for section, key, value in legacy_directives(raw):
        if section == "[Service]":
            service = True
        if "SETJOIND_SOCKET_" in key or "SETJOIND_SOCKET_" in value:
            require(section == "[Service]" and key == "Environment"
                    and value.startswith("SETJOIND_SOCKET_"), "misplaced legacy pin")
            pinned = True
    require(service, "invalid legacy service")
    # A partial set is never a candidate for repair. Require the entire strict
    # registration on a retry which already published the unit.
    registration(legacy=allow_unpinned and not pinned)
    return raw, sockets, pinned


def pin_legacy(raw, sockets, pinned):
    pins = []
    for name, socket in sockets.items():
        fields = [(k, v) for section, k, v in legacy_directives(socket) if section == "[Socket]"]
        fd, = [v for k, v in fields if k == "FileDescriptorName"]
        address, = [v for k, v in fields if k == "ListenStream"]
        expected = "http" if name == "setjoind.socket" else name.removeprefix("setjoin-").removesuffix(".socket")
        host, sep, port = address.rpartition(":")
        require(fd == expected and re.fullmatch(r"[0-9]+", port) and 1 <= int(port) <= 65535,
                "invalid legacy socket")
        if sep:
            if host.startswith("[") and host.endswith("]"):
                ip = ipaddress.IPv6Address(host[1:-1])
                require(ip.scope_id is None, "invalid legacy IPv6 scope")
            else:
                ip = ipaddress.IPv4Address(host)
            require(fd != "http" or ip.is_loopback, "invalid legacy HTTP endpoint")
        else:
            require(fd != "http", "missing legacy HTTP host")
        pins.append(f"Environment=SETJOIND_SOCKET_{fd.upper()}={address}")
    if pinned:
        return raw
    # V335 appends a separate [Service] for TLS ReadWritePaths. Preserve every
    # section and add one block, including when the final directive lacks LF.
    nl = b"\r\n" if b"\r\n" in raw else b"\n"
    prefix = raw if raw.endswith(b"\n") else raw + nl
    return prefix + nl + b"[Service]" + nl + nl.join(p.encode() for p in pins) + nl


def _unquote_env(raw):
    quote = '"'
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        raw, quote = raw[1:-1], raw[0]
    require(not any(c in raw for c in ("'", '"', "\\")), "ambiguous legacy control setting")
    return raw, quote


def enable_legacy_control(raw):
    lines = legacy_lines(raw)
    defaults = {"RUST_WORKERS_ON": '"setup-control"', "SETJOIN_CONTROL_SOCKET": '"/run/setjoin/control.sock"'}
    seen = set()
    for i, line in enumerate(lines):
        if line.lstrip().startswith(("#", ";")):
            continue
        require(not line.rstrip().endswith("\\"), "ambiguous legacy environment continuation")
        key, sep, value = line.partition("=")
        value = value.strip()
        # An open quote in another assignment can swallow the worker setting.
        if value.startswith(('"', "'")):
            pattern = r'"(?:[^"\\]|\\.)*"' if value.startswith('"') else r"'[^']*'"
            require(re.fullmatch(pattern, value), "ambiguous legacy environment quoting")
        if key.strip() not in defaults:
            continue
        require(sep and key in defaults and key not in seen, "duplicate or ambiguous legacy control setting")
        seen.add(key)
        val, quote = _unquote_env(value)
        end = line[len(line.rstrip("\r\n")):]
        if key == "RUST_WORKERS_ON":
            workers = [w.strip() for w in val.split(",") if w.strip()]
            require(workers.count("setup-control") <= 1, "duplicate setup-control worker")
            if "setup-control" not in workers:
                workers.append("setup-control")
                lines[i] = f"{key}={quote}{','.join(workers)}{quote}{end}"
        elif val:
            require(val.startswith("/") and not val.endswith("/") and val.isprintable()
                    and not {".", ".."}.intersection(val.split("/")) and len(val.encode()) <= 107,
                    "invalid legacy control socket")
        else:
            lines[i] = f"{key}={defaults[key]}{end}"
    nl = "\r\n" if b"\r\n" in raw else "\n"
    for key, default in defaults.items():
        if key not in seen:
            if lines and not lines[-1].endswith("\n"):
                lines.append(nl)
            lines.append(f"{key}={default}{nl}")
    return "".join(lines).encode()


def legacy_changes(names):
    raw, sockets, pinned = legacy_registration()
    require(list(sockets) == names, "legacy listeners changed")
    unit = UNITS / SERVICE
    path = CONFIG / "setjoind.env"
    env = read(path, limit=64 * 1024)
    service = pin_legacy(raw, sockets, pinned)
    control = enable_legacy_control(env)
    require(len(service) <= LIMIT and len(control) <= 64 * 1024, "oversized legacy projection")
    return sockets, ((unit, raw, service, stat.S_IMODE(controlled(unit).st_mode)),
                     (path, env, control, stat.S_IMODE(controlled(path).st_mode)))


def activation_lib():
    global _ACTIVATION_MOD
    if _ACTIVATION_MOD is not None:
        return _ACTIVATION_MOD
    lib_path = ACTIVATION_LIB or (Path(CATALOG).resolve().parent / "lib-activation.py")
    ancestry(lib_path.parent)
    s = controlled(lib_path)
    require(s.st_mode & 0o400 and s.st_size <= 128 * 1024, f"unreadable or oversized {lib_path}")
    spec = importlib.util.spec_from_file_location("setjoin_activation", lib_path)
    require(spec is not None and spec.loader is not None, f"cannot load {lib_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _ACTIVATION_MOD = mod
    return mod


def receive(child, event, sha, timeout):
    return activation_lib().receive(
        child, event, sha, timeout, require=require, parse=parse, remedy=REMEDY, eof_label="mailctl"
    )


def send(child, event, sha):
    return activation_lib().send(child, event, sha, require=require, peer_label="mailctl")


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


def activation_lock():
    owner_uid = controlled(STATE, True).st_uid
    return activation_lib().activation_lock(STATE, owner_uid, ancestry, present, controlled, require)


def activate(data, pending, active, dest, legacy, shutdown):
    with activation_lock():
        _activate_locked(data, pending, active, dest, legacy, shutdown)


def _activate_locked(data, pending, active, dest, legacy, shutdown):
    # Validate both conversions before the owner session or drain. A deferred
    # package never reaches this point. Nothing is published until schemaReady.
    plan = legacy_changes(listeners()) if legacy and pending["fromSchema"] < 336 else None

    def after_schema_ready(_pending, names):
        if plan is not None:
            require(legacy_changes(names) == plan, "legacy activation inputs changed")
            _, files = plan
            for path, old, new, mode in files:
                if old != new:
                    atomic(path, new, mode)
                if path == UNITS / SERVICE:
                    registration()
            # Fenced listener restoration always reloads systemd before start,
            # including a retry where both files were already published.
        retire_legacy()

    activation_lib().activate_locked(
        data, pending, active, dest, legacy,
        {
            "require": require, "present": present, "read": read, "parse": parse,
            "atomic": atomic, "unlink": unlink, "point": point, "instant": instant,
            "check_proof": check_proof, "drain": drain, "restore_listeners": restore_listeners,
            "ctl": ctl, "confirm": confirm, "publish": publish, "running": running, "shutdown": shutdown,
            "executable": executable, "socket_ids": socket_ids, "active_path": active_path,
            "listeners": listeners, "root": ROOT, "pending_path": PENDING,
            "blocked_path": BLOCKED, "fence_path": FENCE, "service_name": SERVICE,
            "remedy": REMEDY, "receive": receive, "send": send, "owner_ctx": owner,
            "before_drain": reconcile_legacy if legacy else None,
            "after_schema_ready": after_schema_ready if legacy else None,
        },
    )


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


def shutdown_markers():
    return (present(ROOT / ".package-shutdown") or present(ROOT / ".package-shutdown-gate")
            or present(UNITS / (SERVICE + ".d") / "90-setjoin-shutdown.conf"))


def show():
    if not present(PENDING):
        if shutdown_markers():
            raise ValueError("orphaned shutdown evidence")
        raise ValueError("maintenance interlock without a package receipt")
    pending = receipt()
    phase = pending["phase"]
    dest = target(pending)
    data = manifest(dest)
    require(data["manifestSha256"] == pending["manifestSha256"]
            and time.time() < instant(data["expiresAt"]), "invalid or expired staged release")
    blocked = present(BLOCKED) or (phase == "staged" and shutdown_markers())
    print("package:", "blocked" if blocked else "pending", phase, pending["toReleaseId"])
    return int(blocked or phase != "staged" or present(FENCE))


def run():
    ancestry(ROOT)
    if OP == "status":
        return show()
    require(not present(ROOT / ".refresh-pending"), "finish upgrade.sh recover first")
    ancestry(CONFIG)
    if OP in ("bootstrap", "installed"):
        require(not present(PENDING) and not present(FENCE) and not shutdown_markers(),
                "finish the interrupted upgrade before installation")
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
    shutdown = activation_lib().Shutdown(ROOT, UNITS, ctl, ancestry, atomic, unlink, parse)
    if shutdown.present():
        with activation_lock():
            try:
                shutdown.recover(pending)
            except Exception:
                atomic(BLOCKED, b"activation\n")
                raise
    if OP == "manual":
        require(pending, "no staged package")
        path = target(pending)
    else:
        path = Path(INPUT)
        require(path.parent == PACKAGES and re.fullmatch(VERSION + "-(amd64|arm64|loong64)", path.name),
                "invalid package location")
        if pending and (pending["phase"] != "staged" or shutdown.data):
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
        if legacy and schema < 336:
            legacy_registration()
        elif pending and active == dest and pending["fromSchema"] < 336:
            legacy_registration(allow_unpinned=False)
        else:
            registration()
        for name in ("setjoind", "setjoind-auth", "federation", "storage", "smtp", "tls"):
            path_env = CONFIG / (name + ".env")
            require(path_env.is_file() and not path_env.is_symlink(), "missing runtime projection")
        if pending and dest != target(pending):
            require(not shutdown.data and pending["phase"] == "staged" and not present(FENCE), "conflicting package receipt")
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
        require(not shutdown.data and pending["phase"] == "staged", "interrupted activation requires setjoinctl upgrade")
        unlink(BLOCKED)
        print("Verified package staged. Run setjoinctl upgrade.")
        return 0
    try:
        activate(data, pending, active, dest, legacy, shutdown)
    except Exception:
        atomic(BLOCKED, b"activation\n")
        if time.time() >= instant(data["expiresAt"]):
            publish(pending["fromReleaseId"])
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
