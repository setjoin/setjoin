#!/usr/bin/env bash
# Host-side controller for socket-preserving OCI Compose upgrades.
set -euo pipefail

if [[ ${BASH_SOURCE[0]} == /usr/local/sbin/* && ${BASH_SOURCE[0]} == "$0" ]]; then
  unset INSTALL_DIR STATE_DIR OCI_UNITS_DIR OCI_PROJECTIONS_DIR COMPOSE_FILE \
    DOCKER_BIN CURL_BIN SETJOIN_UNIT_CATALOG SETJOIN_INSTALL_LOCK \
    SETJOIN_OCI_ALLOW_NON_ROOT CONTAINER_OPT_DIR
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
export INSTALL_DIR="${INSTALL_DIR:-/opt/setjoin}"
export STATE_DIR="${STATE_DIR:-/var/lib/setjoin}"
export OCI_UNITS_DIR="${OCI_UNITS_DIR:-/etc/setjoin/oci/units}"
export OCI_PROJECTIONS_DIR="${OCI_PROJECTIONS_DIR:-/etc/setjoin/oci/projections}"
export CONTAINER_OPT_DIR="${CONTAINER_OPT_DIR:-/opt/setjoin}"
export COMPOSE_FILE="${COMPOSE_FILE:-$REPO_ROOT/deploy/oci/compose.yml}"

CATALOG_SH="${SETJOIN_UNIT_CATALOG:-}"
if [ -z "$CATALOG_SH" ]; then
  if [ -r /usr/local/lib/setjoin/unit-catalog.sh ]; then
    CATALOG_SH=/usr/local/lib/setjoin/unit-catalog.sh
  else
    CATALOG_SH="$REPO_ROOT/deploy/generated/unit-catalog.sh"
  fi
fi

usage() {
  cat <<'EOF'
Usage: compose-upgrade.sh [upgrade|status]

Requires RUNTIME_SHA256 and CANDIDATE_SHA256 (64 lowercase hex chars each) for
upgrade/resume transitions.
EOF
}

op="${1:-upgrade}"
case "$op" in
  upgrade | status)
    if [ "$#" -gt 1 ]; then
      usage >&2
      exit 2
    fi
    ;;
  -h | --help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  if [ "${SETJOIN_OCI_ALLOW_NON_ROOT:-0}" != "1" ] || [ "$INSTALL_DIR" = "/opt/setjoin" ]; then
    echo 'compose-upgrade.sh: must run as root' >&2
    exit 1
  fi
fi

[ -r "$CATALOG_SH" ] || {
  echo "compose-upgrade.sh: missing unit catalog: $CATALOG_SH" >&2
  exit 1
}
# shellcheck source=../generated/unit-catalog.sh
source "$CATALOG_SH"

if [ "$op" = "upgrade" ]; then
  [[ ${RUNTIME_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || {
    echo 'compose-upgrade.sh: RUNTIME_SHA256 must be a 64-hex digest' >&2
    exit 1
  }
  [[ ${CANDIDATE_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || {
    echo 'compose-upgrade.sh: CANDIDATE_SHA256 must be a 64-hex digest' >&2
    exit 1
  }
  [ -f "$COMPOSE_FILE" ] || {
    echo "compose-upgrade.sh: missing compose file: $COMPOSE_FILE" >&2
    exit 1
  }
fi

lock_installation

python3 -I - "$op" "$CATALOG_SH" "${SETJOIN_SOCKETS[@]}" <<'PY'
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
import tarfile
import tempfile
import time
import uuid

OP, CATALOG, *SOCKETS = sys.argv[1:]
ROOT = Path(os.environ["INSTALL_DIR"])
CONTAINER_ROOT = Path(os.environ["CONTAINER_OPT_DIR"])
RELEASES = ROOT / "releases"
STATE = Path(os.environ["STATE_DIR"])
UNITS = Path(os.environ["OCI_UNITS_DIR"])
PROJECTIONS = Path(os.environ["OCI_PROJECTIONS_DIR"])
COMPOSE_FILE = os.environ["COMPOSE_FILE"]
PENDING = ROOT / ".package-pending"
BLOCKED = ROOT / ".package-blocked"
FENCE = ROOT / ".package-maintenance"
CONTAINER_FENCE = CONTAINER_ROOT / ".package-maintenance"
SERVICE = "setjoind.service"
FORMAT = "setjoin.package-pending.v1"
REMEDY = (
    "docker compose -f deploy/oci/compose.yml --profile backup run --rm backup "
    "backup create --pre-upgrade --json --reason 'create pre-upgrade recovery point' "
    "&& deploy/oci/compose-upgrade.sh"
)
LIMIT = 16 * 1024
VERSION = r"[0-9]{4}\.(?:[1-9]|1[0-2])\.(?:0|[1-9][0-9]*)"
HASH = r"[0-9a-f]{64}"
ARCH = {"x86_64": "amd64", "aarch64": "arm64", "loongarch64": "loong64"}
PHASES = ("staged", "draining", "applying", "activating", "confirming")
SIGNED = {"release.json", "release.json.sig", "advisory.json", "advisory.json.sig"}

NON_ROOT_TEST = (
    os.geteuid() != 0
    and os.environ.get("SETJOIN_OCI_ALLOW_NON_ROOT") == "1"
    and ROOT != Path("/opt/setjoin")
)
OWNER_UID = os.geteuid() if NON_ROOT_TEST else 0
DOCKER_BIN = (
    os.environ.get("DOCKER_BIN") or shutil.which("docker") or "/usr/bin/docker"
    if NON_ROOT_TEST
    else (shutil.which("docker", path="/usr/bin:/bin:/usr/sbin:/sbin") or "/usr/bin/docker")
)
CURL_BIN = (
    os.environ.get("CURL_BIN") or shutil.which("curl") or "/usr/bin/curl"
    if NON_ROOT_TEST
    else (shutil.which("curl", path="/usr/bin:/bin:/usr/sbin:/sbin") or "/usr/bin/curl")
)

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
for key in (
    "RUNTIME_SHA256",
    "CANDIDATE_SHA256",
    "BACKUP_ENDPOINT",
    "BACKUP_REGION",
    "BACKUP_BUCKET",
    "RECOVERY_PROTECTED_KEY_ID",
):
    if key in os.environ:
        ENV[key] = os.environ[key]
if NON_ROOT_TEST:
    for key, val in os.environ.items():
        if key.startswith("SETJOIN_OCI_TEST_") or key in ("PATH", "TMPDIR"):
            ENV[key] = val


def require(ok, message):
    if not ok:
        raise ValueError(message)


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def controlled(path, directory=False, allow_root_parent=False):
    s = path.lstat()
    kind = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    uid_ok = s.st_uid in (0, OWNER_UID) if allow_root_parent else s.st_uid == OWNER_UID
    require(kind and uid_ok and not s.st_mode & 0o6022, f"unsafe {path}")
    return s


def ancestry(path):
    managed_roots = (ROOT, STATE, UNITS, PROJECTIONS)
    for directory in [*reversed(path.parents), path]:
        inside_managed = any(directory == r or r in directory.parents for r in managed_roots)
        controlled(directory, True, allow_root_parent=NON_ROOT_TEST and not inside_managed)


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


def instant(value):
    require(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",
            value,
        ),
        "invalid UTC timestamp",
    )
    date, _, fraction = value[:-1].partition(".")
    return dt.datetime.fromisoformat(date + "." + fraction[:6].ljust(6, "0") + "+00:00").timestamp()


def valid_uuid(value):
    return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0


def receipt():
    data = parse(read(PENDING, private=True))
    require(
        set(data)
        == {
            "format",
            "phase",
            "fromReleaseId",
            "fromSchema",
            "toReleaseId",
            "manifestSha256",
            "recoverySetId",
        }
        and data["format"] == FORMAT
        and data["phase"] in PHASES
        and type(data["fromSchema"]) is int
        and data["fromSchema"] > 0
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", data["fromReleaseId"])
        and re.fullmatch(VERSION, data["toReleaseId"])
        and re.fullmatch(HASH, data["manifestSha256"])
        and (data["recoverySetId"] is None or valid_uuid(data["recoverySetId"])),
        "invalid package receipt",
    )
    return data


def target(data):
    return RELEASES / (data["toReleaseId"] + "-" + data["manifestSha256"])


def publish(running_version, staged=None, advisory=None):
    if advisory is not None:
        try:
            advisory = {k: advisory[k] for k in ("channel", "latestVersion", "publishedAt", "expiresAt")}
            require(
                advisory["channel"] in ("community", "enterprise")
                and re.fullmatch(VERSION, advisory["latestVersion"])
                and instant(advisory["publishedAt"]) <= time.time()
                and instant(advisory["publishedAt"]) < instant(advisory["expiresAt"]),
                "bad advisory",
            )
        except (TypeError, KeyError, ValueError):
            advisory = None
    atomic(
        STATE / "release-status.json",
        {
            "runningVersion": running_version if re.fullmatch(VERSION, running_version) else "0.0.0",
            "stagedVersion": staged["version"] if staged else None,
            "stagedManifestSha256": staged["manifestSha256"] if staged else None,
            "stagedExpiresAt": staged["expiresAt"] if staged else None,
            "advisory": advisory,
        },
        0o644,
    )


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


def compose_cmd(*args):
    return [DOCKER_BIN, "compose", "-f", COMPOSE_FILE, *args]


def ctl(*args, timeout=20):
    return sp.check_output(
        compose_cmd("exec", "-T", "runtime", "systemctl", *args),
        env=ENV,
        timeout=timeout,
        text=True,
    ).strip()


def prop(unit, key):
    return ctl("show", unit, "-p", key, "--value")


def running():
    state = prop(SERVICE, "ActiveState")
    if state in ("inactive", "failed"):
        return 0
    pid = int(prop(SERVICE, "MainPID"))
    require(
        state == "active"
        and prop(SERVICE, "Type") == "notify"
        and prop(SERVICE, "SubState") == "running"
        and pid > 0,
        "service is not ready",
    )
    return pid


def executable(pid, release):
    if not pid:
        return False
    res = sp.run(
        compose_cmd(
            "exec",
            "-T",
            "runtime",
            "test",
            f"/proc/{pid}/exe",
            "-ef",
            f"{CONTAINER_ROOT}/releases/{release.name}/setjoind",
        ),
        env=ENV,
        timeout=15,
    )
    return res.returncode == 0


def registration():
    command = 'source "$1"; check_setjoind_layout "$2" "$3" && check_setjoind_registration "$2" "$4/current"'
    sp.run(
        ["bash", "-eu", "-c", command, "check", CATALOG, UNITS, ROOT, CONTAINER_ROOT],
        env=ENV,
        check=True,
        timeout=15,
    )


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


def verify_candidate():
    out = sp.check_output(
        compose_cmd(
            "--profile",
            "upgrade",
            "run",
            "--rm",
            "-T",
            "--no-deps",
            "migrate",
            "package",
            "verify",
            "--package",
            "/candidate",
            "--json",
        ),
        env=ENV,
        timeout=600,
    )
    result = parse(out)
    require(
        re.fullmatch(VERSION, result["version"])
        and result["arch"] == ARCH[os.uname().machine]
        and type(result["schemaVersion"]) is int
        and result["schemaVersion"] > 0
        and re.fullmatch(HASH, result["manifestSha256"]),
        "candidate identity mismatch",
    )
    return result


def validate_tree(path, result):
    data = manifest(path)
    require(
        all(
            data[k] == result[k]
            for k in ("manifestSha256", "version", "arch", "sourceCommit", "schemaVersion", "webmailBuildId")
        )
        and instant(data["publishedAt"]) <= time.time() < instant(data["expiresAt"]),
        "staged release identity or lifetime mismatch",
    )
    files = inventory(path)
    for record in data["files"]:
        rel = record["path"]
        require(
            files.pop(rel, None) == (int(record["mode"], 8), record["size"], record["sha256"]),
            f"staged file mismatch: {rel}",
        )
    require(files.keys() <= SIGNED and "release.json" in files, "unexpected staged release files")
    data["advisory"] = result["advisory"]
    return data


def stage_candidate(result, dest):
    if present(dest):
        return validate_tree(dest, result)
    tmp = Path(tempfile.mkdtemp(dir=RELEASES, prefix=".incoming-"))
    try:
        proc = sp.Popen(
            compose_cmd(
                "--profile",
                "upgrade",
                "run",
                "--rm",
                "-T",
                "--no-deps",
                "--entrypoint",
                "tar",
                "migrate",
                "-C",
                "/candidate",
                "-cf",
                "-",
                ".",
            ),
            env=ENV,
            stdout=sp.PIPE,
        )
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                for item in archive:
                    name = item.name
                    while name.startswith("./"):
                        name = name[2:]
                    if name in ("", "."):
                        continue
                    parts = Path(name).parts
                    require(
                        not name.startswith("/")
                        and not set(parts) & {"", ".", ".."}
                        and not re.search(r"[\x00-\x1f\\]", name),
                        "unsafe candidate archive path",
                    )
                    out_path = tmp / name
                    if item.isdir():
                        out_path.mkdir(parents=True, exist_ok=True)
                        continue
                    require(item.isfile(), "unexpected non-regular candidate entry")
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    stream = archive.extractfile(item)
                    require(stream is not None, "unreadable candidate archive entry")
                    mode = 0o755 if (item.mode & 0o111) else 0o644
                    with out_path.open("xb") as dst:
                        shutil.copyfileobj(stream, dst)
                        dst.flush()
                        os.fchmod(dst.fileno(), mode)
                        os.fsync(dst.fileno())
        finally:
            if proc.stdout:
                proc.stdout.close()
        require(proc.wait(timeout=120) == 0, "candidate archive export failed")
        data = validate_tree(tmp, result)
        reserve = data["minimumFreeBytes"]
        require(
            type(reserve) is int
            and 0 <= reserve < 2**64
            and shutil.disk_usage(RELEASES).free
            >= reserve + sum(r["size"] for r in data["files"]) + (1 << 20),
            "insufficient space to stage package",
        )
        for directory, _, _ in os.walk(tmp, topdown=False):
            os.chmod(directory, 0o755)
            sync(directory)
        os.rename(tmp, dest)
        sync(RELEASES)
        return data
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def source_info(active, data):
    files = inventory(active)
    if "release.json" in files:
        old = manifest(active)
        require(
            active.name == old["version"] + "-" + old["manifestSha256"]
            and re.fullmatch(VERSION, old["version"]),
            "active release identity mismatch",
        )
        for record in old["files"]:
            require(
                files.pop(record["path"], None)
                == (int(record["mode"], 8), record["size"], record["sha256"]),
                "changed active release",
            )
        require(files.keys() <= SIGNED, "unexpected active release files")
        return old["version"], old["schemaVersion"], False
    tree = tree_hash(files)
    matches = [r for r in data["legacySources"] if r["treeSha256"] == tree]
    require(len(matches) == 1, "unqualified pre-package source")
    return matches[0]["sourceReleaseId"], matches[0]["schemaVersion"], True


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
        return sp.check_output(
            [
                CURL_BIN,
                "--noproxy",
                "*",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "5",
                "--max-filesize",
                "65536",
                *flags,
                "http://" + listen[0] + endpoint,
            ],
            env=ENV,
            timeout=7,
        ).strip()

    require(
        get("/_gateway/healthz") == b"ok"
        and get("/ready", "-o", "/dev/null", "-w", "%{http_code}") == b"200",
        "health or readiness failed",
    )
    keys = parse(get("/.well-known/jwks.json")).get("keys")
    require(isinstance(keys, list) and keys and running() == pid, "unstable PID or empty JWKS")


def maintenance(names, enable):
    body = f"[Unit]\nConditionPathExists=!{CONTAINER_FENCE}\n".encode()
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


def receive(child, event, sha, timeout):
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while len(raw) < LIMIT:
        left = deadline - time.monotonic()
        require(left > 0 and select.select([child.stdout], [], [], left)[0], "handoff timeout")
        block = os.read(child.stdout.fileno(), LIMIT + 1 - len(raw))
        if not block:
            if child.wait(timeout=5) == 2:
                raise ValueError(REMEDY)
            raise ValueError("early EOF from migrate")
        raw.extend(block)
        if b"\n" in block:
            break
    require(len(raw) <= LIMIT and raw.endswith(b"\n") and raw.count(b"\n") == 1, "invalid handoff framing")
    data = parse(raw)
    expected_fields = {"event", "manifestSha256", "expected"}
    if event == "prepared":
        expected_fields.update(("current", "requiresRecoveryPoint", "recoverySetId", "expiresAt"))
    require(
        data.keys() == expected_fields
        and data["event"] == event
        and data["manifestSha256"] == sha
        and type(data["expected"]) is int,
        "unexpected handoff message",
    )
    return data


def send(child, event, sha):
    require(child.poll() is None, "migrate exited during handoff")
    child.stdin.write((json.dumps({"event": event, "manifestSha256": sha}) + "\n").encode())
    child.stdin.flush()


@contextlib.contextmanager
def owner():
    extra_env = []
    for key in (
        "BACKUP_ENDPOINT",
        "BACKUP_REGION",
        "BACKUP_BUCKET",
        "RECOVERY_PROTECTED_KEY_ID",
    ):
        val = ENV.get(key, "")
        if val:
            extra_env.extend(("-e", f"{key}={val}"))
    with sp.Popen(
        compose_cmd("--profile", "upgrade", "run", "--rm", "-T", "--no-deps", *extra_env, "migrate"),
        env=ENV,
        stdin=sp.PIPE,
        stdout=sp.PIPE,
    ) as child:
        try:
            yield child
            child.stdin.close()
            require(
                child.wait(timeout=60) == 0 and not child.stdout.read(1),
                "final schema verification failed",
            )
        finally:
            if child.poll() is None:
                child.kill()


def active_path():
    link = os.readlink(ROOT / "current")
    require(re.fullmatch(r"releases/[A-Za-z0-9][A-Za-z0-9._-]*", link), "unsafe current link")
    path = ROOT / link
    ancestry(path)
    return path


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
            and s.st_uid == OWNER_UID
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
        require(
            parse(read(FENCE, private=True)) == {"manifestSha256": sha, "listeners": names},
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
    with owner() as child:
        plan = receive(child, "prepared", sha, 1800)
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
            try:
                drain(names, plan, pending)
            except ValueError as exc:
                if (
                    str(exc) == REMEDY
                    and phase in ("staged", "draining")
                    and child.poll() is None
                    and active_path() == active
                    and current == pending["fromSchema"]
                    and not switched
                ):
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
            atomic(PENDING, pending)
        if required:
            check_proof(plan)
        send(child, "continue", sha)
        ready = receive(child, "schemaReady", sha, 3600)
        require(
            ready["expected"] == head and time.time() < instant(data["expiresAt"]),
            "unexpected provisioned schema or expired release",
        )
        require(os.readlink(ROOT / "current") == "releases/" + active.name, "active generation changed")
        if not switched:
            pending["phase"] = "activating"
            atomic(PENDING, pending)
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


def prepare_state():
    ancestry(STATE)
    for path in (ROOT, STATE, RELEASES):
        require(shutil.disk_usage(path).free >= 1 << 20, "insufficient receipt space")


def show():
    if not present(PENDING) and not present(FENCE):
        print("package: idle")
        return 0
    require(present(PENDING), "orphaned maintenance interlock")
    pending = receipt()
    phase = pending["phase"]
    dest = target(pending)
    data = manifest(dest)
    require(
        data["manifestSha256"] == pending["manifestSha256"]
        and time.time() < instant(data["expiresAt"]),
        "invalid or expired staged release",
    )
    blocked = present(BLOCKED)
    print("package:", "blocked" if blocked else "pending", phase, pending["toReleaseId"])
    return int(blocked or phase != "staged" or present(FENCE))


def run():
    ancestry(ROOT)
    if OP == "status":
        return show()
    require(not present(ROOT / ".refresh-pending"), "finish upgrade.sh recover first")
    ancestry(UNITS)
    ancestry(PROJECTIONS)
    for name in ("setjoind", "setjoind-auth", "federation", "storage", "smtp", "tls"):
        path_env = PROJECTIONS / (name + ".env")
        require(path_env.is_file() and not path_env.is_symlink(), "missing runtime projection")
        controlled(path_env)

    pending = receipt() if present(PENDING) else None
    require(pending or not present(FENCE), "orphaned maintenance interlock")
    active = active_path()
    prepare_state()

    try:
        result = verify_candidate()
        version, sha = result["version"], result["manifestSha256"]
        dest = RELEASES / (version + "-" + sha)
        if pending and pending["phase"] != "staged":
            require(dest == target(pending), "resume requires the pending candidate digest")
        data = stage_candidate(result, dest)
        old, schema, legacy = source_info(active, data)
        registration()
        if pending and dest != target(pending):
            require(pending["phase"] == "staged" and not present(FENCE), "conflicting package receipt")
            pending = None
        if active == dest and not pending:
            confirm(dest, 0, listeners(), {})
            publish(version, advisory=data["advisory"])
            return 0
        if active != dest:
            require(
                legacy or tuple(map(int, old.split("."))) < tuple(map(int, version.split("."))),
                "downgrade or conflicting active version",
            )
            if pending:
                require(
                    (pending["fromReleaseId"], pending["fromSchema"]) == (old, schema),
                    "source differs from receipt",
                )
        if not pending:
            pending = dict(
                format=FORMAT,
                phase="staged",
                fromReleaseId=old,
                fromSchema=schema,
                toReleaseId=version,
                manifestSha256=sha,
                recoverySetId=None,
            )
        atomic(PENDING, pending)
        receipt()
    except Exception:
        if present(PENDING) and (
            not present(target(receipt()))
            or time.time() >= instant(manifest(target(receipt()))["expiresAt"])
        ):
            publish(receipt()["fromReleaseId"])
            atomic(BLOCKED, b"verification\n")
        raise

    if active != dest:
        publish(old, data, data["advisory"])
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
