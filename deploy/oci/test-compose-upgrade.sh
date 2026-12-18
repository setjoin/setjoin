#!/usr/bin/env bash
# Isolated stub-docker tests for deploy/oci/compose-upgrade.sh.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
UPGRADE_SH="$SCRIPT_DIR/compose-upgrade.sh"
MAILCTL_BIN="${1:-${MAILCTL_BIN:-}}"

[ -x "$UPGRADE_SH" ] || {
  echo "test-compose-upgrade: $UPGRADE_SH must be executable" >&2
  exit 1
}

python3 -IB "$SCRIPT_DIR/test_runtime_preflight.py"

TEST_BASE="${HOME:-}/.cache/setjoin-test"
if [ -z "${HOME:-}" ] || [ ! -d "$HOME" ]; then
  TEST_BASE="$REPO_ROOT/.cache/setjoin-test"
fi
mkdir -p "$TEST_BASE"
chmod 0700 "$TEST_BASE"
TMP="$(mktemp -d "$TEST_BASE/sj-oci-upgrade.XXXXXX")"
chmod 0700 "$TMP"
HTTP_PID=""
cleanup() {
  if [ -n "$HTTP_PID" ]; then
    kill "$HTTP_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -p "$TMP/bin" "$TMP/opt/setjoin/releases" "$TMP/var/lib/setjoin" \
  "$TMP/etc/setjoin/oci/units" "$TMP/etc/setjoin/oci/projections" \
  "$TMP/candidates" "$TMP/state" "$TMP/deploy/oci" "$TMP/deploy/scripts"
chmod 0700 "$TMP/deploy" "$TMP/deploy/oci" "$TMP/deploy/scripts"
cp "$UPGRADE_SH" "$TMP/deploy/oci/compose-upgrade.sh"
chmod 0755 "$TMP/deploy/oci/compose-upgrade.sh"
cp "$REPO_ROOT/deploy/scripts/lib-activation.py" "$TMP/deploy/scripts/lib-activation.py"
chmod 0644 "$TMP/deploy/scripts/lib-activation.py"
cat >"$TMP/deploy/oci/runtime_preflight.py" <<'PY'
import json
import os
from pathlib import Path

ADMITTED = ("c" * 64, 4242, "2027-01-01T00:00:00Z")


def verify(docker, compose_file, runtime_digest, candidate_digest, *, live=True):
    assert isinstance(docker, str) and docker, f"bad docker arg: {docker!r}"
    assert isinstance(compose_file, str) and compose_file, f"bad compose_file arg: {compose_file!r}"
    assert isinstance(runtime_digest, str) and len(runtime_digest) == 64, f"bad runtime_digest: {runtime_digest!r}"
    assert isinstance(candidate_digest, str) and len(candidate_digest) == 64, f"bad candidate_digest: {candidate_digest!r}"
    assert live is True, f"expected live=True, got {live!r}"
    log_path = os.environ.get("SETJOIN_OCI_TEST_PREFLIGHT_LOG")
    if log_path:
        with Path(log_path).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "docker": docker,
                "compose_file": compose_file,
                "runtime_digest": runtime_digest,
                "candidate_digest": candidate_digest,
                "live": live,
            }) + "\n")
    fail_msg = os.environ.get("SETJOIN_OCI_TEST_PREFLIGHT_FAIL")
    if fail_msg:
        raise RuntimeError(fail_msg)
    return ADMITTED


def recheck(docker, compose_file, runtime_digest, candidate_digest, admitted):
    assert isinstance(docker, str) and docker, f"bad docker arg: {docker!r}"
    assert isinstance(compose_file, str) and compose_file, f"bad compose_file arg: {compose_file!r}"
    assert isinstance(runtime_digest, str) and len(runtime_digest) == 64, f"bad runtime_digest: {runtime_digest!r}"
    assert isinstance(candidate_digest, str) and len(candidate_digest) == 64, f"bad candidate_digest: {candidate_digest!r}"
    assert admitted == ADMITTED, f"bad admitted tuple: {admitted!r}"
    log_path = os.environ.get("SETJOIN_OCI_TEST_RECHECK_LOG")
    if log_path:
        with Path(log_path).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"cid": admitted[0], "pid": admitted[1], "started_at": admitted[2]}) + "\n")
    fail_msg = os.environ.get("SETJOIN_OCI_TEST_RECHECK_FAIL")
    if fail_msg:
        raise RuntimeError(fail_msg)
PY
chmod 0644 "$TMP/deploy/oci/runtime_preflight.py"
TEST_UPGRADE_SH="$TMP/deploy/oci/compose-upgrade.sh"

# Start a local loopback HTTP stub for /_gateway/healthz, /ready, /.well-known/jwks.json.
python3 - "$TMP/http.port" <<'PY' &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

port_file = Path(sys.argv[1])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/_gateway/healthz":
            body = b"ok"
        elif self.path == "/ready":
            body = b"ready"
        elif self.path == "/.well-known/jwks.json":
            body = b'{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1"}]}'
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port_file.write_text(str(server.server_address[1]))
server.serve_forever()
PY
HTTP_PID=$!
for _ in $(seq 1 50); do
  [ -s "$TMP/http.port" ] && break
  sleep 0.1
done
HTTP_PORT="$(cat "$TMP/http.port")"
[ -n "$HTTP_PORT" ] || {
  echo "test-compose-upgrade: HTTP stub failed to start" >&2
  exit 1
}

# Render valid projections and unit registrations using container path /opt/setjoin.
for name in setjoind setjoind-auth federation storage smtp tls; do
  printf 'KEEP=1\n' >"$TMP/etc/setjoin/oci/projections/$name.env"
done
cat >"$TMP/etc/setjoin/oci/units/setjoind.socket" <<EOF
[Unit]
ConditionPathExists=/opt/setjoin/current/setjoind
[Socket]
Service=setjoind.service
Accept=no
FileDescriptorName=http
ListenStream=127.0.0.1:$HTTP_PORT
EOF
cat >"$TMP/etc/setjoin/oci/units/setjoin-imap.socket" <<'EOF'
[Unit]
ConditionPathExists=/opt/setjoin/current/setjoind
[Socket]
Service=setjoind.service
Accept=no
FileDescriptorName=imap
ListenStream=1143
EOF
cat >"$TMP/etc/setjoin/oci/units/setjoind.service" <<EOF
[Unit]
ConditionPathExists=/opt/setjoin/current/setjoind
Requires=setjoind.socket
[Service]
Type=notify
TimeoutStopSec=40
ExecStart=/opt/setjoin/current/setjoind --subsystems=all
EnvironmentFile=/etc/setjoin/setjoind.env
EnvironmentFile=/etc/setjoin/setjoind-auth.env
Environment=SETJOIND_SOCKET_HTTP=127.0.0.1:$HTTP_PORT
Environment=SETJOIND_SOCKET_IMAP=1143
EOF

# Create stub docker binary implementing compose exec + compose --profile upgrade run.
cat >"$TMP/bin/docker" <<'PY'
#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys
import tarfile
import time

PINNED_CID = "c" * 64
args = sys.argv[1:]
if args[:2] == ["compose", "-f"]:
    compose_file = args[2]
    rest = args[3:]
    assert not (rest and rest[0] == "exec"), f"compose exec is forbidden: {args}"
elif args and args[0] == "exec":
    compose_file = None
    rest = args
else:
    raise AssertionError(f"unexpected docker args: {args}")

state_file = Path(os.environ["SETJOIN_OCI_TEST_STATE"])
state = json.loads(state_file.read_text())
log_file = Path(os.environ["SETJOIN_OCI_TEST_LOG"])
with log_file.open("a") as log:
    log.write(" ".join(rest) + "\n")

def save():
    replace = state_file.with_suffix(".tmp")
    replace.write_text(json.dumps(state))
    replace.replace(state_file)

if rest[:4] == ["exec", "--user", "setjoin", PINNED_CID]:
    sub = rest[4:]
    assert len(sub) == 4 and sub[0] == "test" and sub[2] == "-ef", f"unexpected runtime command: {sub}"
    pid = sub[1].split("/")[2]
    expected_rel = sub[3].split("/")[4]
    assert pid.isdigit() and sub[1] == f"/proc/{pid}/exe"
    assert sub[3] == f"/opt/setjoin/releases/{expected_rel}/setjoind"
    if os.environ.get("SETJOIN_OCI_TEST_TRANSIENT_EXECUTABLE") and not state.get("failed_probe"):
        state["failed_probe"] = True
        save()
        sys.exit(1)
    ok = str(state["pid"]) == pid and state["running_release"] == expected_rel
    sys.exit(0 if ok else 1)
if rest and rest[0] == "exec":
    assert rest[:2] == ["exec", PINNED_CID], f"unpinned docker exec is forbidden: {args}"
    sub = rest[2:]
    assert sub and sub[0] == "systemctl", f"unexpected runtime command: {sub}"
    cmd = sub[1:]
    if cmd[0] == "is-enabled":
        print("enabled")
        sys.exit(0)
    if cmd[0] == "show":
        unit, _, key = cmd[1], cmd[2], cmd[3]
        if unit == "setjoind.service":
            hook = Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]).parents[1] / "etc/setjoin/oci/units/setjoind.service.d/90-setjoin-shutdown.conf"
            if key == "DropInPaths":
                print("/etc/systemd/system/setjoind.service.d/" + hook.name if hook.exists() else "")
                sys.exit(0)
            if key == "ExecStopPost":
                if hook.is_file():
                    command, = [x for x in hook.read_text().splitlines() if x.startswith("ExecStopPost=/bin/sh -c '")]
                    print("path=/bin/sh ; argv[]=/bin/sh -c " + command.split("'")[1] + " ; ignore_errors=no ;")
                sys.exit(0)
            vals = {
                "ActiveState": "active" if state["pid"] else "inactive",
                "MainPID": str(state["pid"]),
                "Type": "notify",
                "SubState": "running" if state["pid"] else "dead",
                "Result": "success",
                "InvocationID": f"{state['pid']:032x}",
                "ExecMainPID": str(state["pid"]),
                "ControlPID": "0",
                "ExecMainCode": "0",
                "ExecMainStatus": "0",
                "ExecMainStartTimestampMonotonic": "50",
                "ActiveExitTimestampMonotonic": "0",
                "ExecMainExitTimestampMonotonic": "0",
            }
            if state.get("stopping"):
                vals.update(ActiveState="deactivating", SubState="stop-post", MainPID="0", ControlPID="999",
                            ExecMainCode="1", ExecMainStatus=str(state["source_status"]),
                            Result="exit-code" if state["source_status"] else "success",
                            ActiveExitTimestampMonotonic="100", ExecMainExitTimestampMonotonic="30000100")
                vals.update(state.get("stop_fields", {}))
            print(vals[key] if "--value" in cmd else "\n".join(f"{k}={vals[k]}" for k in key.split(",")))
            sys.exit(0)
        sock_active = state["sockets"].get(unit, False)
        vals = {
            "ActiveState": "active" if sock_active else "inactive",
            "SubState": "listening" if sock_active else "dead",
            "InvocationID": state["invocations"][unit],
        }
        print(vals[key])
        sys.exit(0)
    if cmd[0] == "daemon-reload":
        if (os.environ.get("SETJOIN_OCI_TEST_FAIL_BIND") and
                (Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]).parents[1] /
                 "etc/setjoin/oci/units/setjoind.service.d/90-setjoin-shutdown.conf").exists()):
            sys.exit(1)
        sys.exit(0)
    if cmd[0] == "stop":
        unit = cmd[1]
        fence = Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]) / ".package-maintenance"
        assert fence.exists(), "stop without maintenance fence"
        if unit == "setjoind.service":
            state["pid"] = 0
            state["running_release"] = ""
        else:
            state["sockets"][unit] = False
        save()
        sys.exit(0)
    if cmd[0] == "start":
        unit = cmd[1]
        if unit == "setjoind.service":
            current = os.readlink(Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]) / "current").split("/", 1)[1]
            state["next_pid"] += 1
            state["pid"] = state["next_pid"]
            state["running_release"] = current
        else:
            state["sockets"][unit] = True
            state["inv_seq"] += 1
            state["invocations"][unit] = f"inv-{unit}-{state['inv_seq']}"
        save()
        sys.exit(0)
    if cmd[0] == "restart":
        unit = cmd[1]
        assert unit == "setjoind.service"
        state["source_status"] = state.get("stop_status", 0)
        gate = Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]) / ".package-shutdown-gate"
        assert gate.is_file()
        state["stopping"] = True
        save()
        end = time.monotonic() + 4
        while gate.exists() and time.monotonic() < end:
            time.sleep(.04)
        state["stopping"] = False
        current = os.readlink(Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]) / "current").split("/", 1)[1]
        state["next_pid"] += 1
        state["pid"] = state["next_pid"]
        state["running_release"] = current
        save()
        sys.exit(0)
    sys.exit(f"unhandled systemctl: {cmd}")

if rest[:5] == ["--profile", "legacy-backup", "run", "--rm", "legacy-backup"]:
    assert os.environ.get("CANDIDATE_SHA256"), "missing CANDIDATE_SHA256 for legacy-backup"
    cmd = rest[5:]
    assert cmd[:3] == ["backup", "create", "--pre-upgrade"], cmd
    import datetime as dt
    state["recovery_id"] = "a19779ed-541a-40db-8733-e3cbfe3e90ae"
    state["recovery_expires"] = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
    state["handoff_mode"] = "maintenance"
    save()
    print(json.dumps({"recoverySetId": state["recovery_id"], "expiresAt": state["recovery_expires"]}))
    sys.exit(0)

assert rest[:5] == ["--profile", "upgrade", "run", "--rm", "-T"] and "--no-deps" in rest, rest
cand_dir = Path(os.environ["SETJOIN_OCI_TEST_CANDIDATE_MAP"]) / os.environ["CANDIDATE_SHA256"]
assert cand_dir.is_dir(), f"missing candidate dir for {os.environ['CANDIDATE_SHA256']}"

if "--entrypoint" in rest:
    idx = rest.index("--entrypoint")
    assert rest[idx + 1 : idx + 3] == ["tar", "migrate"]
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tf:
        for path in sorted(cand_dir.rglob("*")):
            rel = path.relative_to(cand_dir).as_posix()
            tf.add(path, arcname=rel, recursive=False)
    sys.exit(0)

mig_idx = rest.index("migrate")
cmd = rest[mig_idx + 1 :]
release_raw = (cand_dir / "release.json").read_bytes()
release_doc = json.loads(release_raw)
manifest_sha = hashlib.sha256(release_raw).hexdigest()

if cmd == ["package", "verify", "--package", "/candidate", "--json"]:
    # As in mailctl package admission, only an unlocked staged receipt
    # allows a different digest to advance the monotonic release watermark.
    if os.environ.get("SETJOIN_OCI_TEST_WATERMARK"):
        pending = Path(os.environ["SETJOIN_OCI_TEST_INSTALL_DIR"]) / ".package-pending"
        if pending.exists():
            prior = json.loads(pending.read_text())
            if prior["phase"] != "staged" and prior["manifestSha256"] != manifest_sha:
                sys.exit(1)
        if state.get("admitted", "") > release_doc["version"]:
            sys.exit(1)
        state["admitted"] = release_doc["version"]
        save()
    advisory = json.loads((cand_dir / "advisory.json").read_bytes())
    out = {
        "version": release_doc["version"],
        "manifestSha256": manifest_sha,
        "sourceCommit": release_doc["sourceCommit"],
        "arch": release_doc["arch"],
        "schemaVersion": release_doc["schemaVersion"],
        "webmailBuildId": release_doc["webmailBuildId"],
        "advisory": advisory,
    }
    print(json.dumps(out))
    sys.exit(0)

# Default command from compose.yml: schema apply --yes --handoff --package /candidate
assert cmd == []
mode = state.get("handoff_mode", "additive")
if mode == "missing-proof":
    sys.exit(2)

prepared = {
    "event": "prepared",
    "manifestSha256": manifest_sha,
    "current": state["db_schema"],
    "expected": release_doc["schemaVersion"],
    "requiresRecoveryPoint": mode == "maintenance" or mode == "expired-proof",
    "recoverySetId": state.get("recovery_id"),
    "expiresAt": state.get("recovery_expires"),
}
sys.stdout.write(json.dumps(prepared) + "\n")
sys.stdout.flush()

line = sys.stdin.readline()
if not line:
    sys.exit(1)
ack = json.loads(line)
assert ack == {"event": "continue", "manifestSha256": manifest_sha}, ack

if mode in ("additive", "maintenance", "resume-applying"):
    state["db_schema"] = release_doc["schemaVersion"]
    save()

ready = {
    "event": "schemaReady",
    "manifestSha256": manifest_sha,
    "expected": release_doc["schemaVersion"],
}
sys.stdout.write(json.dumps(ready) + "\n")
sys.stdout.flush()

line2 = sys.stdin.readline()
if not line2:
    sys.exit(1)
ack2 = json.loads(line2)
assert ack2 == {"event": "activated", "manifestSha256": manifest_sha}, ack2
with log_file.open("a") as log:
    log.write("activated\n")
if os.environ.get("SETJOIN_OCI_TEST_INTERRUPT_ACK"):
    sys.exit(1)
sys.exit(0)
PY
chmod 0755 "$TMP/bin/docker"

MAILCTL_BIN="$MAILCTL_BIN" python3 - "$TMP" "$REPO_ROOT" "$TEST_UPGRADE_SH" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys

tmp = Path(sys.argv[1])
repo_root = Path(sys.argv[2])
upgrade_sh = sys.argv[3]
arch = {"x86_64": "amd64", "aarch64": "arm64", "loongarch64": "loong64"}[os.uname().machine]


def make_release(target_dir: Path, version: str, schema: int, legacy_sources=None) -> tuple[str, str]:
    target_dir.mkdir(parents=True, exist_ok=True)
    records = []
    webmail_build_id = f"web-{version}"
    static_manifest = json.dumps({
        "schemaVersion": 1,
        "buildId": webmail_build_id,
        "parameters": {"gzip": {"level": 9, "mtime": 0}, "brotli": {"quality": 5}},
        "assets": [],
    }).encode()
    version_json = json.dumps({"version": webmail_build_id}).encode()
    files_to_write = (
        ("setjoind", "0755", f"setjoind-{version}\n".encode()),
        ("mailctl", "0755", f"mailctl-{version}\n".encode()),
        ("webmail/index.html", "0644", f"webmail-{version}\n".encode()),
        ("webmail/_app/version.json", "0644", version_json),
        ("webmail/static-representations.v1.json", "0644", static_manifest),
    )
    for rel, mode, body in files_to_write:
        p = target_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body)
        p.chmod(int(mode, 8))
        records.append({
            "path": rel,
            "mode": mode,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        })
    advisory = {
        "format": "setjoin.advisory.v1",
        "channel": "community",
        "latestVersion": version,
        "publishedAt": "2026-01-01T00:00:00Z",
        "expiresAt": "2099-01-01T00:00:00Z",
    }
    release = {
        "format": "setjoin.package.v1",
        "version": version,
        "sourceCommit": "a" * 40,
        "channels": ["community"],
        "os": "linux",
        "arch": arch,
        "publishedAt": "2026-01-01T00:00:00Z",
        "expiresAt": "2099-01-01T00:00:00Z",
        "minimumFreeBytes": 0,
        "schemaFloor": 335,
        "schemaVersion": schema,
        "registrySha256": "b" * 64,
        "migrations": [],
        "majorBoundaries": [],
        "webmailBuildId": webmail_build_id,
        "files": records,
        "legacySources": list(legacy_sources or []),
    }
    raw_rel = (json.dumps(release) + "\n").encode()
    raw_adv = (json.dumps(advisory) + "\n").encode()
    (target_dir / "release.json").write_bytes(raw_rel)
    (target_dir / "release.json").chmod(0o644)
    (target_dir / "advisory.json").write_bytes(raw_adv)
    (target_dir / "advisory.json").chmod(0o644)
    return hashlib.sha256(raw_rel).hexdigest(), f"sha256-{version}"


def register_candidate(version: str, schema: int, legacy_sources=None) -> tuple[str, str]:
    cand = tmp / "candidates" / version
    sha, cand_digest = make_release(cand, version, schema, legacy_sources=legacy_sources)
    digest_hex = hashlib.sha256(f"oci-candidate-{version}".encode()).hexdigest()
    (tmp / "candidates" / digest_hex).symlink_to(cand)
    return sha, digest_hex


# Seed initial active release 2027.8.1 at schema 336.
sha_8, _ = make_release(tmp / "staging-8", "2027.8.1", 336)
active_8 = tmp / "opt/setjoin/releases" / f"2027.8.1-{sha_8}"
(tmp / "staging-8").rename(active_8)
(tmp / "opt/setjoin/current").symlink_to(f"releases/{active_8.name}")

state_file = tmp / "state/runtime.json"
log_file = tmp / "state/docker.log"
state = {
    "pid": 100,
    "next_pid": 100,
    "running_release": active_8.name,
    "db_schema": 336,
    "sockets": {"setjoind.socket": True, "setjoin-imap.socket": True},
    "invocations": {"setjoind.socket": "inv-http-1", "setjoin-imap.socket": "inv-imap-1"},
    "inv_seq": 1,
    "handoff_mode": "additive",
    "recovery_id": None,
    "recovery_expires": None,
}
state_file.write_text(json.dumps(state))

runtime_digest = "c" * 64
inherited_backup_keys = {
    "BACKUP_ENDPOINT",
    "BACKUP_REGION",
    "BACKUP_BUCKET",
    "RECOVERY_PROTECTED_KEY_ID",
    "MAILCTL_SERVER",
}
base_env = {
    **{k: v for k, v in os.environ.items() if k not in inherited_backup_keys},
    "INSTALL_DIR": str(tmp / "opt/setjoin"),
    "STATE_DIR": str(tmp / "var/lib/setjoin"),
    "OCI_UNITS_DIR": str(tmp / "etc/setjoin/oci/units"),
    "OCI_PROJECTIONS_DIR": str(tmp / "etc/setjoin/oci/projections"),
    "CONTAINER_OPT_DIR": "/opt/setjoin",
    "COMPOSE_FILE": str(repo_root / "deploy/oci/compose.yml"),
    "SETJOIN_UNIT_CATALOG": str(repo_root / "deploy/generated/unit-catalog.sh"),
    "SETJOIN_INSTALL_LOCK": str(tmp / "install.lock"),
    "SETJOIN_OCI_ALLOW_NON_ROOT": "1",
    "DOCKER_BIN": str(tmp / "bin/docker"),
    "RUNTIME_SHA256": runtime_digest,
    "SETJOIN_OCI_TEST_STATE": str(state_file),
    "SETJOIN_OCI_TEST_LOG": str(log_file),
    "SETJOIN_OCI_TEST_CANDIDATE_MAP": str(tmp / "candidates"),
    "SETJOIN_OCI_TEST_INSTALL_DIR": str(tmp / "opt/setjoin"),
}


def run_upgrade(cand_digest: str, *args: str, expect_ok: bool = True, extra_env=None) -> sp.CompletedProcess:
    env = {**base_env, "CANDIDATE_SHA256": cand_digest}
    if extra_env:
        env.update(extra_env)
    res = sp.run(["bash", upgrade_sh, *args], env=env, capture_output=True, text=True)
    if expect_ok and res.returncode != 0:
        raise AssertionError(f"unexpected failure ({res.returncode}): {res.stderr}\n{res.stdout}")
    if not expect_ok and res.returncode == 0:
        raise AssertionError("expected failure but succeeded")
    return res


# 1. Additive transition 2027.8.1 -> 2027.9.0 (schema 337): preserves socket invocation IDs.
sha_9, cand_9 = register_candidate("2027.9.0", 337)

def trial(name, status, fields):
    failed = tmp / name
    for folder in ("opt", "var", "etc"):
        shutil.copytree(tmp / folder, failed / folder, symlinks=True)
    root = failed / "opt/setjoin"
    units = failed / "etc/setjoin/oci/units"
    failed_state = failed / "runtime.json"
    failed_state.write_text(json.dumps({**state, "stop_status": status, "stop_fields": fields}))
    failed_log = failed / "docker.log"
    failed_env = {
        "INSTALL_DIR": str(root),
        "STATE_DIR": str(failed / "var/lib/setjoin"),
        "OCI_UNITS_DIR": str(units),
        "SETJOIN_OCI_TEST_STATE": str(failed_state),
        "SETJOIN_OCI_TEST_LOG": str(failed_log),
        "SETJOIN_OCI_TEST_INSTALL_DIR": str(root),
    }
    return failed, root, units, failed_state, failed_log, failed_env


failed, root, units, failed_state, failed_log, env_9 = trial("admission", 0, {})
env_9["SETJOIN_OCI_TEST_WATERMARK"] = "1"
_, other_9 = register_candidate("2027.9.1", 337)
run_upgrade(cand_9, expect_ok=False, extra_env={**env_9, "SETJOIN_OCI_TEST_FAIL_BIND": "1"})
original_proof = (root / ".package-shutdown").read_bytes()
bound_pending = root / ".package-pending"
original_pending = bound_pending.read_bytes()
conflict = json.dumps({**json.loads(original_pending), "phase": "staged"}).encode()
bound_pending.write_bytes(conflict)
run_upgrade(cand_9, expect_ok=False, extra_env=env_9)
assert bound_pending.read_bytes() == conflict, "staged receipt was promoted despite existing shutdown evidence"
assert (root / ".package-shutdown").read_bytes() == original_proof
assert "activated" not in failed_log.read_text()
bound_pending.write_bytes(original_pending)
run_upgrade(other_9, expect_ok=False, extra_env=env_9)
assert json.loads(failed_state.read_text())["admitted"] == "2027.9.0", "C displaced B after failed bind"
assert json.loads((root / ".package-pending").read_text())["phase"] == "applying"
assert (root / ".package-shutdown").read_bytes() == original_proof
run_upgrade(cand_9, extra_env=env_9)
assert failed_log.read_text().count("activated\n") == 1
assert not (root / ".package-shutdown").exists()

# Preflight wiring: status skips preflight, refusal blocks mutations/recovery,
# and malformed private projections or legacy credentials fail before preflight.
pf_status_dir, _, _, _, pf_status_docker_log, pf_status_env = trial("preflight-status", 0, {})
pf_status_log = pf_status_dir / "preflight.log"
status_res = run_upgrade(
    cand_9,
    "status",
    extra_env={
        **pf_status_env,
        "SETJOIN_OCI_TEST_PREFLIGHT_LOG": str(pf_status_log),
        "SETJOIN_OCI_TEST_PREFLIGHT_FAIL": "status must not call preflight",
    },
)
assert "package: idle" in status_res.stdout
assert not pf_status_log.exists(), "status unexpectedly called runtime_preflight.verify"
assert not pf_status_docker_log.exists(), "status unexpectedly called docker"

pf_dir, pf_root, _, _, pf_docker_log, pf_env = trial("preflight-fail", 0, {})
pf_env["SETJOIN_OCI_TEST_WATERMARK"] = "1"
run_upgrade(cand_9, expect_ok=False, extra_env={**pf_env, "SETJOIN_OCI_TEST_FAIL_BIND": "1"})
pf_shutdown_before = (pf_root / ".package-shutdown").read_bytes()
pf_pending_before = (pf_root / ".package-pending").read_bytes()
pf_blocked_before = (pf_root / ".package-blocked").exists()
pf_docker_before = pf_docker_log.read_text()
pf_log = pf_dir / "preflight.log"
pf_res = run_upgrade(
    cand_9,
    expect_ok=False,
    extra_env={
        **pf_env,
        "SETJOIN_OCI_TEST_PREFLIGHT_LOG": str(pf_log),
        "SETJOIN_OCI_TEST_PREFLIGHT_FAIL": "sentinel preflight refusal",
    },
)
assert "sentinel preflight refusal" in pf_res.stderr, pf_res.stderr
pf_calls = [json.loads(line) for line in pf_log.read_text().splitlines() if line.strip()]
assert pf_calls == [{
    "docker": str(tmp / "bin/docker"),
    "compose_file": str(repo_root / "deploy/oci/compose.yml"),
    "runtime_digest": runtime_digest,
    "candidate_digest": cand_9,
    "live": True,
}], pf_calls
assert (pf_root / ".package-shutdown").read_bytes() == pf_shutdown_before
assert (pf_root / ".package-pending").read_bytes() == pf_pending_before
assert (pf_root / ".package-blocked").exists() == pf_blocked_before
assert pf_docker_log.read_text() == pf_docker_before

rc_dir, rc_root, _, _, rc_docker_log, rc_env = trial("recheck-change", 0, {})
rc_env["SETJOIN_OCI_TEST_WATERMARK"] = "1"
run_upgrade(cand_9, expect_ok=False, extra_env={**rc_env, "SETJOIN_OCI_TEST_FAIL_BIND": "1"})
rc_shutdown_before = (rc_root / ".package-shutdown").read_bytes()
rc_pending_before = (rc_root / ".package-pending").read_bytes()
rc_docker_before = rc_docker_log.read_text()
rc_log = rc_dir / "recheck.log"
rc_res = run_upgrade(
    cand_9,
    expect_ok=False,
    extra_env={
        **rc_env,
        "SETJOIN_OCI_TEST_RECHECK_LOG": str(rc_log),
        "SETJOIN_OCI_TEST_RECHECK_FAIL": "runtime identity changed after preflight",
    },
)
assert "runtime identity changed after preflight" in rc_res.stderr, rc_res.stderr
rc_calls = [json.loads(line) for line in rc_log.read_text().splitlines() if line.strip()]
assert rc_calls == [{"cid": "c" * 64, "pid": 4242, "started_at": "2027-01-01T00:00:00Z"}], rc_calls
assert (rc_root / ".package-shutdown").read_bytes() == rc_shutdown_before
assert (rc_root / ".package-pending").read_bytes() == rc_pending_before
assert (rc_root / ".package-blocked").read_bytes() == b"activation\n"
assert rc_docker_log.read_text() == rc_docker_before

proj_dir, _, _, _, proj_docker_log, proj_env = trial("preflight-bad-proj", 0, {})
proj_env["OCI_PROJECTIONS_DIR"] = str(proj_dir / "etc/setjoin/oci/projections")
(proj_dir / "etc/setjoin/oci/projections/setjoind.env").chmod(0o666)
proj_pf_log = proj_dir / "preflight.log"
run_upgrade(
    cand_9,
    expect_ok=False,
    extra_env={**proj_env, "SETJOIN_OCI_TEST_PREFLIGHT_LOG": str(proj_pf_log)},
)
assert not proj_pf_log.exists(), "malformed projection reached preflight"
assert not proj_docker_log.exists()

leg_dir, _, _, _, leg_docker_log, leg_env = trial("preflight-bad-legacy", 0, {})
leg_dir.chmod(0o700)
bad_legacy = leg_dir / "legacy-backup.env"
bad_legacy.write_text("# missing dsn\n")
bad_legacy.chmod(0o600)
leg_pf_log = leg_dir / "preflight.log"
leg_res = run_upgrade(
    cand_9,
    expect_ok=False,
    extra_env={
        **leg_env,
        "SETJOIN_OCI_LEGACY_BACKUP_ENV": str(bad_legacy),
        "SETJOIN_OCI_TEST_PREFLIGHT_LOG": str(leg_pf_log),
    },
)
assert "missing DB_BACKUP_DSN" in leg_res.stderr, leg_res.stderr
assert not leg_pf_log.exists(), "malformed legacy credentials reached preflight"
assert not leg_docker_log.exists()
bad_legacy.write_text("DB_BACKUP_DSN=postgres://u@127.0.0.1/db\n")
bad_legacy.chmod(0o644)
leg_res2 = run_upgrade(
    cand_9,
    expect_ok=False,
    extra_env={
        **leg_env,
        "SETJOIN_OCI_LEGACY_BACKUP_ENV": str(bad_legacy),
        "SETJOIN_OCI_TEST_PREFLIGHT_LOG": str(leg_pf_log),
    },
)
assert "expected mode 0600" in leg_res2.stderr, leg_res2.stderr
assert not leg_pf_log.exists(), "non-0600 legacy credentials reached preflight"
assert not leg_docker_log.exists()
assert not (tmp / "deploy/oci/__pycache__").exists()
assert not (tmp / "deploy/scripts/__pycache__").exists()

# A healthy replacement cannot erase a failed or unproven source exit.
for name, status, fields in [
    ("exit-1", 1, {}),
    ("late", 0, {"ExecMainExitTimestampMonotonic": "30000101"}),
    ("negative", 0, {"ExecMainExitTimestampMonotonic": "99"}),
    ("stale", 0, {"InvocationID": "f"*32}),
]:
    failed, root, units, failed_state, failed_log, failed_env = trial(name, status, fields)
    for _ in range(2):
        run_upgrade(cand_9, expect_ok=False, extra_env=failed_env)
        assert json.loads(failed_state.read_text())["source_status"] == status
        assert (root / ".package-blocked").is_file()
        assert not (root / ".package-shutdown-gate").exists()
        assert not (units / "setjoind.service.d/90-setjoin-shutdown.conf").exists()
        assert json.loads((root / ".package-pending").read_text())["phase"] == "confirming"
        assert json.loads((failed / "var/lib/setjoin/release-status.json").read_text())["runningVersion"] == "2027.8.1"
        assert "activated" not in failed_log.read_text()
    assert failed_log.read_text().count("systemctl restart setjoind.service") == 1
idle_before = run_upgrade(cand_9, "status")
assert idle_before.stdout.strip() == "package: idle"
run_upgrade(cand_9)
idle_after = run_upgrade(cand_9, "status")
assert idle_after.stdout.strip() == "package: idle"
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.9.0-{sha_9}"
assert os.readlink(tmp / "opt/setjoin/previous") == f"releases/2027.8.1-{sha_8}"
assert not (tmp / "opt/setjoin/.package-pending").exists()
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
status_9 = json.loads((tmp / "var/lib/setjoin/release-status.json").read_text())
assert status_9["runningVersion"] == "2027.9.0" and status_9["stagedVersion"] is None
s_after_9 = json.loads(state_file.read_text())
assert s_after_9["pid"] == 101
assert s_after_9["invocations"] == {"setjoind.socket": "inv-http-1", "setjoin-imap.socket": "inv-imap-1"}
log_9 = log_file.read_text().splitlines()
assert any(f"exec {'c' * 64} systemctl restart setjoind.service" in line for line in log_9)
assert not any("systemctl stop" in line for line in log_9)

# 2. Recovery-gated transition: missing/expired proof fails safely, then fresh <24h proof succeeds.
sha_10, cand_10 = register_candidate("2027.10.0", 338)
s = json.loads(state_file.read_text())
s.update(
    handoff_mode="expired-proof",
    recovery_id="a19779ed-541a-40db-8733-e3cbfe3e90ae",
    recovery_expires="2020-01-01T00:00:00Z",
)
state_file.write_text(json.dumps(s))
run_upgrade(cand_10, expect_ok=False)
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.9.0-{sha_9}"
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
pending_expired = json.loads((tmp / "opt/setjoin/.package-pending").read_text())
assert pending_expired["phase"] == "staged" and pending_expired["recoverySetId"] is None
blocked_staged_status = run_upgrade(cand_10, "status", expect_ok=False)
assert blocked_staged_status.stdout.strip() == "package: blocked staged 2027.10.0"
(tmp / "opt/setjoin/.package-blocked").unlink()
staged_status = run_upgrade(cand_10, "status")
assert staged_status.stdout.strip() == "package: pending staged 2027.10.0"

# Contention on .activation-lock must fail closed without mutating current or pending.
import fcntl

lock_fd = os.open(tmp / "var/lib/setjoin/.activation-lock", os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    lock_fail = run_upgrade(cand_10, expect_ok=False)
    assert "activation already in progress" in lock_fail.stderr
    assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.9.0-{sha_9}"
finally:
    os.close(lock_fd)

import datetime as dt

fresh_exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
s = json.loads(state_file.read_text())
s.update(handoff_mode="maintenance", recovery_expires=fresh_exp)
state_file.write_text(json.dumps(s))
log_file.write_text("")
run_upgrade(cand_10)
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.10.0-{sha_10}"
assert os.readlink(tmp / "opt/setjoin/previous") == f"releases/2027.9.0-{sha_9}"
assert not (tmp / "opt/setjoin/.package-pending").exists()
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
assert not (tmp / "etc/setjoin/oci/units/setjoind.service.d/90-setjoin-maintenance.conf").exists()
log_10 = log_file.read_text().splitlines()
stop_idx = [i for i, l in enumerate(log_10) if "systemctl stop setjoind.service" in l][0]
start_idx = [i for i, l in enumerate(log_10) if "systemctl start setjoind.service" in l][0]
assert stop_idx < start_idx
assert any("systemctl stop setjoin-imap.socket" in l for l in log_10[:stop_idx])
assert any("systemctl stop setjoind.socket" in l for l in log_10[:stop_idx])
s_after_10 = json.loads(state_file.read_text())
assert s_after_10["pid"] == 102
assert s_after_10["invocations"]["setjoind.socket"] != "inv-http-1"

# 3. Interrupted activation resume:
# 3a. Interrupted in 'applying' after maintenance drain & SQL commit, with mismatched digest rejected.
sha_11, cand_11 = register_candidate("2027.11.0", 339)
# Stage release 2027.11.0 via a pre-existing directory, fence, and applying receipt.
dest_11 = tmp / "opt/setjoin/releases" / f"2027.11.0-{sha_11}"
for p in (tmp / "candidates/2027.11.0").rglob("*"):
    rel = p.relative_to(tmp / "candidates/2027.11.0")
    out = dest_11 / rel
    if p.is_dir():
        out.mkdir(parents=True, exist_ok=True)
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(p.read_bytes())
        out.chmod(p.stat().st_mode & 0o777)

pending_11 = {
    "format": "setjoin.package-pending.v1",
    "phase": "applying",
    "fromReleaseId": "2027.10.0",
    "fromSchema": 338,
    "toReleaseId": "2027.11.0",
    "manifestSha256": sha_11,
    "recoverySetId": "a19779ed-541a-40db-8733-e3cbfe3e90ae",
}
(tmp / "opt/setjoin/.package-pending").write_text(json.dumps(pending_11) + "\n")
(tmp / "opt/setjoin/.package-pending").chmod(0o600)
(tmp / "opt/setjoin/.package-blocked").write_text("activation\n")
(tmp / "opt/setjoin/.package-blocked").chmod(0o600)
fence_doc = {"manifestSha256": sha_11, "listeners": ["setjoind.socket", "setjoin-imap.socket"]}
(tmp / "opt/setjoin/.package-maintenance").write_text(json.dumps(fence_doc) + "\n")
(tmp / "opt/setjoin/.package-maintenance").chmod(0o600)
for unit in ("setjoind.service", "setjoind.socket", "setjoin-imap.socket"):
    d = tmp / "etc/setjoin/oci/units" / f"{unit}.d"
    d.mkdir(parents=True, exist_ok=True)
    c = d / "90-setjoin-maintenance.conf"
    c.write_text("[Unit]\nConditionPathExists=!/opt/setjoin/.package-maintenance\n")
    c.chmod(0o644)

s = json.loads(state_file.read_text())
s.update(
    pid=0,
    running_release="",
    db_schema=339,
    sockets={"setjoind.socket": False, "setjoin-imap.socket": False},
    handoff_mode="resume-applying",
    recovery_id=None,
    recovery_expires=None,
)
state_file.write_text(json.dumps(s))

status_res = run_upgrade(cand_11, "status", expect_ok=False)
assert "package: blocked applying 2027.11.0" in status_res.stdout
run_upgrade(cand_10, expect_ok=False)  # mismatched candidate digest refused on resume
run_upgrade(cand_11)
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.11.0-{sha_11}"
assert not (tmp / "opt/setjoin/.package-pending").exists()
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
assert not (tmp / "opt/setjoin/.package-blocked").exists()
assert json.loads(state_file.read_text())["pid"] == 103

# 3b. Interrupted in 'confirming' after symlink swap and restart: finishes without extra restart.
sha_12, cand_12 = register_candidate("2027.12.0", 340)
dest_12 = tmp / "opt/setjoin/releases" / f"2027.12.0-{sha_12}"
s = json.loads(state_file.read_text())
s["handoff_mode"] = "additive"
state_file.write_text(json.dumps(s))
run_upgrade(cand_12, expect_ok=False, extra_env={"SETJOIN_OCI_TEST_INTERRUPT_ACK": "1"})
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/{dest_12.name}"
assert os.readlink(tmp / "opt/setjoin/previous") == f"releases/2027.11.0-{sha_11}"
pending_12 = {
    "format": "setjoin.package-pending.v1",
    "phase": "confirming",
    "fromReleaseId": "2027.11.0",
    "fromSchema": 339,
    "toReleaseId": "2027.12.0",
    "manifestSha256": sha_12,
    "recoverySetId": None,
}
assert json.loads((tmp / "opt/setjoin/.package-pending").read_text()) == pending_12
evidence = tmp / "opt/setjoin/.package-shutdown"
assert evidence.stat().st_mode & 0o777 == 0o600
saved = evidence.rename(tmp / "interrupted-ack-proof")
log_file.write_text("")
missing = run_upgrade(cand_12, expect_ok=False)
assert "missing original shutdown evidence" in missing.stderr and "activated" not in log_file.read_text()
assert "restart setjoind.service" not in log_file.read_text()
assert json.loads((tmp / "var/lib/setjoin/release-status.json").read_text())["runningVersion"] == "2027.11.0"
saved.rename(evidence)
transient = run_upgrade(cand_12, expect_ok=False, extra_env={"SETJOIN_OCI_TEST_TRANSIENT_EXECUTABLE": "1"})
assert "inconsistent running target identity" in transient.stderr
assert "restart setjoind.service" not in log_file.read_text() and "activated" not in log_file.read_text()
resumed = json.loads(state_file.read_text())
replaced = {**resumed, "invocations": {**resumed["invocations"], "setjoind.socket": "different"}}
state_file.write_text(json.dumps(replaced))
changed = run_upgrade(cand_12, expect_ok=False)
assert "listeners changed" in changed.stderr and "activated" not in log_file.read_text()
state_file.write_text(json.dumps(resumed))
log_file.write_text("")
run_upgrade(cand_12)
assert not (tmp / "opt/setjoin/.package-pending").exists()
assert not evidence.exists() and "activated" in log_file.read_text()
assert json.loads(state_file.read_text())["pid"] == 104
assert not any("restart setjoind.service" in l for l in log_file.read_text().splitlines())

# 4. Orphaned .package-maintenance fence without .package-pending must fail status.
(tmp / "opt/setjoin/.package-maintenance").write_text("{}\n")
(tmp / "opt/setjoin/.package-maintenance").chmod(0o600)
orphan_status = run_upgrade(cand_12, "status", expect_ok=False)
assert "orphaned maintenance interlock" in orphan_status.stderr
(tmp / "opt/setjoin/.package-maintenance").unlink()

# 5. Unsigned V336 bootstrap-* adoption, interrupted resume after adoption commit,
#    and subsequent signed same-schema upgrade (R1 -> R2).
boot_dir = tmp / "opt/setjoin/releases/bootstrap-deadbeef"
boot_dir.mkdir(parents=True)
boot_webmail_id = "web-bootstrap"
boot_files = (
    ("setjoind", 0o755, b"setjoind-boot\n"),
    ("mailctl", 0o755, b"mailctl-boot\n"),
    ("webmail/index.html", 0o644, b"webmail-boot\n"),
    ("webmail/_app/version.json", 0o644, json.dumps({"version": boot_webmail_id}).encode()),
    ("webmail/static-representations.v1.json", 0o644, json.dumps({
        "schemaVersion": 1,
        "buildId": boot_webmail_id,
        "parameters": {"gzip": {"level": 9, "mtime": 0}, "brotli": {"quality": 5}},
        "assets": [],
    }).encode()),
    ("bootstrap.json", 0o644, b'{"format":"setjoin.bootstrap.v1","schemaVersion":336}\n'),
)
tree_h = hashlib.sha256()
for rel, mode, body in sorted(boot_files, key=lambda r: r[0]):
    p = boot_dir / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(body)
    p.chmod(mode)
    sha_b = hashlib.sha256(body).hexdigest()
    tree_h.update(f"{rel}\0{mode:04o}\0{len(body)}\0{sha_b}\n".encode())
boot_tree = tree_h.hexdigest()

(tmp / "opt/setjoin/current").unlink()
(tmp / "opt/setjoin/current").symlink_to("releases/bootstrap-deadbeef")
if (tmp / "opt/setjoin/previous").is_symlink():
    (tmp / "opt/setjoin/previous").unlink()

sha_13, cand_13 = register_candidate(
    "2027.12.1",
    336,
    legacy_sources=[{"sourceReleaseId": "2027.12.0-bootstrap", "schemaVersion": 336, "treeSha256": boot_tree}],
)
sha_14, cand_14 = register_candidate("2027.12.2", 336)

s = json.loads(state_file.read_text())
s.update(
    pid=105,
    next_pid=105,
    running_release="bootstrap-deadbeef",
    db_schema=336,
    sockets={"setjoind.socket": True, "setjoin-imap.socket": True},
    handoff_mode="expired-proof",
    recovery_id="a19779ed-541a-40db-8733-e3cbfe3e90ae",
    recovery_expires="2020-01-01T00:00:00Z",
)
state_file.write_text(json.dumps(s))
res_boot_fail = run_upgrade(cand_13, expect_ok=False)
assert "backup create --pre-upgrade" in res_boot_fail.stderr, res_boot_fail.stderr
assert os.readlink(tmp / "opt/setjoin/current") == "releases/bootstrap-deadbeef"
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
pending_boot = json.loads((tmp / "opt/setjoin/.package-pending").read_text())
assert pending_boot["fromReleaseId"] == "2027.12.0-bootstrap"
assert pending_boot["fromSchema"] == 336
assert pending_boot["phase"] == "staged"

s = json.loads(state_file.read_text())
s.update(handoff_mode="maintenance", recovery_expires=fresh_exp)
state_file.write_text(json.dumps(s))
log_file.write_text("")
run_upgrade(cand_13)
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.12.1-{sha_13}"
assert os.readlink(tmp / "opt/setjoin/previous") == "releases/bootstrap-deadbeef"
assert not (tmp / "opt/setjoin/.package-pending").exists()
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
assert json.loads(state_file.read_text())["pid"] == 106

# Interrupted resume after V336 adoption commit at 'activating' (fenced, current == R1).
pending_13_act = {
    "format": "setjoin.package-pending.v1",
    "phase": "activating",
    "fromReleaseId": "2027.12.0-bootstrap",
    "fromSchema": 336,
    "toReleaseId": "2027.12.1",
    "manifestSha256": sha_13,
    "recoverySetId": "a19779ed-541a-40db-8733-e3cbfe3e90ae",
}
(tmp / "opt/setjoin/.package-pending").write_text(json.dumps(pending_13_act) + "\n")
(tmp / "opt/setjoin/.package-pending").chmod(0o600)
fence_13 = {"manifestSha256": sha_13, "listeners": ["setjoind.socket", "setjoin-imap.socket"]}
(tmp / "opt/setjoin/.package-maintenance").write_text(json.dumps(fence_13) + "\n")
(tmp / "opt/setjoin/.package-maintenance").chmod(0o600)
for unit in ("setjoind.service", "setjoind.socket", "setjoin-imap.socket"):
    d = tmp / "etc/setjoin/oci/units" / f"{unit}.d"
    d.mkdir(parents=True, exist_ok=True)
    c = d / "90-setjoin-maintenance.conf"
    c.write_text("[Unit]\nConditionPathExists=!/opt/setjoin/.package-maintenance\n")
    c.chmod(0o644)
s = json.loads(state_file.read_text())
s.update(
    pid=0,
    running_release="",
    db_schema=336,
    sockets={"setjoind.socket": False, "setjoin-imap.socket": False},
    handoff_mode="additive",
    recovery_id=None,
    recovery_expires=None,
)
state_file.write_text(json.dumps(s))
run_upgrade(cand_13)
assert not (tmp / "opt/setjoin/.package-pending").exists()
assert not (tmp / "opt/setjoin/.package-maintenance").exists()
s_after_13 = json.loads(state_file.read_text())
assert s_after_13["pid"] == 107

# Subsequent signed same-schema upgrade R1 -> R2 (2027.12.1 -> 2027.12.2, schema 336 -> 336),
# verifying compose-upgrade passes -e BACKUP_* only when set non-empty on host.
inv_before_14 = dict(s_after_13["invocations"])
log_file.write_text("")
run_upgrade(cand_14)
assert "-e BACKUP_BUCKET=" not in log_file.read_text()
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.12.2-{sha_14}"
assert os.readlink(tmp / "opt/setjoin/previous") == f"releases/2027.12.1-{sha_13}"
assert not (tmp / "opt/setjoin/.package-pending").exists()
s_after_14 = json.loads(state_file.read_text())
assert s_after_14["pid"] == 108
assert s_after_14["invocations"] == inv_before_14
assert any(f"exec {'c' * 64} systemctl restart setjoind.service" in l for l in log_file.read_text().splitlines())

# Host-set BACKUP_BUCKET flows to migrate as explicit -e flag when non-empty.
sha_15, cand_15 = register_candidate("2027.12.3", 336)
log_file.write_text("")
run_upgrade(cand_15, extra_env={"BACKUP_BUCKET": "setjoin-override"})
lines_15 = [l for l in log_file.read_text().splitlines() if "--profile upgrade run" in l and "migrate" in l and "package verify" not in l]
assert any("-e BACKUP_BUCKET=setjoin-override" in l for l in lines_15), lines_15

# Verify Compose env_file precedence when host vars are unset (mandatory: fail closed if Docker Compose is unavailable).
real_docker = shutil.which("docker")
assert real_docker, "docker binary is required for OCI Compose precedence check"
dc_ver = sp.run([real_docker, "compose", "version"], capture_output=True, text=True)
assert dc_ver.returncode == 0, f"docker compose plugin is required: {dc_ver.stderr}"
compose_dir = tmp / "compose-check"
compose_dir.mkdir(exist_ok=True)
store_env = compose_dir / "recovery-store.env"
store_env.write_text(
    "BACKUP_ENDPOINT=https://s3.internal.test:9000\n"
    "BACKUP_REGION=eu-central-1\n"
    "BACKUP_BUCKET=setjoin-rec\n"
    "RECOVERY_PROTECTED_KEY_ID=db-encryption-key\n"
)
backup_env = compose_dir / "backup.env"
backup_env.write_text(
    "MAILCTL_SERVER=http://127.0.0.1:18090\n"
    "DB_BACKUP_DSN=postgres://setjoin_worker@127.0.0.1/backup_worker\n"
)
legacy_backup_env = compose_dir / "legacy-backup.env"
legacy_backup_env.write_text("DB_BACKUP_DSN=postgres://setjoin_worker@127.0.0.1/mailserver\n")
legacy_backup_env.chmod(0o600)
compose_copy = compose_dir / "compose.yml"
compose_copy.write_text(
    (repo_root / "deploy/oci/compose.yml")
    .read_text()
    .replace("/etc/setjoin/oci/recovery-store.env", str(store_env))
    .replace("/etc/setjoin/oci/backup/backup.env", str(backup_env))
    .replace("/etc/setjoin/oci/legacy-backup.env", str(legacy_backup_env))
)
dc_env = dict(os.environ, RUNTIME_SHA256="c" * 64, CANDIDATE_SHA256="d" * 64)
for k in (*inherited_backup_keys, "DB_BACKUP_DSN"):
    dc_env.pop(k, None)
rendered = sp.check_output(
    [real_docker, "compose", "-f", str(compose_copy), "--profile", "backup", "--profile", "upgrade", "--profile", "legacy-backup", "config", "--format", "json"],
    env=dc_env,
    text=True,
)
cfg = json.loads(rendered)
for svc in ("migrate", "backup", "legacy-backup"):
    senv = cfg["services"][svc]["environment"]
    assert senv.get("BACKUP_ENDPOINT") == "https://s3.internal.test:9000", (svc, senv)
    assert senv.get("BACKUP_REGION") == "eu-central-1", (svc, senv)
    assert senv.get("BACKUP_BUCKET") == "setjoin-rec", (svc, senv)
    assert senv.get("RECOVERY_PROTECTED_KEY_ID") == "db-encryption-key", (svc, senv)
leg_cfg = cfg["services"]["legacy-backup"]
assert leg_cfg["entrypoint"] == ["/candidate/mailctl"]
assert leg_cfg["image"] == f"ghcr.io/setjoin/candidate@sha256:{'d' * 64}"
assert leg_cfg["user"] == "setjoin:setjoin"
assert leg_cfg["read_only"] is True
assert leg_cfg["environment"].get("MAILCTL_SERVER") == "http://127.0.0.1:18090"
assert leg_cfg["environment"].get("DB_BACKUP_DSN") == "postgres://setjoin_worker@127.0.0.1/backup_worker"
assert "DB_OWNER_DSN" not in leg_cfg.get("environment", {})
leg_mounts = {(v.get("source"), v.get("target"), bool(v.get("read_only"))) for v in leg_cfg.get("volumes", [])}
assert ("/etc/setjoin/release-roots.json", "/etc/setjoin/release-roots.json", True) in leg_mounts, leg_mounts
assert ("/opt/setjoin", "/opt/setjoin", True) in leg_mounts, leg_mounts
assert not any(v.get("target") == "/var/lib/setjoin" and not v.get("read_only") for v in leg_cfg.get("volumes", [])), leg_mounts
assert not any(v.get("target") == "/etc/setjoin/db-credentials.d" for v in leg_cfg.get("volumes", [])), leg_mounts
assert cfg["services"]["migrate"]["environment"].get("DB_BACKUP_DSN") == "postgres://setjoin_worker@127.0.0.1/mailserver"
assert "DB_BACKUP_DSN" not in cfg["services"]["runtime"].get("environment", {})
assert cfg["services"]["backup"]["environment"].get("DB_BACKUP_DSN") == "postgres://setjoin_worker@127.0.0.1/backup_worker"
assert cfg["services"]["backup"]["environment"].get("MAILCTL_SERVER") == "http://127.0.0.1:18090", cfg["services"]["backup"]["environment"]

mailctl_bin = os.environ.get("MAILCTL_BIN", "").strip()
if mailctl_bin:
    cli_home = compose_dir / "cli-home"
    (cli_home / ".mailctl").mkdir(parents=True)
    (cli_home / ".mailctl/config.yaml").write_text(
        "server: http://127.0.0.1:18090\n"
        "auth:\n"
        "  token: test-operator-token\n"
    )
    (cli_home / ".mailctl/config.yaml").chmod(0o600)
    cli_rec = compose_dir / "cli-rec"
    cli_rec.mkdir()
    for fname in ("access", "secret", "hmac", "encryption"):
        f = cli_rec / fname
        f.write_text("0" * 64 + "\n")
        f.chmod(0o600)
    base_cli_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(cli_home),
        "MAILCTL_TOKEN": "test-operator-token",
        "BACKUP_BUCKET": "setjoin-rec",
        "BACKUP_ENDPOINT": "https://s3.internal.test:9000",
        "BACKUP_REGION": "eu-central-1",
        "BACKUP_ACCESS_KEY_FILE": str(cli_rec / "access"),
        "BACKUP_SECRET_KEY_FILE": str(cli_rec / "secret"),
        "RECOVERY_SET_HMAC_KEY_FILE": str(cli_rec / "hmac"),
        "DB_ENCRYPTION_KEY_FILE": str(cli_rec / "encryption"),
        "SETJOIN_CONTROL_SOCKET": str(compose_dir / "missing-control.sock"),
    }
    no_dsn = sp.run(
        [mailctl_bin, "backup", "create", "--pre-upgrade", "--json", "--reason", "create pre-upgrade recovery point"],
        env=base_cli_env,
        capture_output=True,
        text=True,
    )
    assert no_dsn.returncode != 0 and "direct DB_BACKUP_DSN is required" in no_dsn.stderr, (no_dsn.returncode, no_dsn.stderr)
    with_dsn = sp.run(
        [mailctl_bin, "backup", "create", "--pre-upgrade", "--json", "--reason", "create pre-upgrade recovery point"],
        env={**base_cli_env, "DB_BACKUP_DSN": leg_cfg["environment"]["DB_BACKUP_DSN"]},
        capture_output=True,
        text=True,
    )
    assert with_dsn.returncode != 0
    assert "direct DB_BACKUP_DSN is required" not in with_dsn.stderr, with_dsn.stderr
    assert "authenticated operator token required" not in with_dsn.stderr, with_dsn.stderr
    assert (
        "http://localhost/operator/backup/context" in with_dsn.stderr
    ), (with_dsn.returncode, with_dsn.stderr)

# Pre-V336 legacy adoption in Compose requires candidate CLI recovery creation,
# fails closed without a private 0600 legacy-backup.env before SQL commit,
# succeeds once supplied, and allows interrupted resume after SQL commit without legacy-backup.env.
legacy_rel = tmp / "opt/setjoin/releases/legacy-335"
legacy_rel.mkdir(parents=True)
legacy_files = (
    ("mailctl", 0o755, b"leg"),
    ("setjoind", 0o755, b"leg"),
    ("webmail/index.html", 0o644, b"leg"),
    ("webmail/_app/version.json", 0o644, json.dumps({"version": "2027.7.0"}).encode()),
    ("webmail/static-representations.v1.json", 0o644, json.dumps({
        "schemaVersion": 1,
        "buildId": "2027.7.0",
        "parameters": {"gzip": {"level": 9, "mtime": 0}, "brotli": {"quality": 5}},
        "assets": [],
    }).encode()),
)
leg_tree_h = hashlib.sha256()
for rel, mode, body in sorted(legacy_files, key=lambda r: r[0]):
    p = legacy_rel / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(body)
    p.chmod(mode)
    sha_l = hashlib.sha256(body).hexdigest()
    leg_tree_h.update(f"{rel}\0{mode:04o}\0{len(body)}\0{sha_l}\n".encode())
leg_tree = leg_tree_h.hexdigest()
cur_link = tmp / "opt/setjoin/current"
cur_link.unlink()
cur_link.symlink_to("releases/legacy-335")
sha_16, cand_16 = register_candidate(
    "2027.12.4",
    336,
    legacy_sources=[{"sourceReleaseId": "2027.7.0", "schemaVersion": 335, "treeSha256": leg_tree}],
)
s = json.loads(state_file.read_text())
s.update(pid=109, running_release="legacy-335", db_schema=335, tree_sha=leg_tree, source_version="2027.7.0",
         handoff_mode="missing-proof", recovery_id=None, recovery_expires=None)
state_file.write_text(json.dumps(s))
missing_leg_env = compose_dir / "missing-legacy.env"
res_missing = run_upgrade(cand_16, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)}, expect_ok=False)
assert "unqualified pre-package source" not in res_missing.stderr, res_missing.stderr
assert "DB_BACKUP_DSN" in res_missing.stderr, res_missing.stderr
missing_leg_env.write_text("DB_BACKUP_DSN=postgres://setjoin_worker@127.0.0.1/mailserver\n")
missing_leg_env.chmod(0o644)
log_file.write_text("")
res_mode = run_upgrade(cand_16, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)}, expect_ok=False)
assert "unqualified pre-package source" not in res_mode.stderr, res_mode.stderr
assert "expected mode 0600" in res_mode.stderr, res_mode.stderr
assert log_file.read_text() == "", f"expected legacy env validation before any docker call: {log_file.read_text()}"
missing_leg_env.chmod(0o600)
# Even with 0600 legacy-backup.env present, upgrade fails closed until candidate legacy-backup creates proof,
# and the missing-proof guidance specifically directs operators to --profile legacy-backup.
res_proof = run_upgrade(cand_16, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)}, expect_ok=False)
assert "--profile legacy-backup run --rm legacy-backup backup create --pre-upgrade" in res_proof.stderr, res_proof.stderr
assert "--profile backup run --rm backup" not in res_proof.stderr, res_proof.stderr
sp.run(
    [
        str(tmp / "bin/docker"),
        "compose",
        "-f",
        str(compose_copy),
        "--profile",
        "legacy-backup",
        "run",
        "--rm",
        "legacy-backup",
        "backup",
        "create",
        "--pre-upgrade",
        "--json",
        "--reason",
        "create pre-upgrade recovery point",
    ],
    env={**base_env, "CANDIDATE_SHA256": cand_16},
    check=True,
    stdout=sp.DEVNULL,
)
run_upgrade(cand_16, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)})
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.12.4-{sha_16}"

# P2-01: Interrupted resume after SQL commit ('applying', before symlink swap) succeeds even if legacy-backup.env is absent.
sha_17, cand_17 = register_candidate(
    "2027.12.5",
    336,
    legacy_sources=[{"sourceReleaseId": "2027.7.0", "schemaVersion": 335, "treeSha256": leg_tree}],
)
dest_17 = tmp / "opt/setjoin/releases" / f"2027.12.5-{sha_17}"
for p in (tmp / "candidates/2027.12.5").rglob("*"):
    rel = p.relative_to(tmp / "candidates/2027.12.5")
    out = dest_17 / rel
    if p.is_dir():
        out.mkdir(parents=True, exist_ok=True)
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(p.read_bytes())
        out.chmod(p.stat().st_mode & 0o777)
cur_link.unlink()
cur_link.symlink_to("releases/legacy-335")
(tmp / "opt/setjoin/.package-pending").write_text(json.dumps({
    "format": "setjoin.package-pending.v1",
    "phase": "applying",
    "fromReleaseId": "2027.7.0",
    "fromSchema": 335,
    "toReleaseId": "2027.12.5",
    "manifestSha256": sha_17,
    "recoverySetId": "a19779ed-541a-40db-8733-e3cbfe3e90ae",
}) + "\n")
(tmp / "opt/setjoin/.package-pending").chmod(0o600)
(tmp / "opt/setjoin/.package-maintenance").write_text(json.dumps({
    "manifestSha256": sha_17,
    "listeners": ["setjoind.socket", "setjoin-imap.socket"],
}) + "\n")
(tmp / "opt/setjoin/.package-maintenance").chmod(0o600)
s = json.loads(state_file.read_text())
s.update(
    pid=0,
    running_release="",
    db_schema=336,
    sockets={"setjoind.socket": False, "setjoin-imap.socket": False},
    handoff_mode="resume-applying",
    recovery_id=None,
    recovery_expires=None,
)
state_file.write_text(json.dumps(s))
# R2-P2-01 / R3-P2-02: While legacy-backup.env still exists (including applying and post-switch activating retries),
# ownership/mode is checked before any Compose call.
missing_leg_env.chmod(0o644)
log_file.write_text("")
res_applying_bad_mode = run_upgrade(cand_17, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)}, expect_ok=False)
assert "expected mode 0600" in res_applying_bad_mode.stderr, res_applying_bad_mode.stderr
assert log_file.read_text() == "", f"expected applying check before any docker call: {log_file.read_text()}"
missing_leg_env.unlink()
run_upgrade(cand_17, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)})
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.12.5-{sha_17}"
assert not (tmp / "opt/setjoin/.package-pending").exists()

# Post-switch 'activating' retry (current already points to dest_17, legacy=False):
# present 0o644 legacy-backup.env still fails before Compose, and once unlinked the retry finishes cleanly.
(tmp / "opt/setjoin/.package-pending").write_text(json.dumps({
    "format": "setjoin.package-pending.v1",
    "phase": "activating",
    "fromReleaseId": "2027.7.0",
    "fromSchema": 335,
    "toReleaseId": "2027.12.5",
    "manifestSha256": sha_17,
    "recoverySetId": "a19779ed-541a-40db-8733-e3cbfe3e90ae",
}) + "\n")
(tmp / "opt/setjoin/.package-pending").chmod(0o600)
(tmp / "opt/setjoin/.package-maintenance").write_text(json.dumps({
    "manifestSha256": sha_17,
    "listeners": ["setjoind.socket", "setjoin-imap.socket"],
}) + "\n")
(tmp / "opt/setjoin/.package-maintenance").chmod(0o600)
missing_leg_env.write_text("DB_BACKUP_DSN=postgres://setjoin_worker@127.0.0.1/mailserver\n")
missing_leg_env.chmod(0o644)
log_file.write_text("")
res_post_switch_bad_mode = run_upgrade(cand_17, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)}, expect_ok=False)
assert "expected mode 0600" in res_post_switch_bad_mode.stderr, res_post_switch_bad_mode.stderr
assert log_file.read_text() == "", f"expected post-switch check before any docker call: {log_file.read_text()}"
missing_leg_env.unlink()
run_upgrade(cand_17, extra_env={"SETJOIN_OCI_LEGACY_BACKUP_ENV": str(missing_leg_env)})
assert os.readlink(tmp / "opt/setjoin/current") == f"releases/2027.12.5-{sha_17}"
assert not (tmp / "opt/setjoin/.package-pending").exists()

print("OCI Compose upgrade tests passed (additive, recovery-gated/maintenance, interrupted resume, V336 bootstrap, pre-V336 legacy-backup.env)")
PY
