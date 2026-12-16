#!/usr/bin/env bash
# Build and smoke-test the current checkout with an assigned disposable PG17
# clone and a loopback S3 fixture. See deploy/DOX.md for the input contract.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
case "${1:-}" in
  ''|--prebuilt) ;;
  *) echo "usage: $0 [--prebuilt]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || exit 2
: "${TEST_DB_DSN:?assign a disposable test database}"
: "${DB_WORKER_DSN:?assign the worker role}"
: "${E2E_S3_ENDPOINT:?assign a loopback object store}"
: "${E2E_S3_ACCESS_KEY:?assign the fixture access key}"
: "${E2E_S3_SECRET_KEY:?assign the fixture secret key}"
export DB_APP_DSN="${DB_APP_DSN:-${DB_DSN:?assign the application role}}"
target="${CARGO_TARGET_DIR:-$root/server/target}"
if [[ "$target" != /* ]]; then target="$root/server/$target"; fi
if [ "${1:-}" != --prebuilt ]; then
  (cd server && cargo build --locked -p setjoind -p setjoin-mailctl)
  (cd webmail && npm run build)
fi

exec python3 - "$target/debug" "$root/webmail/build" <<'PY'
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

bin_dir, website = map(Path, sys.argv[1:])
env = os.environ
name = urlsplit(env["TEST_DB_DSN"]).path
if not re.fullmatch(r"/[a-z0-9_]*(?:test|e2e)_[a-z0-9_]+", name):
    sys.exit("expected a dedicated test_ or e2e_ PostgreSQL clone")
for key, role in [("TEST_DB_DSN", None), ("DB_APP_DSN", "setjoin_app"), ("DB_WORKER_DSN", "setjoin_worker")]:
    url = urlsplit(env[key])
    if (url.scheme not in ("postgres", "postgresql") or url.hostname not in ("127.0.0.1", "::1", "localhost")
            or url.path != name or url.query not in ("", "sslmode=disable") or url.fragment
            or (role is not None and url.username != role)):
        sys.exit(f"{key} must point at the same loopback test clone with the designated role")
endpoint = env["E2E_S3_ENDPOINT"]
if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", endpoint) or not 1 <= int(endpoint.split(":")[1]) <= 65535:
    sys.exit("E2E_S3_ENDPOINT must be 127.0.0.1:PORT")
if not (website / "static-representations.v1.json").is_file():
    sys.exit("missing webmail build manifest")


def request(path, *, payload=None, token=None, expected=(200,)):
    headers = {"Sec-Fetch-Site": "same-origin"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload)
    client = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        client.request("POST" if payload is not None else "GET", path, body, headers)
        resp = client.getresponse()
        if resp.status not in expected:
            sys.exit(f"{path} returned HTTP {resp.status}")
        return resp.read()
    finally:
        client.close()


def interrupted(sig, _frame):
    raise SystemExit(128 + sig)


signal.signal(signal.SIGTERM, interrupted)
with tempfile.TemporaryDirectory(prefix="setjoind-smoke-") as folder, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
    private = Path(folder)
    bootstrap = private / "auth.env"
    bootstrap.write_text("# Isolated smoke credentials are supplied by environment.\n")
    bootstrap.chmod(0o600)
    notify.bind(str(private / "notify"))
    notify.settimeout(0.25)
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    # The clone helper's DB_DIRECT_DSN is an owner connection. Its app DSN
    # already points directly at PG, so use that for both application pools.
    app = env["DB_APP_DSN"]
    common = dict(PATH=env["PATH"], DB_DSN=app, DB_DIRECT_DSN=app, DB_WORKER_DSN=env["DB_WORKER_DSN"])
    owner = dict(common, DB_OWNER_DSN=env["TEST_DB_DSN"], DB_DIRECT_OWNER_DSN=env["TEST_DB_DSN"])
    subprocess.run([bin_dir / "mailctl", "schema", "preflight"], env=owner, check=True)
    server = dict(
        common, CONFIG_PATH=str(bootstrap), GATEWAY_LISTEN=f"127.0.0.1:{port}", WORM_MODE="",
        SETJOIN_CONTROL_SOCKET=str(private / "control.sock"), NOTIFY_SOCKET=notify.getsockname(),
        WEBSITE_DIR=str(website), DB_ENCRYPTION_KEY=secrets.token_hex(16),
        INTERNAL_API_KEY=secrets.token_hex(32), JWT_SECRET=secrets.token_hex(32),
        JWT_SIGNING_ALG="ES256", AUDIT_HMAC_KEY=secrets.token_hex(32),
        S3_ENDPOINT=endpoint, S3_BUCKET=env.get("E2E_S3_BUCKET", "mailblobs"),
        S3_ACCESS_KEY=env["E2E_S3_ACCESS_KEY"], S3_SECRET_KEY=env["E2E_S3_SECRET_KEY"], S3_SECURE="false",
    )
    child = subprocess.Popen([bin_dir / "setjoind", "--subsystems=all"], env=server, cwd=private)
    print(f"Owned setjoind smoke PID {child.pid} in {folder}", flush=True)
    try:
        deadline = time.monotonic() + 90
        while True:
            if child.poll() is not None or time.monotonic() > deadline:
                sys.exit("setjoind failed to signal readiness")
            try:
                if b"READY=1" in notify.recv(4096).splitlines():
                    break
            except socket.timeout:
                pass
        if request("/_gateway/healthz").strip() != b"ok":
            sys.exit("invalid HTTP health response")
        request("/ready")
        if not json.loads(request("/.well-known/jwks.json")).get("keys"):
            sys.exit("missing public signing keys")
        if not request("/"):
            sys.exit("empty webmail response")
        request("/setup/status")
        request("/setup/create-admin", payload={}, expected=(403, 404, 405, 410))
        email, password = "admin@smoke.test", secrets.token_hex(24) + "Aa1!"
        subprocess.run([bin_dir / "mailctl", "bootstrap-admin", "--email", email, "--password-stdin"],
                       env=owner, input=password + "\n", text=True, check=True)
        token = json.loads(request("/auth/login", payload=dict(email=email, password=password)))["access_token"]
        if not token or json.loads(request("/auth/me", token=token)).get("email") != email:
            sys.exit("login did not authenticate the bootstrapped operator")
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=40)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
    if child.returncode != 0:
        sys.exit(f"unexpected setjoind exit {child.returncode}")
    print("Unified startup, webmail, bootstrap and real login passed.")
PY
