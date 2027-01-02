#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/setjoin-floor-smoke-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
export SMOKE_EXPECTED_VERSION=0.0.0

# A binary that claims success but emits the wrong version must be rejected.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
echo 'incorrect version'
EOF
chmod +x "$tmp/gateway"
if bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'incorrect version passed smoke' >&2
  exit 1
fi
grep -q 'invalid gateway version' "$tmp/log"

# A plausible version from a different build must not pass either.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
echo 'setjoind 99.99.99'
EOF
if SMOKE_EXPECTED_VERSION=0.0.0 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'mismatched version passed smoke' >&2
  exit 1
fi
grep -q 'invalid gateway version' "$tmp/log"

# A legacy binary banner must also be rejected after the rename to setjoind.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
echo 'setjoin-gateway 0.0.0'
EOF
if SMOKE_EXPECTED_VERSION=0.0.0 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'legacy setjoin-gateway banner passed smoke' >&2
  exit 1
fi
grep -q 'invalid gateway version' "$tmp/log"

# The previous split launcher must also be rejected after the rename to setjoind.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
echo 'setjoin-server 0.0.0'
EOF
if SMOKE_EXPECTED_VERSION=0.0.0 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'legacy setjoin-server banner passed smoke' >&2
  exit 1
fi
grep -q 'invalid gateway version' "$tmp/log"

# A gateway that prints a valid version but immediately exits is unhealthy.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == --version ]]; then echo 'setjoind 0.0.0'; exit 0; fi
exit 1
EOF
if SMOKE_ATTEMPTS=1 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'exited gateway passed smoke' >&2
  exit 1
fi
grep -q 'gateway exited before health check' "$tmp/log"

# A process that stays up without serving health is also rejected (and must run only the HTTP subsystem).
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == --version ]]; then echo 'setjoind 0.0.0'; exit 0; fi
[[ "$#" == 1 && "$1" == "--subsystems=http" ]] || { echo "missing explicit HTTP subsystem" >&2; exit 1; }
echo "setjoin-gateway: listening on ${GATEWAY_LISTEN}" >&2
exec sleep 30
EOF
if SMOKE_PORT=38721 SMOKE_ATTEMPTS=1 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'unresponsive gateway passed smoke' >&2
  exit 1
fi
grep -q 'gateway health check failed' "$tmp/log"

# curl still writes the HTTP status after a truncated response (exit 18).
cat > "$tmp/curl" <<'EOF'
#!/usr/bin/env bash
touch "$CURL_CALLED"
printf 'ok\n200'
exit 18
EOF
chmod +x "$tmp/curl"
rc=0
PATH="$tmp:$PATH" CURL_CALLED="$tmp/called" SMOKE_ATTEMPTS=1 \
  bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1 || rc=$?
[[ "$rc" == 1 && -f "$tmp/called" ]]
grep -q 'gateway health check failed' "$tmp/log"

# A healthy gateway emitting the current comma-free listening banner passes smoke.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == --version ]]; then echo 'setjoind 0.0.0'; exit 0; fi
[[ "$#" == 1 && "$1" == "--subsystems=http" ]] || { echo "missing explicit HTTP subsystem" >&2; exit 1; }
exec python3 -u -c '
import http.server, os, sys
host, port = os.environ["GATEWAY_LISTEN"].rsplit(":", 1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/_gateway/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
        else:
            self.send_response(404)
            self.end_headers()
    def log_message(self, *args):
        pass
srv = http.server.HTTPServer((host, int(port)), H)
print(f"setjoin-gateway: listening on {host}:{port}", file=sys.stderr, flush=True)
srv.serve_forever()
'
EOF
chmod +x "$tmp/gateway"
healthy_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
if ! SMOKE_PORT="$healthy_port" SMOKE_ATTEMPTS=5 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'healthy gateway failed smoke:' >&2
  cat "$tmp/log" >&2
  exit 1
fi
grep -q 'gateway health: ok' "$tmp/log"

# A gateway whose listening banner only shares a port prefix must not satisfy the bind check.
cat > "$tmp/gateway" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == --version ]]; then echo 'setjoind 0.0.0'; exit 0; fi
exec python3 -u -c '
import http.server, os, sys
host, port = os.environ["GATEWAY_LISTEN"].rsplit(":", 1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")
    def log_message(self, *args):
        pass
srv = http.server.HTTPServer((host, int(port)), H)
print(f"setjoin-gateway: listening on {host}:{port}0", file=sys.stderr, flush=True)
srv.serve_forever()
'
EOF
chmod +x "$tmp/gateway"
prefix_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
if SMOKE_PORT="$prefix_port" SMOKE_ATTEMPTS=2 bash "$root/scripts/ci/smoke-rust-floor.sh" "$tmp/gateway" >"$tmp/log" 2>&1; then
  echo 'port-prefix mismatch passed smoke' >&2
  exit 1
fi
grep -q 'gateway health check failed' "$tmp/log"

echo 'rust floor smoke tests passed'
