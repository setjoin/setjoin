#!/usr/bin/env bash
# Exercise the developer command with isolated executables and zero network I/O.
source "$(dirname "$0")/../_base.sh"
sandbox="$(mktemp -d)"
trap 'rm -rf "$sandbox"' EXIT
mkdir -p "$sandbox"/{scripts/dev,server/target/debug,tools}
cp "$ROOT/scripts/_base.sh" "$sandbox/scripts"
cp "$ROOT/scripts/dev/dev.sh" "$sandbox/scripts/dev"
cd "$sandbox" || exit 1
export PATH="$sandbox/tools:$PATH" CARGO_TARGET_DIR="$sandbox/server/target"
export DB_OWNER_DSN=owner PGPASSWORD=owner DB_DSN=app DB_DIRECT_DSN=direct DB_WORKER_DSN=worker
export GATEWAY_LISTEN=127.0.0.1:17284 LOG="$sandbox/log"
unset S3_ENDPOINT
printf '%s\n' '#!/bin/bash' 'echo "cargo $*" >> "$LOG"' > tools/cargo
printf '%s\n' '#!/bin/bash' 'exit 0' > tools/pg_isready
printf '%s\n' '#!/bin/bash' 'exit 0' > tools/curl
printf '%s\n' 'set -eu' 'test "$DB_OWNER_DSN" = owner' 'echo load >> "$LOG"' > scripts/reload-reducers.sh
cat > server/target/debug/setjoind <<'HOST'
#!/bin/bash
set -eu
test "$*" = --subsystems=all
test -z "${DB_OWNER_DSN+x}${PGPASSWORD+x}"
test "$DB_DSN:$DB_DIRECT_DSN:$DB_WORKER_DSN" = app:direct:worker
test "$GATEWAY_LISTEN" = 127.0.0.1:17284
echo host >> "$LOG"
exit 27
HOST
chmod +x tools/* server/target/debug/setjoind
status=0
bash scripts/dev/dev.sh > run.log 2>&1 || status=$?
test "$status" = 27 || { cat run.log >&2; exit 1; }
printf '%s\n' 'cargo build --locked -p setjoind --bin setjoind' load host > expected
diff -u expected "$LOG"
echo "Developer launcher passed"
