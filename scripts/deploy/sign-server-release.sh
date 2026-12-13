#!/usr/bin/env bash
# Owner-side only. Never accept a roots argument or source a delivered script.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
umask 077
exec python3 -EBs "$root/deploy/packages/sign.py" "$@"
