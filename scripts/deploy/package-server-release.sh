#!/usr/bin/env bash
# Isolated native build host only. The output directory must be new.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
exec python3 -EBs "$root/deploy/packages/build.py" "$@"
