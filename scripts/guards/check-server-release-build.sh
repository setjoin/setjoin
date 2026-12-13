#!/usr/bin/env bash
# Run before downloading artifacts. Require the caller's exact CalVer and commit.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
exec python3 -EBs "$root/deploy/packages/provenance.py" "$@"
