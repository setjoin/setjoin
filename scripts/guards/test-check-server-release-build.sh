#!/usr/bin/env bash
# Offline planted failures for the same gate the signing host calls.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
exec python3 -EBs "$root/scripts/deploy/test-package-server-release.py" Provenance
