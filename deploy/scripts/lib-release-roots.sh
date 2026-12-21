#!/usr/bin/env bash
# The bootstrap verifier and its schema 1 release pins are provisioned outside
# the package. Never copy a package keyring over the host's approved roots.
# This public check rejects unexpected arguments. The installer always passes none.
# shellcheck disable=SC2120
verify_release_roots() {
  if [[ $# != 0 || -v SETJOIN_RELEASE_TRUST_ROOTS ]]; then
    echo 'release roots cannot be overridden' >&2
    return 1
  fi
  /usr/bin/python3 -IB - <<'PY'
import sys
sys.path.insert(0, "/usr/local/lib/setjoin/bootstrap")
from trust import host_keys
host_keys()
PY
}

install_release_roots() {
  if [[ $# != 3 || $2 != /etc/setjoin/release-roots.json || -e $1 || -L $1 ]]; then
    echo 'only independently provisioned release roots are allowed' >&2
    return 1
  fi
  verify_release_roots
}
