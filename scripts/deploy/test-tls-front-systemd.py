#!/usr/bin/env python3
"""Verify HTTPS queueing and optional socket bind failure on a disposable systemd guest."""

import argparse
import shutil
import ssl
from pathlib import Path

from systemd_fixture import ROOT, queued_restart


def tls_fixture(root, config):
    fixture = ROOT / "server/tests/conformance/tlsfront"
    for name in ("cert.pem", "key.pem"):
        shutil.copyfile(fixture / name, root / name)
        (root / name).chmod(0o644)
    config.write_text(f"TLS_CERT={root}/cert.pem\nTLS_KEY={root}/key.pem\n")
    context = ssl.create_default_context(cafile=str(root / "cert.pem"))
    context.set_alpn_protocols(["http/1.1"])
    return context


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="built setjoind")
    queued_restart(parser.parse_args().binary.resolve(strict=True), tls_fixture)
