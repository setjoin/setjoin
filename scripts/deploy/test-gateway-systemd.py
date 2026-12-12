#!/usr/bin/env python3
"""Verify DB-free HTTP activation and queued restarts on a disposable systemd guest."""

import argparse
from pathlib import Path

from systemd_fixture import queued_restart

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="built setjoind")
    queued_restart(parser.parse_args().binary.resolve(strict=True))
