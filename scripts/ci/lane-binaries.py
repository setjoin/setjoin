#!/usr/bin/env python3
"""Emit the exact executable map for the build job's nextest list."""

import json
import sys
from pathlib import Path

from lane_selection import read_list

try:
    _, binaries = read_list(Path(sys.argv[1]))
    print(json.dumps(binaries, sort_keys=True, indent=1))
except (OSError, TypeError, ValueError) as error:
    raise SystemExit(f"lane-binaries: {error}")
