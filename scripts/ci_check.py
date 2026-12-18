#!/usr/bin/env python3
"""Run local and CI verification checks for swift-linux-toolchain."""

from __future__ import annotations

import subprocess
import sys


def main() -> int:
    subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], check=True)
    subprocess.run(["zstd", "--version"], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
