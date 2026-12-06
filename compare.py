#!/usr/bin/env python3
"""Compatibility entry point for the NetPulse offline report."""
import os

from core.netpulse.compare import main


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    main()
