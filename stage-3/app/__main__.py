"""Exposure: the service's entry point.

    python -m app
"""
import sys

from .server import main

if __name__ == "__main__":
    sys.exit(main())
