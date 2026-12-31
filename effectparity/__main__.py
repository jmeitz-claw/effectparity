"""Module entrypoint for `python -m effectparity`."""
from __future__ import annotations

import sys

from effectparity.cli import main

if __name__ == "__main__":
    sys.exit(main())
