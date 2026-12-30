"""Permette di eseguire revkit con `python -m revkit`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
