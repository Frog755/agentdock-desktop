"""Package entrypoint for `python -m agentdock_desktop`."""

import sys

from .app import main

if __name__ == "__main__":
    raise SystemExit(main())
