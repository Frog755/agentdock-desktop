"""Package entrypoint for `python -m agentdock_desktop` and PyInstaller frozen binaries."""

if __package__ in (None, ""):
    import pathlib
    import sys

    _root = str(pathlib.Path(__file__).resolve().parent.parent)
    if _root not in sys.path:
        sys.path.insert(0, _root)

from agentdock_desktop.app import main

if __name__ == "__main__":
    raise SystemExit(main())
