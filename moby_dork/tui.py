"""Alias entry point: ``python -m moby_dork.tui`` → the moby-dork TUI."""
from .gui import MobyDorkApp, main

__all__ = ["MobyDorkApp", "main"]

if __name__ == "__main__":
    main()
