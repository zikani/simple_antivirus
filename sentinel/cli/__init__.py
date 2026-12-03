"""Headless command-line interface package for Sentinel Core."""

from sentinel.cli.main import EXIT_CLEAN, EXIT_ERROR, EXIT_INCOMPLETE, EXIT_THREAT, main

__all__ = [
    "EXIT_CLEAN",
    "EXIT_ERROR",
    "EXIT_INCOMPLETE",
    "EXIT_THREAT",
    "main",
]
