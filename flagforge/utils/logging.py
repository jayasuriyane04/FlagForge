from __future__ import annotations

import logging
import os

_CONFIGURED = False


def configure_logging(level: str | int | None = None) -> None:
    """Configure structured logging once for the whole process."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    lvl = level or os.environ.get("FLAGFORGE_LOG", "WARNING")
    if isinstance(lvl, str):
        lvl = getattr(logging, lvl.upper(), logging.WARNING)
    logging.basicConfig(
        level=lvl,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(f"flagforge.{name}")
