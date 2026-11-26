"""Shared utilities: logging, flag detection, byte-level analysis."""

from .logging import get_logger, configure_logging
from .flags import (
    DEFAULT_FLAG_PATTERNS,
    build_flag_regex,
    find_flags,
    looks_like_flag,
)
from .bytes_util import shannon_entropy, extract_strings, printable_ratio

__all__ = [
    "get_logger",
    "configure_logging",
    "DEFAULT_FLAG_PATTERNS",
    "build_flag_regex",
    "find_flags",
    "looks_like_flag",
    "shannon_entropy",
    "extract_strings",
    "printable_ratio",
]
