"""Shared utilities: logging, flag detection, byte-level analysis."""

from .bytes_util import extract_strings, printable_ratio, shannon_entropy
from .flags import (
    DEFAULT_FLAG_PATTERNS,
    build_flag_regex,
    find_flags,
    looks_like_flag,
)
from .logging import configure_logging, get_logger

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
