from __future__ import annotations

import math
import re
from collections import Counter

_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t\n\r"
_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8). High (>7.5) suggests compression/encryption."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if b in _PRINTABLE)
    return printable / len(data)


def extract_strings(data: bytes, min_len: int = 4, limit: int | None = None) -> list[str]:
    """Extract printable ASCII strings (like `strings`), optionally capped."""
    out: list[str] = []
    for m in _STRING_RE.finditer(data):
        s = m.group().decode("ascii", "replace")
        if len(s) >= min_len:
            out.append(s)
            if limit and len(out) >= limit:
                break
    return out
