from __future__ import annotations

import string
from dataclasses import dataclass

from .scoring import english_score

_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase


@dataclass
class CipherResult:
    method: str
    key: str
    text: str
    score: float


def _shift_char(c: str, n: int) -> str:
    if c in _LOWER:
        return _LOWER[(_LOWER.index(c) + n) % 26]
    if c in _UPPER:
        return _UPPER[(_UPPER.index(c) + n) % 26]
    return c


def caesar_all(text: str) -> list[CipherResult]:
    """All 25 Caesar shifts, scored."""
    out = []
    for n in range(1, 26):
        dec = "".join(_shift_char(c, n) for c in text)
        out.append(CipherResult("caesar", f"shift={n}", dec, english_score(dec)))
    return sorted(out, key=lambda r: r.score, reverse=True)


def rot13(text: str) -> CipherResult:
    dec = "".join(_shift_char(c, 13) for c in text)
    return CipherResult("rot13", "shift=13", dec, english_score(dec))


def atbash(text: str) -> CipherResult:
    def f(c: str) -> str:
        if c in _LOWER:
            return _LOWER[25 - _LOWER.index(c)]
        if c in _UPPER:
            return _UPPER[25 - _UPPER.index(c)]
        return c
    dec = "".join(f(c) for c in text)
    return CipherResult("atbash", "-", dec, english_score(dec))


def vigenere_decrypt(text: str, key: str) -> str:
    key = "".join(c for c in key.lower() if c.isalpha())
    if not key:
        return text
    out = []
    ki = 0
    for c in text:
        if c.isalpha():
            shift = _LOWER.index(key[ki % len(key)])
            out.append(_shift_char(c, -shift))
            ki += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_try_keys(text: str, keys: list[str]) -> list[CipherResult]:
    out = []
    for k in keys:
        dec = vigenere_decrypt(text, k)
        out.append(CipherResult("vigenere", f"key={k}", dec, english_score(dec)))
    return sorted(out, key=lambda r: r.score, reverse=True)


def rail_fence_decrypt(text: str, rails: int) -> str:
    if rails < 2:
        return text
    # Build the zig-zag index pattern.
    pattern = []
    r, step = 0, 1
    for _ in text:
        pattern.append(r)
        if r == 0:
            step = 1
        elif r == rails - 1:
            step = -1
        r += step
    # Distribute chars rail by rail.
    order = sorted(range(len(text)), key=lambda i: (pattern[i], i))
    result = [""] * len(text)
    for src_pos, dst_pos in enumerate(order):
        result[dst_pos] = text[src_pos]
    return "".join(result)


def rail_fence_all(text: str, max_rails: int = 10) -> list[CipherResult]:
    out = []
    for rails in range(2, min(max_rails, max(2, len(text))) + 1):
        dec = rail_fence_decrypt(text, rails)
        out.append(CipherResult("rail-fence", f"rails={rails}", dec, english_score(dec)))
    return sorted(out, key=lambda r: r.score, reverse=True)
