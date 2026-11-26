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


def rot47(text: str) -> CipherResult:
    """ROT47 over printable ASCII (33..126). Its own inverse."""
    out = []
    for c in text:
        o = ord(c)
        out.append(chr(33 + (o - 33 + 47) % 94) if 33 <= o <= 126 else c)
    dec = "".join(out)
    return CipherResult("rot47", "-", dec, english_score(dec))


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


# --- Affine cipher ------------------------------------------------------- #
# E(x) = (a*x + b) mod 26 ; a must be coprime with 26.
_COPRIME_26 = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]


def _mod_inv_26(a: int) -> int | None:
    for x in range(26):
        if (a * x) % 26 == 1:
            return x
    return None


def affine_decrypt(text: str, a: int, b: int) -> str:
    a_inv = _mod_inv_26(a)
    if a_inv is None:
        return text
    out = []
    for c in text:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            y = ord(c) - base
            out.append(chr((a_inv * (y - b)) % 26 + base))
        else:
            out.append(c)
    return "".join(out)


def affine_all(text: str, top: int = 5) -> list[CipherResult]:
    out = []
    for a in _COPRIME_26:
        for b in range(26):
            if a == 1 and b == 0:
                continue  # identity
            dec = affine_decrypt(text, a, b)
            out.append(CipherResult("affine", f"a={a},b={b}", dec, english_score(dec)))
    return sorted(out, key=lambda r: r.score, reverse=True)[:top]


# --- Vigenere automatic key recovery (no wordlist) ----------------------- #
# Relative English letter frequencies (fractions) for chi-squared scoring.
_EN_FREQ = [
    0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015, 0.06094,
    0.06966, 0.00153, 0.00772, 0.04025, 0.02406, 0.06749, 0.07507, 0.01929,
    0.00095, 0.05987, 0.06327, 0.09056, 0.02758, 0.00978, 0.02360, 0.00150,
    0.01974, 0.00074,
]


def _index_of_coincidence(letters: str) -> float:
    from collections import Counter
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def _best_shift(column: str) -> int:
    """Return the Caesar shift (0..25) that best fits English for one column."""
    from collections import Counter
    n = len(column)
    best_shift, best_chi = 0, None
    counts = Counter(column)
    for s in range(26):
        chi = 0.0
        for i in range(26):
            observed = counts.get(chr((i + s) % 26 + 97), 0)
            expected = _EN_FREQ[i] * n
            if expected > 0:
                chi += (observed - expected) ** 2 / expected
        if best_chi is None or chi < best_chi:
            best_chi, best_shift = chi, s
    return best_shift


def vigenere_auto(text: str, max_keylen: int = 16, top_lengths: int = 3) -> list[CipherResult]:
    """Recover the key automatically: rank key lengths by index of coincidence,
    then solve each column by letter-frequency fit. Needs a reasonable amount
    of ciphertext (>= ~20 letters)."""
    letters = "".join(c.lower() for c in text if c.isalpha())
    if len(letters) < 20:
        return []
    scored = []
    for klen in range(1, min(max_keylen, len(letters) // 2) + 1):
        iocs = [_index_of_coincidence(letters[i::klen]) for i in range(klen)]
        avg = sum(iocs) / len(iocs)
        scored.append((abs(avg - 0.0667), klen))   # 0.0667 ~ English IoC
    scored.sort()

    results = []
    for _, klen in scored[:top_lengths]:
        key = "".join(chr(_best_shift(letters[i::klen]) + 97) for i in range(klen))
        dec = vigenere_decrypt(text, key)
        results.append(CipherResult("vigenere-auto", f"key={key}", dec, english_score(dec)))
    return sorted(results, key=lambda r: r.score, reverse=True)
