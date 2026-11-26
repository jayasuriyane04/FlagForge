from __future__ import annotations

import math
from collections import Counter

# Relative English letter frequencies (percent).
_ENGLISH_FREQ = {
    "a": 8.17, "b": 1.49, "c": 2.78, "d": 4.25, "e": 12.70, "f": 2.23,
    "g": 2.02, "h": 6.09, "i": 6.97, "j": 0.15, "k": 0.77, "l": 4.03,
    "m": 2.41, "n": 6.75, "o": 7.51, "p": 1.93, "q": 0.10, "r": 5.99,
    "s": 6.33, "t": 9.06, "u": 2.76, "v": 0.98, "w": 2.36, "x": 0.15,
    "y": 1.97, "z": 0.07,
}

_COMMON_WORDS = (
    " the ", " and ", " flag", " is ", " this ", " you ", " for ", " that ",
    " with ", " are ", " was ", " key ", " password", " secret", " code ",
)


def english_score(text: str) -> float:
    """Higher = more English-like. Combines printable ratio, letter-frequency
    chi-squared closeness, and common-word hits. Range roughly 0..1."""
    if not text:
        return 0.0
    lower = text.lower()
    letters = [c for c in lower if c.isalpha()]
    if not letters:
        # could still be useful (numbers/symbols) but not english prose
        printable = sum(1 for c in text if 32 <= ord(c) < 127)
        return 0.1 * (printable / len(text))

    n = len(letters)
    counts = Counter(letters)
    chi = 0.0
    for ch, exp_pct in _ENGLISH_FREQ.items():
        expected = exp_pct / 100 * n
        observed = counts.get(ch, 0)
        if expected > 0:
            chi += (observed - expected) ** 2 / expected
    # Map chi-squared to 0..1 (lower chi => better).
    freq_score = 1.0 / (1.0 + chi / max(n, 1))

    alpha_ratio = n / len(text)
    word_hits = sum(1 for w in _COMMON_WORDS if w in f" {lower} ")
    word_score = min(1.0, word_hits / 3)

    return 0.5 * freq_score + 0.3 * alpha_ratio + 0.2 * word_score


def printable_text_score(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)
