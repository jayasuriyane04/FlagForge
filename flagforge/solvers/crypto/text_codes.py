from __future__ import annotations

import re

_MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-....-": "-",
}


def looks_like_morse(text: str) -> bool:
    stripped = re.sub(r"[\s/|]", "", text)
    return len(stripped) >= 3 and set(stripped) <= {".", "-"}


def morse_decode(text: str) -> str | None:
    if not looks_like_morse(text):
        return None
    # Words separated by '/', '|', or a double space; letters by single space.
    words = re.split(r"\s*[/|]\s*|\s{2,}", text.strip())
    out = []
    for word in words:
        letters = [_MORSE.get(tok, "") for tok in word.split()]
        out.append("".join(letters))
    decoded = " ".join(w for w in out if w)
    return decoded or None


def a1z26_decode(text: str) -> str | None:
    """Numbers 1..26 (separated by non-digits) -> letters."""
    parts = [p for p in re.split(r"[^0-9]+", text.strip()) if p]
    if len(parts) < 2:
        return None
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return None
    if not all(1 <= n <= 26 for n in nums):
        return None
    return "".join(chr(n + 96) for n in nums)
