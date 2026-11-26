from __future__ import annotations

import re

# Common CTF flag wrappers. Broad on purpose; the Verifier decides which
# candidates are trustworthy. Inner content is restricted to printable ASCII
# so XOR/cipher brute-force garbage (control bytes) cannot masquerade as a flag.
DEFAULT_FLAG_PATTERNS: list[str] = [
    r"[A-Za-z0-9_]{2,16}\{[\x20-\x7e]{1,200}?\}",   # name{...} printable only
    r"FLAG:[\x20-\x7e]{3,120}",                       # FLAG: value
]

# Prefixes we trust enough to auto-verify (case-insensitive) when no explicit
# flag format was supplied by the user.
KNOWN_FLAG_PREFIXES = {
    "flag", "ctf", "key", "pico", "picoctf", "htb", "thm", "cyberctf",
    "actf", "nactf", "dctf", "uiuctf", "corctf", "sun", "midnight", "crypto",
}

_WRAPPER_RE = re.compile(r"^([A-Za-z0-9_]{2,16})\{([\x20-\x7e]{1,200})\}$")
_PRINTABLE_ONLY = re.compile(r"^[\x20-\x7e]+$")
# A plausible flag body: mostly wordish characters / common punctuation.
_BODY_OK = re.compile(r"^[A-Za-z0-9_!@#$%^&*()\-+=./:,';? ]+$")


def _format_to_regex(fmt: str) -> str:
    """Turn a user format like 'FLAG{...}' into a regex. A bare wrapper word
    like 'picoCTF' becomes prefix{...}; anything else is treated as a regex."""
    if "..." in fmt:
        head, _, tail = fmt.partition("...")
        return re.escape(head) + r"[\x20-\x7e]{1,200}?" + re.escape(tail)
    if re.fullmatch(r"[A-Za-z0-9_]{2,20}", fmt):
        return re.escape(fmt) + r"\{[\x20-\x7e]{1,200}?\}"
    return fmt


def build_flag_regex(flag_format: str | None = None) -> re.Pattern[str]:
    patterns = list(DEFAULT_FLAG_PATTERNS)
    if flag_format:
        patterns.insert(0, _format_to_regex(flag_format))
    combined = "|".join(f"(?:{p})" for p in patterns)
    return re.compile(combined)


def build_user_regex(flag_format: str) -> re.Pattern[str]:
    """Compile ONLY the user-supplied format (no permissive defaults). Used by
    the verifier so a generic `word{...}` cannot satisfy a specific format."""
    return re.compile(_format_to_regex(flag_format))


def find_flags(text: str, flag_format: str | None = None) -> list[str]:
    """Return unique printable flag-like substrings found in text, in order."""
    rx = build_flag_regex(flag_format)
    seen: dict[str, None] = {}
    for m in rx.finditer(text):
        val = m.group(0).strip()
        if not _PRINTABLE_ONLY.fullmatch(val):
            continue
        if val not in seen:
            seen[val] = None
    return list(seen.keys())


def split_wrapper(value: str) -> tuple[str, str] | None:
    """Return (prefix, body) if value is a wrapped flag like 'flag{body}'."""
    m = _WRAPPER_RE.match(value.strip())
    return (m.group(1), m.group(2)) if m else None


def has_known_prefix(value: str) -> bool:
    parts = split_wrapper(value)
    return bool(parts and parts[0].lower() in KNOWN_FLAG_PREFIXES)


def clean_body(value: str, min_len: int = 3) -> bool:
    """True if the flag body is clean/plausible (no garbage control chars,
    no unicode replacement, reasonable length and charset)."""
    parts = split_wrapper(value)
    if not parts:
        return False
    body = parts[1]
    if len(body) < min_len or "�" in body:
        return False
    return bool(_BODY_OK.fullmatch(body))


def plausibility(value: str, flag_format: str | None = None) -> float:
    """0..1 heuristic used to rank unverified candidates."""
    score = 0.0
    if has_known_prefix(value):
        score += 0.5
    if clean_body(value):
        score += 0.3
    parts = split_wrapper(value)
    if parts and 4 <= len(parts[1]) <= 80:
        score += 0.2
    return min(score, 1.0)


def looks_like_flag(value: str, flag_format: str | None = None) -> bool:
    rx = build_flag_regex(flag_format)
    v = value.strip()
    return bool(_PRINTABLE_ONLY.fullmatch(v) and (rx.fullmatch(v) or rx.search(v)))
