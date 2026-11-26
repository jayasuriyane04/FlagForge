from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

# A small built-in wordlist so the solver is useful with zero setup. Users can
# add real wordlists (rockyou, etc.) via config; those are searched first.
BUILTIN_WORDS = [
    "password", "123456", "password123", "admin", "letmein", "qwerty",
    "secret", "flag", "root", "toor", "welcome", "monkey", "dragon",
    "hello", "ctf", "pass", "test", "guest", "login", "master", "superman",
    "iloveyou", "sunshine", "princess", "football", "trustno1", "abc123",
    "hunter2", "changeme", "password1", "p@ssw0rd", "god", "love", "sex",
]


def _digest(word: str, algo: str) -> str:
    data = word.encode("utf-8", "replace")
    try:
        if algo == "ntlm":
            return hashlib.new("md4", word.encode("utf-16le")).hexdigest()
        if algo == "md4":
            return hashlib.new("md4", data).hexdigest()
        return hashlib.new(algo, data).hexdigest()
    except (ValueError, TypeError):
        # Some algorithms (md4/ntlm) are unavailable on modern OpenSSL builds.
        return ""


def supported_algos(algos: list[str]) -> list[str]:
    """Filter to algorithms this interpreter can actually compute."""
    ok = []
    for a in algos:
        if _digest("probe", a):
            ok.append(a)
    return ok


_LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"})


def _mangle(word: str):
    """Yield rule-based variants of a word (bounded, de-duplicated)."""
    seen = set()
    variants = [
        word, word.capitalize(), word.upper(), word.lower(),
        word + "!", word + "123", word + "1", word + "!!",
        word[::-1], word.translate(_LEET),
    ]
    for y in range(2015, 2027):
        variants.append(word + str(y))
    for v in variants:
        if v not in seen:
            seen.add(v)
            yield v


# Well-known wordlist locations probed automatically (first existing wins).
_COMMON_WORDLISTS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    r"C:\wordlists\rockyou.txt",
]


def default_wordlists() -> list[str]:
    from pathlib import Path
    return [p for p in _COMMON_WORDLISTS if Path(p).is_file()]


@dataclass
class CrackResult:
    hash_value: str
    algo: str
    plaintext: str


def iter_wordlist(extra_paths: list[str] | None = None):
    seen: set[str] = set()
    for w in BUILTIN_WORDS:
        if w not in seen:
            seen.add(w)
            yield w
    for p in extra_paths or []:
        path = Path(p)
        if not path.is_file():
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    w = line.rstrip("\r\n")
                    if w and w not in seen:
                        seen.add(w)
                        yield w
        except OSError:
            continue


def crack(hash_value: str, algos: list[str], wordlists: list[str] | None = None,
          max_words: int = 2_000_000) -> CrackResult | None:
    """Dictionary + light rule attack using hashlib. Returns a result only when
    a digest actually matches — never a guess."""
    target = hash_value.lower().strip()
    algos = [a for a in algos if a in {"md5", "sha1", "sha224", "sha256",
                                       "sha384", "sha512", "sha3_256",
                                       "sha3_512", "md4", "ntlm"}]
    algos = supported_algos(algos)
    if not algos:
        return None
    count = 0
    for base in iter_wordlist(wordlists):
        for word in _mangle(base):
            count += 1
            if count > max_words:
                return None
            for algo in algos:
                if _digest(word, algo) == target:
                    return CrackResult(hash_value=hash_value, algo=algo, plaintext=word)
    return None
