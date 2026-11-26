from __future__ import annotations

import re
from dataclasses import dataclass

_HEX = re.compile(r"^[0-9a-fA-F]+$")

# length (hex chars) -> list of likely algorithms
_HEX_LEN = {
    8: ["crc32"],
    16: ["crc64"],
    32: ["md5", "ntlm", "md4"],
    40: ["sha1"],
    56: ["sha224"],
    64: ["sha256", "sha3_256"],
    96: ["sha384"],
    128: ["sha512", "sha3_512"],
}

_PREFIX = [
    (re.compile(r"^\$2[aby]\$\d{2}\$"), "bcrypt"),
    (re.compile(r"^\$1\$"), "md5crypt"),
    (re.compile(r"^\$5\$"), "sha256crypt"),
    (re.compile(r"^\$6\$"), "sha512crypt"),
    (re.compile(r"^\$apr1\$"), "apache-md5"),
    (re.compile(r"^\{SHA\}"), "ldap-sha1"),
    (re.compile(r"^\$argon2(id|i|d)\$"), "argon2"),
    (re.compile(r"^\$y\$"), "yescrypt"),
    (re.compile(r"^\$sha1\$"), "sha1crypt"),
    (re.compile(r"^\$P\$|^\$H\$"), "phpass"),
    (re.compile(r"^pbkdf2_sha256\$"), "django-pbkdf2"),
    (re.compile(r"^sha1\$"), "django-sha1"),
]

# algorithms we can actually crack with hashlib locally
HASHLIB_SUPPORTED = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                     "sha3_256", "sha3_512", "md4", "ntlm"}


@dataclass
class HashInfo:
    value: str
    candidates: list[str]
    crackable_here: bool


def identify(token: str) -> HashInfo | None:
    token = token.strip()
    for rx, name in _PREFIX:
        if rx.match(token):
            return HashInfo(token, [name], crackable_here=False)
    if _HEX.match(token) and len(token) in _HEX_LEN:
        cands = _HEX_LEN[len(token)]
        crackable = any(c in HASHLIB_SUPPORTED for c in cands)
        return HashInfo(token, cands, crackable_here=crackable)
    return None


def find_hashes(text: str) -> list[HashInfo]:
    out: list[HashInfo] = []
    seen: set[str] = set()
    for tok in re.split(r"[\s,;:\"'()\[\]<>]+", text):
        if len(tok) < 8 or tok in seen:
            continue
        info = identify(tok)
        if info:
            seen.add(tok)
            out.append(info)
    # also whole-line prefix hashes (bcrypt etc. may contain separators)
    for line in text.splitlines():
        line = line.strip()
        if line and line not in seen:
            for rx, name in _PREFIX:
                if rx.match(line):
                    seen.add(line)
                    out.append(HashInfo(line, [name], crackable_here=False))
    return out
