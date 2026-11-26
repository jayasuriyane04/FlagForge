from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass

from .scoring import printable_text_score


@dataclass
class Decoding:
    scheme: str
    data: bytes
    text: str
    chain: list[str]        # how we got here, e.g. ["base64", "hex"]


_B64_RE = re.compile(rb"^[A-Za-z0-9+/=\s]+$")
_B32_RE = re.compile(rb"^[A-Z2-7=\s]+$")
_HEX_RE = re.compile(rb"^[0-9A-Fa-f\s]+$")
_BIN_RE = re.compile(rb"^[01\s]+$")


def _clean(data: bytes) -> bytes:
    return bytes(b for b in data if b not in b" \t\r\n")


def try_base64(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 4 or not _B64_RE.match(data):
        return None
    try:
        out = base64.b64decode(s + b"=" * (-len(s) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if out and out != s:
        return out
    return None


def try_base32(data: bytes) -> bytes | None:
    s = _clean(data).upper()
    if len(s) < 8 or not _B32_RE.match(data.upper()):
        return None
    try:
        out = base64.b32decode(s + b"=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None
    return out or None


_B64URL_RE = re.compile(rb"^[A-Za-z0-9_\-=\s]+$")


def try_base64url(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 4 or b"-" not in data and b"_" not in data:
        return None  # only attempt when url-safe chars are present
    if not _B64URL_RE.match(data):
        return None
    try:
        out = base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None
    return out if out and out != s else None


def try_base85(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 5:
        return None
    for fn in (base64.b85decode, base64.a85decode):
        try:
            out = fn(s)
            if out:
                return out
        except (ValueError, binascii.Error):
            continue
    return None


def try_hex(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 4 or len(s) % 2 or not _HEX_RE.match(data):
        return None
    try:
        out = binascii.unhexlify(s)
    except (binascii.Error, ValueError):
        return None
    return out or None


def try_binary(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 8 or len(s) % 8 or not _BIN_RE.match(data):
        return None
    try:
        out = bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))
    except ValueError:
        return None
    return out or None


def try_decimal(data: bytes) -> bytes | None:
    """Space/comma separated decimal byte values -> bytes."""
    text = data.decode("ascii", "ignore")
    parts = re.split(r"[\s,]+", text.strip())
    if len(parts) < 3 or not all(p.isdigit() for p in parts if p):
        return None
    try:
        vals = [int(p) for p in parts if p]
    except ValueError:
        return None
    if any(v > 255 for v in vals):
        return None
    return bytes(vals)


_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def try_base58(data: bytes) -> bytes | None:
    s = _clean(data)
    if len(s) < 4:
        return None
    num = 0
    for ch in s:
        if ch not in _B58_INDEX:
            return None
        num = num * 58 + _B58_INDEX[ch]
    nzeros = 0
    for ch in s:
        if ch == 0x31:        # leading '1' -> leading zero byte
            nzeros += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    out = b"\x00" * nzeros + raw
    return out or None


def try_url(data: bytes) -> bytes | None:
    text = data.decode("ascii", "ignore")
    if "%" not in text:
        return None
    out = urllib.parse.unquote_to_bytes(text)
    return out if out != data else None


_DECODERS = {
    "base64": try_base64,
    "base64url": try_base64url,
    "base32": try_base32,
    "base85": try_base85,
    "base58": try_base58,
    "hex": try_hex,
    "binary": try_binary,
    "decimal": try_decimal,
    "url": try_url,
}


def decode_once(data: bytes) -> list[tuple[str, bytes]]:
    """Return all single-step decodings that produced different bytes."""
    results = []
    for name, fn in _DECODERS.items():
        try:
            out = fn(data)
        except Exception:  # defensive: a decoder must never crash the loop
            out = None
        if out and out != data:
            results.append((name, out))
    return results


def decode_chains(data: bytes, max_depth: int = 4) -> list[Decoding]:
    """Recursively peel encoding layers. Returns readable decodings found at
    any depth. Explores a bounded tree to avoid blow-up."""
    seen: set[bytes] = {data}
    out: list[Decoding] = []
    # queue of (bytes, chain)
    queue: list[tuple[bytes, list[str]]] = [(data, [])]
    while queue:
        cur, chain = queue.pop(0)
        if len(chain) >= max_depth:
            continue
        for name, decoded in decode_once(cur):
            if decoded in seen or len(decoded) > 1_000_000:
                continue
            seen.add(decoded)
            new_chain = chain + [name]
            text = decoded.decode("utf-8", "replace")
            if printable_text_score(decoded) > 0.85:
                out.append(Decoding(scheme=name, data=decoded, text=text, chain=new_chain))
            queue.append((decoded, new_chain))
    return out
