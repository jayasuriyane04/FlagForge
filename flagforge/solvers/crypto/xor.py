from __future__ import annotations

from dataclasses import dataclass

from .scoring import english_score, printable_text_score


@dataclass
class XorResult:
    method: str
    key: str                 # printable repr of key
    key_bytes: bytes
    data: bytes
    score: float

    @property
    def text(self) -> str:
        return self.data.decode("utf-8", "replace")


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def single_byte_xor(data: bytes, top: int = 5) -> list[XorResult]:
    """Brute-force all 256 single-byte keys, keep best scoring printable ones."""
    results = []
    for k in range(256):
        dec = xor_bytes(data, bytes([k]))
        if printable_text_score(dec) < 0.8:
            continue
        results.append(
            XorResult("xor-single", f"0x{k:02x}", bytes([k]), dec, english_score(dec.decode("utf-8", "replace")))
        )
    results.sort(key=lambda r: r.score, reverse=True)
    return results[:top]


def xor_with_key(data: bytes, key: bytes) -> XorResult:
    dec = xor_bytes(data, key)
    disp = key.decode("ascii", "replace")
    return XorResult("xor-key", disp, key, dec, english_score(dec.decode("utf-8", "replace")))


def recover_key_from_crib(ciphertext: bytes, crib: bytes) -> bytes | None:
    """If we know the plaintext starts with `crib` (e.g. a flag prefix),
    recover the repeating-key bytes. Returns the smallest repeating key."""
    if not crib or len(crib) > len(ciphertext):
        return None
    raw = bytes(ciphertext[i] ^ crib[i] for i in range(len(crib)))
    # find smallest period
    for period in range(1, len(raw) + 1):
        if all(raw[i] == raw[i % period] for i in range(len(raw))):
            return raw[:period]
    return raw


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def guess_keysize(data: bytes, min_k: int = 2, max_k: int = 16, top: int = 3) -> list[int]:
    """Estimate repeating-XOR key size via normalized Hamming distance."""
    scores = []
    for k in range(min_k, min(max_k, len(data) // 4) + 1):
        blocks = [data[i * k:(i + 1) * k] for i in range(4)]
        if len(blocks[3]) < k:
            break
        dists = []
        for i in range(3):
            dists.append(_hamming(blocks[i], blocks[i + 1]) / k)
        scores.append((sum(dists) / len(dists), k))
    scores.sort()
    return [k for _, k in scores[:top]]


def break_repeating_xor(data: bytes, max_k: int = 16) -> list[XorResult]:
    """Classic repeating-key XOR break: guess keysize, solve each column as
    single-byte XOR by English score."""
    out = []
    for ksize in guess_keysize(data, max_k=max_k):
        key = bytearray()
        for col in range(ksize):
            column = data[col::ksize]
            best_k, best_score = 0, -1.0
            for k in range(256):
                dec = bytes(b ^ k for b in column)
                sc = english_score(dec.decode("utf-8", "replace"))
                if sc > best_score:
                    best_score, best_k = sc, k
            key.append(best_k)
        dec = xor_bytes(data, bytes(key))
        out.append(
            XorResult("xor-repeating", bytes(key).decode("ascii", "replace"),
                      bytes(key), dec, english_score(dec.decode("utf-8", "replace")))
        )
    out.sort(key=lambda r: r.score, reverse=True)
    return out
