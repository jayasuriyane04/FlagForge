"""Phase 2 crypto: automatic Vigenere key recovery + affine cipher."""
from flagforge.solvers.crypto.classical import (
    vigenere_auto, vigenere_decrypt, affine_decrypt, affine_all,
)


def _vigenere_encrypt(text, key):
    out, ki = [], 0
    key = key.lower()
    for c in text:
        if c.isalpha():
            shift = ord(key[ki % len(key)]) - 97
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(c)
    return "".join(out)


def test_vigenere_auto_recovers_long_text():
    plain = ("the index of coincidence is a powerful statistical tool that lets us "
             "determine the length of a repeating key and then recover each column "
             "independently using simple frequency analysis of the english language")
    ct = _vigenere_encrypt(plain, "secret")
    results = vigenere_auto(ct)
    assert results
    # The top recovery should reproduce the plaintext.
    assert any(plain in r.text for r in results)


def test_vigenere_auto_too_short_returns_empty():
    assert vigenere_auto("short") == []


def test_affine_decrypt_known():
    # encrypt 'hello' with a=5,b=8
    def enc(t, a, b):
        return "".join(chr((a * (ord(c) - 97) + b) % 26 + 97) if c.isalpha() else c for c in t)
    ct = enc("hello", 5, 8)
    assert affine_decrypt(ct, 5, 8) == "hello"


def test_affine_all_finds_english():
    def enc(t, a, b):
        return "".join(chr((a * (ord(c) - 97) + b) % 26 + 97) if c.isalpha() else c for c in t)
    plain = "the attack happens at dawn be ready and stay quiet near the river"
    ct = enc(plain, 7, 3)
    results = affine_all(ct, top=5)
    assert any(plain in r.text for r in results)
