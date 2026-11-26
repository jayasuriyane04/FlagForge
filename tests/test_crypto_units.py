"""Unit tests for the deterministic crypto primitives (no LLM, no tools)."""
import base64

from flagforge.solvers.crypto.classical import atbash, caesar_all, rot13, vigenere_decrypt
from flagforge.solvers.crypto.encodings import decode_chains
from flagforge.solvers.crypto.rsa import RSAParams, attempt_rsa, inverse
from flagforge.solvers.crypto.xor import (
    recover_key_from_crib,
    single_byte_xor,
    xor_bytes,
)


def test_base64_roundtrip_decode():
    flag = "flag{b64}"
    enc = base64.b64encode(flag.encode())
    decs = decode_chains(enc)
    assert any(flag in d.text for d in decs)


def test_layered_hex_then_base64():
    flag = "flag{layers}"
    layered = base64.b64encode(flag.encode()).hex().encode()
    decs = decode_chains(layered)
    assert any(flag in d.text for d in decs)


def test_caesar_recovers_shift():
    cipher = "iodj{fdhvdu}"   # 'flag{caesar}' shifted by +3
    results = caesar_all(cipher)
    assert any("flag{caesar}" == r.text for r in results)


def test_rot13_and_atbash_are_involutions():
    assert rot13(rot13("Hello").text).text == "Hello"
    assert atbash(atbash("Hello").text).text == "Hello"


def test_vigenere_known_key():
    pt = "flag{vigenere}"
    # encrypt with key 'key'
    key = "key"
    enc = []
    ki = 0
    for c in pt:
        if c.isalpha():
            enc.append(chr((ord(c) - 97 + (ord(key[ki % 3]) - 97)) % 26 + 97))
            ki += 1
        else:
            enc.append(c)
    assert vigenere_decrypt("".join(enc), "key") == pt


def test_single_byte_xor_recovers_key():
    flag = b"flag{xor_me}"
    ct = xor_bytes(flag, bytes([0x5a]))
    results = single_byte_xor(ct)
    assert any(r.text == flag.decode() for r in results)


def test_recover_repeating_key_from_crib():
    pt = b"flag{crib_attack_works_here}"
    key = b"SEC"
    ct = xor_bytes(pt, key)
    rec = recover_key_from_crib(ct, b"flag{")
    assert rec is not None
    assert xor_bytes(ct, rec) == pt


def test_rsa_small_factor_decrypt():
    # tiny RSA with factorable modulus
    p, q, e = 61, 53, 17
    n = p * q
    phi = (p - 1) * (q - 1)
    d = inverse(e, phi)
    m = 65
    c = pow(m, e, n)
    # sanity: our modular inverse is correct, then the attack must recover m
    assert (e * d) % phi == 1
    res = attempt_rsa(RSAParams(n=n, e=e, c=c))
    assert res["plaintext"] is not None
    assert int.from_bytes(res["plaintext"], "big") == m


def test_rsa_cube_root_unpadded():
    m = 42
    e = 3
    c = m ** e
    res = attempt_rsa(RSAParams(e=e, c=c))   # no modulus -> e-th root
    assert res["plaintext"] is not None
    assert int.from_bytes(res["plaintext"], "big") == m
