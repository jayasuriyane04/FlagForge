"""Tests for base58, ROT47, Morse and A1Z26."""
from flagforge.solvers.crypto.classical import rot47
from flagforge.solvers.crypto.encodings import try_base58
from flagforge.solvers.crypto.text_codes import a1z26_decode, morse_decode


def _b58encode(data: bytes) -> str:
    alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = int.from_bytes(data, "big")
    s = ""
    while num > 0:
        num, rem = divmod(num, 58)
        s = alpha[rem] + s
    return s


def test_base58_roundtrip():
    msg = b"flag{base58}"
    assert try_base58(_b58encode(msg).encode()) == msg


def test_base58_rejects_invalid():
    assert try_base58(b"0OIl+/") is None   # chars outside the base58 alphabet


def test_rot47_is_involution():
    s = "flag{ROT47_!@#}"
    assert rot47(rot47(s).text).text == s


def test_morse_decode():
    # "SOS HI"
    assert morse_decode("... --- ... / .... ..") == "SOS HI"


def test_morse_rejects_non_morse():
    assert morse_decode("hello world") is None


def test_a1z26_decode():
    assert a1z26_decode("8-5-12-12-15") == "hello"


def test_a1z26_rejects_out_of_range():
    assert a1z26_decode("8-5-99") is None
