"""Deeper RSA attacks: common modulus + Wiener."""
from flagforge.solvers.crypto.rsa import (
    RSAParams,
    attempt_rsa,
    common_modulus,
    inverse,
    wiener,
)


def test_common_modulus_recovers_message():
    # same modulus, two coprime public exponents
    p, q = 1009, 1013
    n = p * q
    e1, e2 = 3, 5
    m = 12345
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    assert common_modulus(n, e1, e2, c1, c2) == m

    res = attempt_rsa(RSAParams(n=n, e1=e1, e2=e2, c1=c1, c2=c2))
    assert res["method"] == "common modulus"
    assert int.from_bytes(res["plaintext"], "big") == m


def test_wiener_small_d():
    # Classic textbook Wiener example (Boneh): n=90581, e=17993 -> d=5.
    n = 90581
    e = 17993
    d = wiener(n, e)
    assert d == 5

    # And end-to-end decrypt via attempt_rsa
    m = 1234
    c = pow(m, e, n)
    res = attempt_rsa(RSAParams(n=n, e=e, c=c))
    assert res.get("d") == 5
    assert int.from_bytes(res["plaintext"], "big") == m


def test_inverse_sanity():
    assert (17 * inverse(17, 3120)) % 3120 == 1
