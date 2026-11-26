from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass
class RSAParams:
    n: int | None = None
    e: int | None = None
    c: int | None = None
    p: int | None = None
    q: int | None = None
    d: int | None = None


_INT_RE = r"(0x[0-9a-fA-F]+|\d{2,})"


def _parse_int(tok: str) -> int:
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok)


def parse_rsa(text: str) -> RSAParams:
    p = RSAParams()
    for field in ("n", "e", "c", "p", "q", "d"):
        m = re.search(rf"\b{field}\s*[:=]\s*{_INT_RE}", text)
        if m:
            setattr(p, field, _parse_int(m.group(1)))
    return p


def fermat_factor(n: int, max_iter: int = 200_000) -> tuple[int, int] | None:
    """Works when p and q are close (a common CTF weakness)."""
    if n % 2 == 0:
        return (2, n // 2)
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return (a - b, a + b)
        a += 1
    return None


def small_factor(n: int, bound: int = 1_000_000) -> tuple[int, int] | None:
    """Trial division for a tiny prime factor (small-modulus challenges)."""
    if n % 2 == 0:
        return (2, n // 2)
    f = 3
    while f <= bound and f * f <= n:
        if n % f == 0:
            return (f, n // f)
        f += 2
    return None


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return (a, 1, 0)
    g, x, y = _egcd(b, a % b)
    return (g, y, x - (a // b) * y)


def inverse(a: int, m: int) -> int | None:
    g, x, _ = _egcd(a % m, m)
    return x % m if g == 1 else None


def integer_root(c: int, e: int) -> int | None:
    """Exact e-th root, for the 'small e, no padding' (cube-root) attack."""
    if c < 0:
        return None
    lo, hi = 0, 1 << ((c.bit_length() // e) + 2)
    while lo <= hi:
        mid = (lo + hi) // 2
        p = mid ** e
        if p == c:
            return mid
        if p < c:
            lo = mid + 1
        else:
            hi = mid - 1
    return None


def long_to_bytes(x: int) -> bytes:
    length = (x.bit_length() + 7) // 8
    return x.to_bytes(length, "big") if length else b"\x00"


def attempt_rsa(params: RSAParams) -> dict:
    """Try a sequence of standard weak-RSA attacks. Returns dict with any
    recovered plaintext bytes and a description of the method used."""
    n, e, c = params.n, params.e, params.c
    result: dict = {"method": None, "plaintext": None}

    if c is not None and e is not None and (n is None or params.p):
        pass

    # Attack 1: direct cube/e-th root (no modulus or m^e < n).
    if c is not None and e is not None and e <= 10 and n is None:
        root = integer_root(c, e)
        if root is not None:
            result.update(method=f"e-th root (e={e}, unpadded)", plaintext=long_to_bytes(root))
            return result

    # Need factoring for the rest.
    p, q = params.p, params.q
    if n is not None and (p is None or q is None):
        for name, fn in (("small-prime trial division", small_factor), ("Fermat (close primes)", fermat_factor)):
            fac = fn(n)
            if fac:
                p, q = fac
                result["method"] = name
                break

    if n is not None and p and q and e is not None and c is not None:
        phi = (p - 1) * (q - 1)
        d = inverse(e, phi)
        if d is not None:
            m = pow(c, d, n)
            result.update(method=(result["method"] or "factored") + " + RSA decrypt",
                          plaintext=long_to_bytes(m), p=p, q=q, d=d)
            return result

    # Low-exponent root mod n (if m^e slightly exceeds n, try a few k).
    if c is not None and e is not None and n is not None and e <= 5:
        for k in range(0, 2000):
            root = integer_root(c + k * n, e)
            if root is not None:
                result.update(method=f"e-th root with k={k}", plaintext=long_to_bytes(root))
                return result

    return result
