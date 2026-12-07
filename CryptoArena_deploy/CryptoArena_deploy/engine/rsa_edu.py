"""Textbook RSA with small primes — for the step-by-step explanation only.

Shows key generation (p, q, n, φ(n), e, d via extended Euclid), encryption
c = m^e mod n and decryption m = c^d mod n on each character.
"""
from __future__ import annotations

import math
import random

SMALL_PRIMES = [p for p in range(101, 400) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def _egcd(a, b):
    steps = []
    old_r, r = a, b
    old_s, s = 1, 0
    while r:
        q = old_r // r
        steps.append(f"{old_r} = {q}·{r} + {old_r - q * r}")
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_r, old_s, steps


def is_prime(n: int) -> bool:
    return n > 1 and all(n % d for d in range(2, int(n ** 0.5) + 1))


def rsa_toy(message: str, p: int | None = None, q: int | None = None) -> dict:
    if p is None or q is None:
        p, q = random.sample(SMALL_PRIMES, 2)
    p, q = int(p), int(q)
    if not (is_prime(p) and is_prime(q)) or p == q:
        raise ValueError("p and q must be two different primes.")
    n, phi = p * q, (p - 1) * (q - 1)
    if n < 256:
        raise ValueError("Choose larger primes so that n > 255 (each byte must be < n).")
    # prefer the usual public exponents; if φ(n) shares a factor with all of them, take the first odd e that works
    e = next(c for c in (65537, 17, 7, 5, 3, *range(9, phi, 2)) if c < phi and math.gcd(c, phi) == 1)
    g, x, euclid = _egcd(e, phi)
    d = x % phi
    chars = []
    for ch in message[:16]:
        m = ord(ch) % 256
        c = pow(m, e, n)
        chars.append({"ch": ch, "m": m, "c": c, "back": pow(c, d, n)})
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d, "check": (e * d) % phi,
            "euclid": euclid[:10], "chars": chars,
            "note": "Real RSA uses 2048-bit n (617 decimal digits) plus OAEP padding — "
                    "textbook RSA is deterministic and insecure."}
