"""Classical ciphers implemented from scratch (no libraries).

Every cipher exposes encrypt/decrypt plus a `trace` function that returns the
intermediate steps so the GUI can explain the algorithm visually.
"""
from __future__ import annotations

import string

ALPHA = string.ascii_uppercase


class CipherError(ValueError):
    """Raised for invalid keys or inputs (shown to the user as a friendly error)."""


# ───────────────────────────── Caesar ─────────────────────────────

def _caesar_key(shift) -> int:
    try:
        shift = int(shift)
    except (TypeError, ValueError):
        raise CipherError("Caesar key must be a whole number from 0 to 25.")
    if not 0 <= shift <= 25:
        raise CipherError("Caesar key must be a whole number from 0 to 25.")
    return shift


def _shift_char(ch: str, k: int) -> str:
    if "A" <= ch <= "Z":
        return chr((ord(ch) - 65 + k) % 26 + 65)
    if "a" <= ch <= "z":
        return chr((ord(ch) - 97 + k) % 26 + 97)
    return ch


def caesar_encrypt(text: str, shift) -> str:
    k = _caesar_key(shift)
    return "".join(_shift_char(c, k) for c in text)


def caesar_decrypt(text: str, shift) -> str:
    k = _caesar_key(shift)
    return "".join(_shift_char(c, -k) for c in text)


def caesar_trace(text: str, shift) -> dict:
    k = _caesar_key(shift)
    rows = []
    for c in text[:40]:
        if c.isalpha():
            p = ord(c.upper()) - 65
            rows.append({"p": c, "pi": p, "op": f"({p} + {k}) mod 26", "ci": (p + k) % 26, "c": _shift_char(c, k)})
    return {
        "formula": "C = (P + k) mod 26",
        "shift": k,
        "plain_alphabet": ALPHA,
        "cipher_alphabet": ALPHA[k:] + ALPHA[:k],
        "rows": rows,
        "keyspace": 25,
    }


# ──────────────────────────── Vigenère ────────────────────────────

def _vig_key(key: str) -> list[int]:
    if not isinstance(key, str) or not key.strip():
        raise CipherError("Vigenère key must be a non-empty word.")
    clean = [c for c in key.upper() if c in ALPHA]
    if not clean or len(clean) != len(key.strip().replace(" ", "")):
        raise CipherError("Vigenère key must contain letters A–Z only.")
    return [ord(c) - 65 for c in clean]


def _vigenere(text: str, key: str, sign: int) -> str:
    ks = _vig_key(key)
    out, j = [], 0
    for c in text:
        if c.isascii() and c.isalpha():
            out.append(_shift_char(c, sign * ks[j % len(ks)]))
            j += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    return _vigenere(text, key, 1)


def vigenere_decrypt(text: str, key: str) -> str:
    return _vigenere(text, key, -1)


def vigenere_trace(text: str, key: str) -> dict:
    ks = _vig_key(key)
    rows, j = [], 0
    for c in text:
        if len(rows) >= 40:
            break
        if c.isascii() and c.isalpha():
            k = ks[j % len(ks)]
            p = ord(c.upper()) - 65
            rows.append({"p": c, "k": chr(k + 65), "pi": p, "ki": k, "ci": (p + k) % 26, "c": _shift_char(c, k)})
            j += 1
    return {
        "formula": "Cᵢ = (Pᵢ + Kᵢ mod m) mod 26",
        "key": "".join(chr(k + 65) for k in ks),
        "rows": rows,
        "keyspace": f"26^{len(ks)} = {26 ** len(ks):,}",
    }


# ──────────────────────────── Playfair ────────────────────────────

def playfair_square(key: str) -> list[list[str]]:
    if not isinstance(key, str) or not any(c.isalpha() for c in key):
        raise CipherError("Playfair key must contain at least one letter.")
    seen = []
    for c in key.upper().replace("J", "I") + ALPHA.replace("J", ""):
        if c in ALPHA and c not in seen:
            seen.append(c)
    return [seen[i * 5:(i + 1) * 5] for i in range(5)]


def _playfair_prepare(text: str) -> list[str]:
    letters = [c for c in text.upper().replace("J", "I") if c in ALPHA]
    if not letters:
        raise CipherError("Playfair needs at least one letter to encrypt.")
    pairs, i = [], 0
    while i < len(letters):
        a = letters[i]
        b = letters[i + 1] if i + 1 < len(letters) else None
        if b is None:
            pairs.append(a + ("X" if a != "X" else "Q"))
            i += 1
        elif a == b:
            pairs.append(a + ("X" if a != "X" else "Q"))
            i += 1
        else:
            pairs.append(a + b)
            i += 2
    return pairs


def _playfair_pair(sq, pos, pair: str, d: int) -> tuple[str, str]:
    (r1, c1), (r2, c2) = pos[pair[0]], pos[pair[1]]
    if r1 == r2:
        return sq[r1][(c1 + d) % 5] + sq[r2][(c2 + d) % 5], "same row → shift right" if d == 1 else "same row → shift left"
    if c1 == c2:
        return sq[(r1 + d) % 5][c1] + sq[(r2 + d) % 5][c2], "same column → shift down" if d == 1 else "same column → shift up"
    return sq[r1][c2] + sq[r2][c1], "rectangle → swap columns"


def _playfair(text: str, key: str, d: int, prepared: list[str] | None = None):
    sq = playfair_square(key)
    pos = {sq[r][c]: (r, c) for r in range(5) for c in range(5)}
    if prepared is None:
        if d == 1:
            prepared = _playfair_prepare(text)
        else:
            letters = [c for c in text.upper().replace("J", "I") if c in ALPHA]
            if not letters or len(letters) % 2:
                raise CipherError("Playfair ciphertext must contain an even number of letters.")
            prepared = ["".join(letters[i:i + 2]) for i in range(0, len(letters), 2)]
            if any(p[0] == p[1] for p in prepared):
                raise CipherError("Invalid Playfair ciphertext: a digraph contains a repeated letter.")
    out, steps = [], []
    for p in prepared:
        r, rule = _playfair_pair(sq, pos, p, d)
        out.append(r)
        steps.append({"in": p, "out": r, "rule": rule})
    return "".join(out), steps, sq


def playfair_encrypt(text: str, key: str) -> str:
    return _playfair(text, key, 1)[0]


def playfair_decrypt(text: str, key: str) -> str:
    return _playfair(text, key, -1)[0]


def playfair_trace(text: str, key: str) -> dict:
    out, steps, sq = _playfair(text, key, 1)
    return {"square": sq, "steps": steps[:24], "ciphertext": out,
            "rules": ["Same row → take letter to the right", "Same column → take letter below",
                      "Rectangle → take letter in same row, other corner's column",
                      "Repeated letters in a pair are split with X; J is merged with I"]}


# ─────────────────────────── Rail Fence ───────────────────────────

def _rails(n) -> int:
    try:
        n = int(n)
    except (TypeError, ValueError):
        raise CipherError("Rail Fence key must be an integer (number of rails).")
    if n < 2:
        raise CipherError("Rail Fence needs at least 2 rails.")
    if n > 50:
        raise CipherError("Rail Fence supports at most 50 rails.")
    return n


def _rail_pattern(length: int, n: int) -> list[int]:
    if n == 1:
        return [0] * length
    cycle = 2 * (n - 1)
    return [i % cycle if i % cycle < n else cycle - i % cycle for i in range(length)]


def railfence_encrypt(text: str, rails) -> str:
    n = _rails(rails)
    pat = _rail_pattern(len(text), n)
    return "".join(text[i] for r in range(n) for i in range(len(text)) if pat[i] == r)


def railfence_decrypt(text: str, rails) -> str:
    n = _rails(rails)
    pat = _rail_pattern(len(text), n)
    order = [i for r in range(n) for i in range(len(text)) if pat[i] == r]
    out = [""] * len(text)
    for src, dst in enumerate(order):
        out[dst] = text[src]
    return "".join(out)


def railfence_trace(text: str, rails) -> dict:
    n = _rails(rails)
    shown = text[:60]
    pat = _rail_pattern(len(shown), n)
    grid = [[shown[i] if pat[i] == r else "" for i in range(len(shown))] for r in range(n)]
    return {"rails": n, "grid": grid, "rows": ["".join(g) for g in grid],
            "ciphertext": railfence_encrypt(text, n), "keyspace": f"≈ {max(len(text) - 1, 1)} possible rail counts"}
