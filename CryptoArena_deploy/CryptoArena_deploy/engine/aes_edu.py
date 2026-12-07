"""Educational, from-scratch AES-128 (one block) that records every round.

Used only by the "Explain" view to show SubBytes → ShiftRows → MixColumns →
AddRoundKey. The test-suite checks it produces exactly the same output as the
`cryptography` library, proving the team understands the algorithm.
"""
from __future__ import annotations


def _build_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:  # walk the multiplicative group of GF(2^8)
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand_key(key: bytes) -> list[list[int]]:
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:(r + 1) * 4], []) for r in range(11)]


def _to_matrix(state: list[int]) -> list[list[str]]:
    # AES state is column-major: byte i sits at row i%4, column i//4
    return [[f"{state[c * 4 + r]:02x}" for c in range(4)] for r in range(4)]


def _sub_bytes(s):
    return [SBOX[b] for b in s]


def _shift_rows(s):
    out = s[:]
    for r in range(4):
        for c in range(4):
            out[c * 4 + r] = s[((c + r) % 4) * 4 + r]
    return out


def _mix_columns(s):
    out = []
    for c in range(4):
        a = s[c * 4:c * 4 + 4]
        t = a[0] ^ a[1] ^ a[2] ^ a[3]
        out += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
    return out


def _add_round_key(s, k):
    return [a ^ b for a, b in zip(s, k)]


def aes128_trace(block: bytes, key: bytes) -> dict:
    if len(block) != 16 or len(key) != 16:
        raise ValueError("Educational AES needs a 16-byte block and a 16-byte key.")
    rk = _expand_key(key)
    s = list(block)
    steps = [{"round": 0, "step": "Input block", "state": _to_matrix(s)}]
    s = _add_round_key(s, rk[0])
    steps.append({"round": 0, "step": "AddRoundKey", "state": _to_matrix(s), "key": _to_matrix(rk[0])})
    for r in range(1, 11):
        s = _sub_bytes(s)
        steps.append({"round": r, "step": "SubBytes", "state": _to_matrix(s)})
        s = _shift_rows(s)
        steps.append({"round": r, "step": "ShiftRows", "state": _to_matrix(s)})
        if r != 10:
            s = _mix_columns(s)
            steps.append({"round": r, "step": "MixColumns", "state": _to_matrix(s)})
        s = _add_round_key(s, rk[r])
        steps.append({"round": r, "step": "AddRoundKey", "state": _to_matrix(s), "key": _to_matrix(rk[r])})
    return {"steps": steps, "ciphertext": bytes(s).hex(), "round_keys": [bytes(k).hex() for k in rk]}


def aes128_encrypt_block(block: bytes, key: bytes) -> bytes:
    return bytes.fromhex(aes128_trace(block, key)["ciphertext"])
