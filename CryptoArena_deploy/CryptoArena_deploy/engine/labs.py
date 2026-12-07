"""Tamper-detection lab and performance benchmarks."""
from __future__ import annotations

import base64
import os
import time

from . import classical as C
from . import modern as M
from .classical import CipherError

# ─────────────────────────── tamper lab ───────────────────────────

def tamper_prepare(message: str) -> dict:
    """Protect one message four ways so the user can modify bytes and verify."""
    if not message:
        raise CipherError("Type a message to protect.")
    key = M.random_key_hex(256)
    hkey = os.urandom(16).hex()
    rsa = M.rsa_generate(2048)
    return {
        "message": message,
        "gcm": {"key": key, "blob": M.aes_encrypt(message, key, "GCM")},
        "cbc": {"key": key, "blob": M.aes_encrypt(message, key, "CBC")},
        "hmac": {"key": hkey, "tag": M.hmac_sha256(message, hkey)},
        "rsa": {"public_pem": rsa["public_pem"], "private_pem": rsa["private_pem"],
                "signature": M.rsa_sign(message, rsa["private_pem"])},
        "sha256": M.sha256_hex(message),
    }


def tamper_verify(kind: str, payload: dict) -> dict:
    try:
        if kind == "gcm":
            pt = M.aes_decrypt(payload["blob"], payload["key"], "GCM")
            return {"ok": True, "detected": False, "plaintext": pt, "text": "Tag valid — message authentic"}
        if kind == "cbc":
            raw = M.aes_decrypt_bytes(M.b64d(payload["blob"]), payload["key"], "CBC")
            pt = raw.decode(errors="replace")
            changed = pt != payload.get("original")
            return {"ok": True, "detected": False, "plaintext": pt, "silently_changed": changed,
                    "text": ("⚠ Decrypted WITHOUT error but the plaintext changed — CBC has no integrity!"
                             if changed else "Decrypted (CBC cannot tell if it was modified)")}
        if kind == "hmac":
            ok = M.hmac_verify(payload["message"], payload["key"], payload["tag"])
            return {"ok": ok, "detected": not ok, "text": "HMAC matches" if ok else "HMAC mismatch — message modified"}
        if kind == "rsa":
            ok = M.rsa_verify(payload["message"], payload["signature"], payload["public_pem"])
            return {"ok": ok, "detected": not ok, "text": "Signature valid" if ok else "Signature INVALID — modified or forged"}
        if kind == "sha256":
            ok = M.sha256_hex(payload["message"]) == payload["hash"]
            return {"ok": ok, "detected": not ok, "text": "Hash matches" if ok else "Hash differs — content changed"}
    except M.IntegrityError as e:
        return {"ok": False, "detected": True, "text": str(e)}
    except CipherError as e:
        return {"ok": False, "detected": True, "text": str(e)}
    raise CipherError("Unknown verification type.")


def cbc_bitflip_demo(amount: str = "0100") -> dict:
    """Classic attack on unauthenticated CBC: flip IV bits to rewrite block 1."""
    msg = f"PAY {amount} EGP TO ALI;FROM=BANK".encode()
    key = M.random_key_hex(128)
    blob = M.aes_encrypt_bytes(msg, key, "CBC")
    iv, rest = bytearray(blob[:16]), blob[16:]
    target = f"PAY 9{amount[1:]} EGP".encode()[:16]
    for i in range(len(target)):
        iv[i] ^= msg[i] ^ target[i]
    forged = bytes(iv) + rest
    out = M.aes_decrypt_bytes(forged, key, "CBC").decode(errors="replace")
    gcm_blob = bytearray(M.aes_encrypt_bytes(msg, key, "GCM"))
    gcm_blob[12 + 4] ^= ord("0") ^ ord("9")
    try:
        M.aes_decrypt_bytes(bytes(gcm_blob), key, "GCM")
        gcm_result = "accepted"
    except M.IntegrityError:
        gcm_result = "REJECTED — authentication tag mismatch"
    return {"original": msg.decode(), "forged_plaintext": out, "iv_before": blob[:16].hex(),
            "iv_after": bytes(iv).hex(), "gcm_result": gcm_result}


# ─────────────────────────── benchmark ───────────────────────────

def _time(fn, repeat=3):
    best = 1e9
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best


def benchmark(size_kb: int = 64) -> dict:
    size_kb = max(1, min(int(size_kb), 1024))
    data = os.urandom(size_kb * 1024)
    text = base64.b64encode(data).decode()[: size_kb * 1024]
    small = text[: min(len(text), 16 * 1024)]  # classical ciphers are pure Python
    key = M.random_key_hex(256)
    rsa = M.rsa_generate(2048)
    rows = []

    def add(name, group, fn, nbytes):
        s = _time(fn)
        rows.append({"name": name, "group": group, "ms": round(s * 1000, 3),
                     "mbps": round(nbytes / s / 1e6, 2) if s else 0})

    add("Caesar", "classical", lambda: C.caesar_encrypt(small, 3), len(small))
    add("Vigenère", "classical", lambda: C.vigenere_encrypt(small, "LEMON"), len(small))
    add("Playfair", "classical", lambda: C.playfair_encrypt(small, "MONARCHY"), len(small))
    add("Rail Fence", "classical", lambda: C.railfence_encrypt(small, 4), len(small))
    for mode in M.AES_MODES:
        add(f"AES-256-{mode}", "symmetric", lambda m=mode: M.aes_encrypt_bytes(data, key, m), len(data))
    add("SHA-256", "hash", lambda: M.sha256_hex(data), len(data))
    add("HMAC-SHA256", "hash", lambda: M.hmac_sha256(text, "k3y"), len(text))
    msg = "benchmark message"
    rows.append({"name": "RSA-2048 keygen", "group": "asymmetric", "ms": rsa["keygen_ms"], "mbps": 0})
    add("RSA-2048 encrypt", "asymmetric", lambda: M.rsa_encrypt(msg, rsa["public_pem"]), len(msg))
    ct = M.rsa_encrypt(msg, rsa["public_pem"])
    add("RSA-2048 decrypt", "asymmetric", lambda: M.rsa_decrypt(ct, rsa["private_pem"]), len(msg))
    add("RSA-PSS sign", "asymmetric", lambda: M.rsa_sign(msg, rsa["private_pem"]), len(msg))
    add("PBKDF2 (200k it.)", "kdf", lambda: M.pbkdf2("password", "00" * 16, 200_000), 8)
    return {"size_kb": size_kb, "classical_kb": round(len(small) / 1024, 1), "rows": rows}
