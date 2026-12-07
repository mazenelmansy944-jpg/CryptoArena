"""Test scenarios shared by the in-app Test Center and pytest (tests/test_all.py).

Covers successful operations AND failure cases required by the brief:
invalid keys, modified messages, incorrect inputs.
"""
from __future__ import annotations

import base64
import os
import time
import traceback

from ai import cracker, passwords, scanner
from ai.corpus import SENTENCES
from ai.detective import DETECTIVE
from engine import aes_edu, classical as C, labs, modern as M
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MSG = "Attack at dawn and hold the bridge until the reinforcements arrive at the river"
TESTS = []


def case(group, name, expect="pass"):
    def deco(fn):
        TESTS.append({"group": group, "name": name, "expect": expect, "fn": fn})
        return fn
    return deco


def raises(exc, fn, *a):
    try:
        fn(*a)
    except exc as e:
        return str(e)
    raise AssertionError(f"expected {exc.__name__} to be raised")


# ── classical: success ──
@case("Classical", "Caesar encrypt/decrypt round-trip (shift 3)")
def _():
    assert C.caesar_encrypt("Hello, World!", 3) == "Khoor, Zruog!"
    assert C.caesar_decrypt(C.caesar_encrypt(MSG, 17), 17) == MSG


@case("Classical", "Vigenère textbook vector (ATTACKATDAWN / LEMON)")
def _():
    assert C.vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
    assert C.vigenere_decrypt(C.vigenere_encrypt(MSG, "SECRET"), "SECRET") == MSG


@case("Classical", "Playfair textbook vector (MONARCHY)")
def _():
    assert C.playfair_encrypt("instruments", "MONARCHY") == "GATLMZCLRQXA"
    assert C.playfair_decrypt("GATLMZCLRQXA", "MONARCHY") == "INSTRUMENTSX"


@case("Classical", "Rail Fence textbook vector (3 rails)")
def _():
    assert C.railfence_encrypt("WEAREDISCOVEREDFLEEATONCE", 3) == "WECRLTEERDSOEEFEAOCAIVDEN"
    assert C.railfence_decrypt("WECRLTEERDSOEEFEAOCAIVDEN", 3) == "WEAREDISCOVEREDFLEEATONCE"


# ── classical: failures ──
@case("Invalid input", "Caesar rejects non-numeric key", "error")
def _():
    raises(C.CipherError, C.caesar_encrypt, "abc", "x")


@case("Invalid input", "Vigenère rejects key with digits", "error")
def _():
    raises(C.CipherError, C.vigenere_encrypt, "abc", "k3y")


@case("Invalid input", "Rail Fence rejects 1 rail", "error")
def _():
    raises(C.CipherError, C.railfence_encrypt, "abc", 1)


@case("Invalid input", "Playfair rejects odd-length ciphertext", "error")
def _():
    raises(C.CipherError, C.playfair_decrypt, "ABC", "KEY")


# ── modern: success ──
@case("Modern", "AES-256 GCM / CBC / ECB round-trip")
def _():
    k = M.random_key_hex(256)
    for mode in M.AES_MODES:
        assert M.aes_decrypt(M.aes_encrypt(MSG, k, mode), k, mode) == MSG


@case("Modern", "AES with PBKDF2 passphrase round-trip")
def _():
    assert M.aes_decrypt(M.aes_encrypt(MSG, "correct horse", "GCM", "pbkdf2"), "correct horse", "GCM", "pbkdf2") == MSG


@case("Modern", "Educational AES-128 matches FIPS-197 vector and library")
def _():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes_edu.aes128_encrypt_block(pt, key).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    k2, b2 = os.urandom(16), os.urandom(16)
    enc = Cipher(algorithms.AES(k2), modes.ECB()).encryptor()
    assert aes_edu.aes128_encrypt_block(b2, k2) == enc.update(b2) + enc.finalize()


@case("Modern", "RSA-2048 OAEP encrypt/decrypt + PSS sign/verify")
def _():
    k = M.rsa_generate(2048)
    assert M.rsa_decrypt(M.rsa_encrypt("hi", k["public_pem"]), k["private_pem"]) == "hi"
    sig = M.rsa_sign(MSG, k["private_pem"])
    assert M.rsa_verify(MSG, sig, k["public_pem"])


@case("Modern", "Textbook RSA explainer works for every pair of its primes")
def _():
    from itertools import combinations
    from engine import rsa_edu
    for p, q in combinations(rsa_edu.SMALL_PRIMES, 2):
        r = rsa_edu.rsa_toy("Hi!", p, q)
        assert r["check"] == 1 and all(c["back"] == c["m"] for c in r["chars"]), (p, q)


@case("Modern", "SHA-256 known vector ('abc') + avalanche ≈ 50%")
def _():
    assert M.sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert 30 < M.avalanche("hello world")["percent"] < 70


@case("Modern", "HMAC-SHA256 RFC 4231 test case 2")
def _():
    assert M.hmac_sha256("what do ya want for nothing?", "Jefe") == \
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"


@case("Modern", "PBKDF2 deterministic with same salt")
def _():
    a = M.pbkdf2("pw", "00" * 16, 1000)
    assert a["derived_key"] == M.pbkdf2("pw", "00" * 16, 1000)["derived_key"]


# ── modern: failures ──
@case("Wrong key", "AES-GCM wrong key is rejected", "error")
def _():
    blob = M.aes_encrypt(MSG, M.random_key_hex(), "GCM")
    raises(M.IntegrityError, M.aes_decrypt, blob, M.random_key_hex(), "GCM")


@case("Wrong key", "AES-CBC wrong key → padding/decoding error", "error")
def _():
    blob = M.aes_encrypt(MSG, M.random_key_hex(), "CBC")
    try:
        out = M.aes_decrypt(blob, M.random_key_hex(), "CBC")
        assert out != MSG
    except M.CipherError:
        pass


@case("Invalid input", "AES rejects short / non-hex key", "error")
def _():
    raises(M.CipherError, M.aes_encrypt, MSG, "1234", "GCM")
    raises(M.CipherError, M.aes_encrypt, MSG, "zz" * 16, "GCM")


@case("Invalid input", "Decrypt rejects invalid Base64", "error")
def _():
    raises(M.CipherError, M.aes_decrypt, "!!not base64!!", M.random_key_hex(), "GCM")


@case("Wrong key", "RSA decrypt with another private key fails", "error")
def _():
    a, b = M.rsa_generate(2048), M.rsa_generate(2048)
    raises(M.IntegrityError, M.rsa_decrypt, M.rsa_encrypt("x", a["public_pem"]), b["private_pem"])


@case("Invalid input", "RSA-OAEP rejects message longer than 190 bytes", "error")
def _():
    k = M.rsa_generate(2048)
    raises(M.CipherError, M.rsa_encrypt, "A" * 300, k["public_pem"])


# ── tampering ──
@case("Tampering", "Flipping 1 ciphertext bit breaks AES-GCM tag", "error")
def _():
    k = M.random_key_hex()
    raw = bytearray(M.aes_encrypt_bytes(MSG.encode(), k, "GCM"))
    raw[20] ^= 1
    raises(M.IntegrityError, M.aes_decrypt_bytes, bytes(raw), k, "GCM")


@case("Tampering", "Modified message fails RSA-PSS signature", "error")
def _():
    k = M.rsa_generate(2048)
    sig = M.rsa_sign(MSG, k["private_pem"])
    assert not M.rsa_verify(MSG + ".", sig, k["public_pem"])


@case("Tampering", "Modified message fails HMAC verification", "error")
def _():
    tag = M.hmac_sha256(MSG, "key")
    assert not M.hmac_verify(MSG.replace("dawn", "dusk"), "key", tag)


@case("Tampering", "CBC bit-flipping silently changes plaintext (no integrity)")
def _():
    d = labs.cbc_bitflip_demo("0100")
    assert d["forged_plaintext"].startswith("PAY 9100") and "REJECTED" in d["gcm_result"]


# ── AI ──
@case("AI", "Cipher Detective accuracy ≥ 90% on held-out data")
def _():
    DETECTIVE.ensure()
    assert DETECTIVE.metrics["accuracy"] >= 90, DETECTIVE.metrics["accuracy"]


@case("AI", "Detective identifies Vigenère / AES / SHA-256 / Base64")
def _():
    assert DETECTIVE.predict(C.vigenere_encrypt(MSG * 2, "KINGDOM"))["prediction"] == "vigenere"
    assert DETECTIVE.predict(M.aes_encrypt(MSG, M.random_key_hex(), "GCM"))["prediction"] == "aes"
    assert DETECTIVE.predict(M.sha256_hex(MSG))["prediction"] == "sha256"
    assert DETECTIVE.predict(base64.b64encode(MSG.encode()).decode())["prediction"] == "base64"


def _final(gen):
    return [e for e in gen if e["type"] == "result"][-1]


@case("AI", "Auto-Cracker breaks Caesar, Vigenère, Rail Fence")
def _():
    assert _final(cracker.attack("caesar", C.caesar_encrypt(MSG, 11)))["key"] == 11
    long_text = " ".join(SENTENCES[10:16])
    assert _final(cracker.attack("vigenere", C.vigenere_encrypt(long_text, "CIPHER")))["key"] == "CIPHER"
    assert _final(cracker.attack("railfence", C.railfence_encrypt(MSG, 5)))["key"] == 5


@case("AI", "Auto-Cracker keyword attack breaks Playfair (key MONARCHY)")
def _():
    r = _final(cracker.attack("playfair", C.playfair_encrypt(MSG, "MONARCHY")))
    assert r["success"] and r["key"] == "MONARCHY"


@case("Invalid input", "Playfair analysis of an impossible ciphertext ends cleanly", "error")
def _():
    r = _final(cracker.attack("playfair", "AABBCCDD"))
    assert not r["success"]


@case("AI", "Detective identifies upper-case Vigenère (not Playfair)")
def _():
    text = "THE SECRET MESSAGE IS HIDDEN INSIDE THIS LONG ENGLISH SENTENCE AND THE BLUE TEAM MUST DEFEND IT FROM ATTACKERS"
    assert DETECTIVE.predict(C.vigenere_encrypt(text, "KINGDOM"))["prediction"] == "vigenere"


@case("AI", "Detective reads AES-CBC (128 bytes) and 1-block AES as AES, not RSA/Base64")
def _():
    arena_default = "THE SECRET MESSAGE IS HIDDEN INSIDE THIS LONG ENGLISH SENTENCE AND THE BLUE TEAM MUST DEFEND IT FROM ATTACKERS"
    k = M.random_key_hex()
    assert DETECTIVE.predict(M.aes_encrypt(arena_default, k, "CBC"))["prediction"] == "aes"
    assert DETECTIVE.predict(M.aes_encrypt("hi", k, "ECB"))["prediction"] == "aes"


@case("AI", "Vigenère with a word key on one short new sentence is recovered")
def _():
    text = "My brother bought a new bicycle and rides it to school every morning"
    assert _final(cracker.attack("vigenere", C.vigenere_encrypt(text, "KINGDOM")))["key"] == "KINGDOM"


@case("AI", "Vigenère key is reported at its shortest period")
def _():
    text = "Our neighbours are planning a big party for their daughter's wedding"
    assert _final(cracker.attack("vigenere", C.vigenere_encrypt(text, "SECRET")))["key"] == "SECRET"


@case("AI", "Short ciphertext: a cracked result is flagged low-confidence, never a hard success")
def _():
    r = _final(cracker.attack("vigenere", C.vigenere_encrypt("Attack at dawn", "KEY")))
    assert r.get("confidence") in ("low", "none"), r
    r = _final(cracker.attack("caesar", C.caesar_encrypt("Hi there", 4)))
    assert r["confidence"] == "low" and "Low confidence" in r["note"]


@case("AI", "Full-sentence ciphertext is reported with high confidence")
def _():
    assert _final(cracker.attack("caesar", C.caesar_encrypt(MSG, 11)))["confidence"] == "high"


@case("AI", "AES-GCM resists the Red Team")
def _():
    r = _final(cracker.attack("aes", M.aes_encrypt(MSG, M.random_key_hex(), "GCM"), {"bits": 256, "mode": "GCM"}))
    assert not r["success"]


@case("AI", "Sensitive scanner finds valid card (Luhn) and ignores invalid one")
def _():
    s = scanner.scan("card 4111 1111 1111 1111 and 4111 1111 1111 1112")
    cards = [e for e in s["entities"] if e["type"] == "Credit card"]
    assert len(cards) == 1 and s["classification"] == "confidential"


@case("AI", "Password analyser: common vs passphrase")
def _():
    assert passwords.analyse("P@ssw0rd123")["score"] <= 1
    assert passwords.analyse("violet-Tundra-89-maple-Orbit")["score"] >= 3


@case("AI", "ECB detector finds repeated blocks, GCM shows none")
def _():
    from ai.ecb import detect_ecb
    k = M.random_key_hex()
    data = b"YELLOW SUBMARINE" * 8
    assert detect_ecb(M.aes_encrypt_bytes(data, k, "ECB"))["ecb_suspected"]
    assert not detect_ecb(M.aes_encrypt_bytes(data, k, "GCM"))["ecb_suspected"]


def run_all() -> dict:
    results = []
    t_all = time.perf_counter()
    for t in TESTS:
        t0 = time.perf_counter()
        try:
            t["fn"]()
            ok, err = True, ""
        except Exception as e:  # noqa: BLE001 — report every failure
            ok, err = False, f"{type(e).__name__}: {e}"
            traceback.print_exc()
        results.append({"group": t["group"], "name": t["name"], "expect": t["expect"], "passed": ok,
                        "error": err, "ms": round((time.perf_counter() - t0) * 1000, 1)})
    passed = sum(r["passed"] for r in results)
    return {"results": results, "passed": passed, "total": len(results),
            "seconds": round(time.perf_counter() - t_all, 2)}
