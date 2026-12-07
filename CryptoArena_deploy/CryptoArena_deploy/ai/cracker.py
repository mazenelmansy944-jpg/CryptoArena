"""Red-Team Auto-Cracker for classical ciphers.

Each attack is a generator of events that the server streams to the browser
(Server-Sent Events) so the GUI can animate the cryptanalysis live:
    phase      – a new stage of the attack
    candidate  – one key tried, its decryption preview and English fitness
    ioc        – Vigenère key-length analysis bars
    freq       – letter frequency chart (cipher vs English)
    result     – final outcome
For modern algorithms the attacker explains *why* no shortcut exists and
quantifies the brute-force cost instead.
"""
from __future__ import annotations

import base64
import math
import time
from collections import Counter

from engine import classical as C

from .corpus import COMMON_WORDS, KEYWORDS
from .language import (ENGLISH_FREQ, chi_squared, english_fitness, index_of_coincidence, letter_counts,
                       letters_only, model)

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _freq_event(text: str, title: str) -> dict:
    counts = letter_counts(text)
    n = max(sum(counts.values()), 1)
    return {"type": "freq", "title": title,
            "cipher": [round(counts[c] / n * 100, 2) for c in ALPHA],
            "english": [ENGLISH_FREQ[c] for c in ALPHA]}


def _result(ok, algo, key, plaintext, attempts, t0, note=""):
    return {"type": "result", "success": ok, "algorithm": algo, "key": key, "plaintext": plaintext,
            "attempts": attempts, "seconds": round(time.perf_counter() - t0, 3),
            "fitness": english_fitness(plaintext) if plaintext else 0, "note": note}


# ─────────────────────────── Caesar ───────────────────────────

def crack_caesar(ct: str):
    t0 = time.perf_counter()
    yield {"type": "phase", "text": "Brute force: Caesar has only 25 possible keys"}
    yield _freq_event(ct, "Ciphertext letter frequency")
    best = None
    for k in range(1, 26):
        pt = C.caesar_decrypt(ct, k)
        fit = english_fitness(pt)
        chi = chi_squared(pt)
        yield {"type": "candidate", "key": k, "preview": pt[:90], "score": fit, "chi": round(chi, 1)}
        if best is None or fit > best[1]:
            best = (k, fit, pt)
    k, fit, pt = best
    yield {"type": "phase", "text": f"Best χ²/n-gram fit at shift {k}"}
    yield _freq_event(pt, "Recovered plaintext frequency")
    yield _result(fit > 35, "Caesar", k, pt, 25, t0)


# ────────────────────────── Vigenère ──────────────────────────

def _columns(s: str, m: int) -> list[str]:
    return [s[i::m] for i in range(m)]


def _best_shift(col: str) -> tuple[int, float]:
    return min(((k, chi_squared(C.caesar_decrypt(col, k))) for k in range(26)), key=lambda x: x[1])


def crack_vigenere(ct: str):
    t0 = time.perf_counter()
    s = letters_only(ct)
    if len(s) < 40:
        yield {"type": "phase", "text": "Warning: very short ciphertext — statistics may be unreliable"}
    yield {"type": "phase", "text": "Step 1 — Friedman test: find key length with the Index of Coincidence"}
    yield {"type": "log", "text": f"Overall IoC = {index_of_coincidence(s):.4f} (English 0.0667, random 0.0385)"}
    max_len = max(2, min(20, len(s) // 4))
    iocs = []
    for m in range(1, max_len + 1):
        avg = sum(index_of_coincidence(c) for c in _columns(s, m)) / m
        iocs.append(round(avg, 4))
        yield {"type": "ioc", "lengths": list(range(1, m + 1)), "values": iocs[:]}
    ranked = sorted(range(1, len(iocs) + 1), key=lambda m: -iocs[m - 1])
    lengths = sorted(ranked[:5])
    yield {"type": "phase", "text": f"Candidate key lengths: {', '.join(map(str, lengths))}"}

    best, attempts = None, 0
    for m in lengths:
        yield {"type": "phase", "text": f"Step 2 — key length {m}: solve {m} independent Caesar ciphers with χ²"}
        shifts = []
        for i, col in enumerate(_columns(s, m)):
            k, chi = _best_shift(col)
            attempts += 26
            shifts.append(k)
            partial = "".join(ALPHA[x] for x in shifts)
            yield {"type": "candidate", "key": partial + "·" * (m - len(shifts)),
                   "preview": f"column {i + 1}: shift {ALPHA[k]} (χ² = {chi:.1f})",
                   "score": round((i + 1) / m * 100, 1), "partial": True}
        # Step 3: hill-climb each key letter with the full English score (n-grams, χ² and — because
        # Vigenère keeps the spaces — how many real words appear)
        cur = english_fitness(C.vigenere_decrypt(ct, "".join(ALPHA[x] for x in shifts)))
        for _ in range(3):
            improved = False
            for i in range(m):
                for k in range(26):
                    if k == shifts[i]:
                        continue
                    trial = shifts[:]
                    trial[i] = k
                    sc = english_fitness(C.vigenere_decrypt(ct, "".join(ALPHA[x] for x in trial)))
                    attempts += 1
                    if sc > cur:
                        cur, shifts, improved = sc, trial, True
            if not improved:
                break
        key = "".join(ALPHA[x] for x in shifts)
        pt = C.vigenere_decrypt(ct, key)
        fit = english_fitness(pt)
        yield {"type": "candidate", "key": key, "preview": pt[:90], "score": fit}
        if best is None or fit > best[1] + 2:
            best = (key, fit, pt)
    # Step 4: people choose memorable words as keys — test a keyword dictionary as well
    yield {"type": "phase", "text": "Step 4 — keyword attack: humans pick memorable words as keys"}
    words = sorted({w.upper() for w in KEYWORDS + COMMON_WORDS if len(w) >= 3 and w.isalpha()})
    dict_best, step = None, max(1, len(words) // 40)
    for i, w in enumerate(words):
        pt = C.vigenere_decrypt(ct, w)
        fit = english_fitness(pt)
        attempts += 1
        if dict_best is None or fit > dict_best[1]:
            dict_best = (w, fit, pt)
        if i % step == 0:
            yield {"type": "candidate", "key": w, "preview": pt[:90], "score": fit}
    if dict_best[1] > best[1] + 2:
        best = dict_best
        yield {"type": "candidate", "key": dict_best[0], "preview": dict_best[2][:90], "score": dict_best[1], "best": True}
    key, fit, pt = best
    # Prefer the shortest period: a long key that is (almost) a repetition of a shorter one, e.g.
    # SECRETSEPRET, over-fits the text — fold it onto its period and keep it if it reads as well.
    for p in range(1, len(key)):
        if len(key) % p:
            continue
        blocks = [key[i:i + p] for i in range(0, len(key), p)]
        short = list(blocks[0])
        for i in range(p):
            options = {b[i] for b in blocks}
            if len(options) > 1:
                short[i] = max(options, key=lambda c: english_fitness(
                    C.vigenere_decrypt(ct, "".join(short[:i]) + c + "".join(short[i + 1:]))))
        cand = "".join(short)
        cand_pt = C.vigenere_decrypt(ct, cand)
        cand_fit = english_fitness(cand_pt)
        agreement = sum(a == b for a, b in zip(key, cand * (len(key) // p))) / len(key)
        if cand == key[:p] * (len(key) // p) or cand_fit >= fit - 4 or (agreement >= 0.6 and cand_fit >= fit - 10):
            key, fit, pt = cand, cand_fit, cand_pt
            break
    yield _freq_event(pt, "Recovered plaintext frequency")
    yield _result(fit > 35, "Vigenère", key, pt, attempts, t0)


# ────────────────────────── Rail Fence ──────────────────────────

def crack_railfence(ct: str):
    t0 = time.perf_counter()
    yield {"type": "phase", "text": "Transposition detected: letters are English, only their order changed"}
    yield _freq_event(ct, "Frequencies already match English (IoC preserved)")
    best = None
    top = min(len(ct) - 1, 25)
    for r in range(2, top + 1):
        pt = C.railfence_decrypt(ct, r)
        fit = english_fitness(pt)
        yield {"type": "candidate", "key": r, "preview": pt[:90], "score": fit}
        if best is None or fit > best[1]:
            best = (r, fit, pt)
    r, fit, pt = best
    yield _result(fit > 35, "Rail Fence", r, pt, top - 1, t0)


# ────────────────────────── Playfair ──────────────────────────

def crack_playfair(ct: str):
    t0 = time.perf_counter()
    letters = letters_only(ct)
    if len(letters) % 2 or not letters:
        yield _result(False, "Playfair", None, "", 0, t0, "Ciphertext must have an even number of letters.")
        return
    yield {"type": "phase", "text": "Playfair key space ≈ 25! ≈ 1.5×10²⁵ — exhaustive search impossible"}
    yield {"type": "phase", "text": "Keyword attack: humans build the square from a memorable word"}
    words = list(dict.fromkeys([w.upper() for w in KEYWORDS + COMMON_WORDS if len(w) >= 3]))
    best, step = None, max(1, len(words) // 60)
    for i, w in enumerate(words):
        try:
            pt = C.playfair_decrypt(letters, w)
        except C.CipherError:
            continue
        fit = english_fitness(pt)
        if best is None or fit > best[1]:
            best = (w, fit, pt)
            yield {"type": "candidate", "key": w, "preview": pt[:90], "score": fit, "best": True}
        elif i % step == 0:
            yield {"type": "candidate", "key": w, "preview": pt[:90], "score": fit}
    if best is None:
        yield _result(False, "Playfair", None, "", 0, t0, "No valid Playfair keyword candidates for this ciphertext.")
        return
    w, fit, pt = best
    ok = fit > 45
    note = "" if ok else "Key is not a common keyword — a random 5×5 square resists this attack."
    yield _result(ok, "Playfair", w if ok else None, pt if ok else "", len(words), t0, note)


# ─────────────────────── modern / other ───────────────────────

def _years(seconds: float) -> str:
    y = seconds / 3.156e7
    exp = math.floor(math.log10(y)) if y > 0 else 0
    return f"≈ 10^{exp} years"


def explain_modern(kind: str, ct: str, info: dict | None = None):
    t0 = time.perf_counter()
    info = info or {}
    if kind == "base64":
        yield {"type": "phase", "text": "Base64 is an encoding, not encryption — no key is needed"}
        try:
            pt = base64.b64decode("".join(ct.split())).decode()
        except Exception:
            pt = ""
        yield _result(bool(pt), "Base64", "(none)", pt, 1, t0, "Decoded instantly.")
        return
    if kind == "plaintext":
        yield _result(True, "Plain text", "(none)", ct, 0, t0, "The message was never encrypted.")
        return
    if kind == "aes":
        bits = info.get("bits", 256)
        yield {"type": "phase", "text": f"AES: no statistical structure survives — entropy ≈ 8 bits/byte"}
        yield {"type": "log", "text": f"Remaining attack: exhaustive key search over 2^{bits} keys"}
        if info.get("mode") == "ECB" and info.get("repeated_blocks"):
            yield {"type": "log", "text": f"⚠ ECB leak: {info['repeated_blocks']} repeated ciphertext block(s) → "
                                          "identical plaintext blocks are visible"}
        rate = 1e12
        yield {"type": "phase", "text": f"Even at 10¹² keys/s (large cluster): {_years(2 ** (bits - 1) / rate)}"}
        note = "Unbreakable by brute force. The key is only at risk if it is weak, reused, or leaked."
        if info.get("key_mode") == "sha256":
            note = ("Cipher is strong, but the key came from SHA-256(passphrase) with no salt. "
                    "Use PBKDF2/Argon2 with a random salt so guessing the passphrase is expensive.")
        yield _result(False, "AES-" + str(info.get("mode", "")), None, "", 0, t0, note)
        return
    if kind == "rsa":
        bits = info.get("bits", 2048)
        yield {"type": "phase", "text": f"RSA-{bits}: attacker must factor n (≈{int(bits * 0.30103)} digits)"}
        yield {"type": "log", "text": "Best known algorithm: General Number Field Sieve (sub-exponential)"}
        yield {"type": "log", "text": "Largest RSA modulus publicly factored: 829 bits (RSA-250, ~2700 core-years)"}
        yield {"type": "log", "text": "OAEP padding randomises every encryption — same message, different ciphertext"}
        yield _result(False, "RSA-OAEP", None, "", 0, t0, "Infeasible with classical computers at this key size.")
        return
    if kind == "sha256":
        yield {"type": "phase", "text": "SHA-256 is a one-way function — there is nothing to decrypt"}
        yield {"type": "log", "text": "Finding a pre-image generically costs 2^256 evaluations"}
        yield {"type": "log", "text": "Only low-entropy inputs (short passwords) are guessable — hence salts & slow KDFs"}
        yield _result(False, "SHA-256", None, "", 0, t0, "Hashes provide integrity, not reversible encryption.")
        return
    yield _result(False, kind, None, "", 0, t0, "No attack available.")


ATTACKS = {"caesar": crack_caesar, "vigenere": crack_vigenere, "railfence": crack_railfence,
           "playfair": crack_playfair}


MIN_LETTERS = 25  # statistical attacks need roughly a full sentence to be trustworthy


def attack(kind: str, ct: str, info: dict | None = None):
    """Run the attack for `kind`.

    Classical attacks are heuristic: on a very short ciphertext a wrong key can still produce
    text that "looks" English. So every classical result carries a `confidence` field and the
    UI never reports a hard success unless the ciphertext was long enough to trust.
    """
    if kind not in ATTACKS:
        yield from explain_modern(kind, ct, info)
        return
    n = len(letters_only(ct))
    for ev in ATTACKS[kind](ct):
        if ev["type"] == "result":
            if not ev["success"]:
                ev["confidence"] = "none"
            elif n < MIN_LETTERS:
                ev["confidence"] = "low"
                warn = (f"Low confidence: only {n} letters were available (need {MIN_LETTERS}+). "
                        "The recovered text may be a false match — verify it against the original.")
                ev["note"] = (ev["note"] + " " + warn).strip()
            else:
                ev["confidence"] = "high"
        yield ev
