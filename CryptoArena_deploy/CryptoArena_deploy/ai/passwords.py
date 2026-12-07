"""Password Strength Analyser + Key-Derivation Cost Lab (defensive).

The analyser looks for human patterns (known-weak passwords, dictionary words,
leetspeak, keyboard runs, years, repeats) to estimate the *effective* entropy
of a password — not the naive charset^length figure.

The KDF lab measures, on this machine, how long ONE SHA-256 and ONE PBKDF2
computation take, and shows mathematically how a slow, salted KDF multiplies
the work needed to recover a password from a stolen database.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import time

from .corpus import COMMON_PASSWORDS, COMMON_WORDS, KEYWORDS

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz"]
UNLEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})
WEAK = set(COMMON_PASSWORDS)
WORDS = sorted({w for w in COMMON_WORDS + KEYWORDS + COMMON_PASSWORDS if len(w) >= 4 and w.isalpha()},
               key=len, reverse=True)

# Reference throughput of a single modern GPU for unsalted SHA-256 (order of magnitude)
GPU_SHA256_PER_SEC = 1e10


def _charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"\d", pw):
        size += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        size += 33
    return max(size, 1)


def _keyboard_runs(pw: str) -> list[str]:
    low, runs = pw.lower(), []
    for row in KEYBOARD_ROWS:
        for n in range(len(row), 3, -1):
            for i in range(len(row) - n + 1):
                seq = row[i:i + n]
                if seq in low or seq[::-1] in low:
                    runs.append(seq)
        if runs:
            break
    return runs[:1]


def analyse(pw: str) -> dict:
    if not pw:
        raise ValueError("Type a password to analyse.")
    findings, penalty_bits = [], 0.0
    naive = len(pw) * math.log2(_charset_size(pw))
    base = pw.lower().translate(UNLEET)
    stripped = re.sub(r"[\d!@#$%^&*]+$", "", base)

    if pw.lower() in WEAK or base in WEAK or stripped in WEAK:
        findings.append({"level": "critical", "text": "Appears in lists of the most common leaked passwords"})
        effective = min(naive, 10.0)
    else:
        effective = naive
        for w in WORDS:
            if w in base:
                findings.append({"level": "high", "text": f"Contains the dictionary word “{w}”"
                                 + (" (leetspeak substitutions don't help)" if w not in pw.lower() else "")})
                penalty_bits += len(w) * math.log2(_charset_size(pw)) - math.log2(20000)
                break
        for run in _keyboard_runs(pw):
            findings.append({"level": "high", "text": f"Keyboard / alphabet sequence “{run}”"})
            penalty_bits += len(run) * math.log2(_charset_size(pw)) - 5
        if re.search(r"(19|20)\d\d", pw):
            findings.append({"level": "medium", "text": "Contains a year — easy to guess (birthdays, events)"})
            penalty_bits += 4 * math.log2(_charset_size(pw)) - 7
        rep = re.search(r"(.)\1{2,}", pw)
        if rep:
            findings.append({"level": "medium", "text": f"Repeated character “{rep.group(0)}”"})
            penalty_bits += (len(rep.group(0)) - 1) * math.log2(_charset_size(pw))
        if re.fullmatch(r"[A-Z][a-z]+\d+[!@#$]?", pw):
            findings.append({"level": "medium", "text": "Predictable shape: Capital + word + digits (+ symbol)"})
            penalty_bits += 6
        effective = max(naive - penalty_bits, min(naive, 12.0))
    if len(pw) < 8:
        findings.append({"level": "high", "text": f"Too short ({len(pw)} characters) — use at least 12"})
    if _charset_size(pw) <= 26:
        findings.append({"level": "medium", "text": "Uses a single character class"})
    if not findings:
        findings.append({"level": "good", "text": "No common patterns detected"})

    effective = round(effective, 1)
    score = 0 if effective < 28 else 1 if effective < 36 else 2 if effective < 60 else 3 if effective < 80 else 4
    return {
        "length": len(pw), "charset": _charset_size(pw),
        "naive_bits": round(naive, 1), "effective_bits": effective,
        "score": score, "verdict": ["Very weak", "Weak", "Fair", "Strong", "Very strong"][score],
        "findings": findings,
        "suggestion": "Use a passphrase of 4+ random words (e.g. ‘correct-horse-battery-staple’) "
                      "or a password manager, and never reuse it.",
    }


def _measure(fn, min_time: float = 0.25) -> float:
    """Seconds per call, averaged over at least `min_time`."""
    n, t0 = 0, time.perf_counter()
    while True:
        fn()
        n += 1
        el = time.perf_counter() - t0
        if el >= min_time:
            return el / n


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    for unit, s in (("centuries", 3.156e9), ("years", 3.156e7), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= s:
            v = seconds / s
            if unit == "centuries" and v > 1e6:
                return f"{v:.1e} centuries"
            return f"{v:,.0f} {unit}" if v >= 10 else f"{v:.1f} {unit}"
    return f"{seconds:.0f} seconds"


def kdf_lab(pw: str, iterations_list=(1_000, 10_000, 100_000, 200_000, 600_000)) -> dict:
    """Measure real KDF costs here and project the attacker's work for this password."""
    a = analyse(pw)
    salt = os.urandom(16)
    data = pw.encode()
    sha_t = _measure(lambda: hashlib.sha256(data).digest())
    rows = [{"scheme": "SHA-256 (unsalted, 1 round)", "iterations": 1, "ms": sha_t * 1000, "slowdown": 1.0}]
    for it in iterations_list:
        t = _measure(lambda: hashlib.pbkdf2_hmac("sha256", data, salt, it, 32), 0.15)
        rows.append({"scheme": f"PBKDF2-SHA256", "iterations": it, "ms": t * 1000, "slowdown": t / sha_t})
    # expected guesses = half the effective search space
    guesses = 2 ** max(a["effective_bits"] - 1, 0)
    for r in rows:
        rate = GPU_SHA256_PER_SEC / max(r["iterations"], 1)  # cost scales with the iteration count
        r["attacker_rate"] = rate
        r["crack_seconds"] = guesses / rate
        r["crack_time"] = human_time(guesses / rate)
        r["ms"] = round(r["ms"], 4)
        r["slowdown"] = round(r["slowdown"], 1)
    return {"analysis": a, "rows": rows, "guesses": guesses, "salt": salt.hex(),
            "assumption": "Attacker with one GPU computing ~10 billion SHA-256 per second; "
                          "PBKDF2 cost grows linearly with iterations. Salt prevents precomputed tables "
                          "and forces separate work per user."}
