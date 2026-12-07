"""Crypto Advisor — scores every algorithm against the user's requirements and
produces the security report (score, grade, recommendation, findings).

Each algorithm has a security profile; the advisor computes a weighted fit
score for the requirements and combines it with the evidence collected during
the session (arena battles, ECB scans, password checks, tamper tests).
"""
from __future__ import annotations

import time

PROFILES = {
    "caesar":   {"name": "Caesar", "conf": 0, "integ": 0, "auth": 0, "keyspace_bits": 4.6, "speed": 5, "status": "broken"},
    "vigenere": {"name": "Vigenère", "conf": 1, "integ": 0, "auth": 0, "keyspace_bits": 20, "speed": 5, "status": "broken"},
    "playfair": {"name": "Playfair", "conf": 1, "integ": 0, "auth": 0, "keyspace_bits": 84, "speed": 5, "status": "broken"},
    "railfence": {"name": "Rail Fence", "conf": 0, "integ": 0, "auth": 0, "keyspace_bits": 4, "speed": 5, "status": "broken"},
    "aes-ecb":  {"name": "AES-256-ECB", "conf": 3, "integ": 0, "auth": 0, "keyspace_bits": 256, "speed": 5, "status": "weak mode"},
    "aes-cbc":  {"name": "AES-256-CBC", "conf": 4, "integ": 0, "auth": 0, "keyspace_bits": 256, "speed": 5, "status": "ok without MAC risk"},
    "aes-gcm":  {"name": "AES-256-GCM", "conf": 5, "integ": 5, "auth": 3, "keyspace_bits": 256, "speed": 5, "status": "recommended"},
    "rsa":      {"name": "RSA-2048 OAEP + PSS", "conf": 4, "integ": 5, "auth": 5, "keyspace_bits": 112, "speed": 1, "status": "recommended for keys/signatures"},
    "sha256":   {"name": "SHA-256", "conf": 0, "integ": 3, "auth": 0, "keyspace_bits": 128, "speed": 5, "status": "integrity only"},
    "hmac":     {"name": "HMAC-SHA256", "conf": 0, "integ": 5, "auth": 4, "keyspace_bits": 256, "speed": 5, "status": "recommended for MACs"},
    "pbkdf2":   {"name": "PBKDF2-SHA256", "conf": 0, "integ": 2, "auth": 0, "keyspace_bits": 0, "speed": 2, "status": "for password storage"},
}

SCENARIOS = {
    "message": "Send a private message",
    "file": "Encrypt a large file",
    "password": "Store user passwords",
    "signature": "Prove who wrote a document",
    "integrity": "Detect file tampering",
    "keyexchange": "Share a key with someone new",
}


def recommend(req: dict) -> dict:
    scenario = req.get("scenario", "message")
    need_c = bool(req.get("confidentiality", True))
    need_i = bool(req.get("integrity", True))
    need_a = bool(req.get("authenticity", False))
    shared_key = bool(req.get("shared_key", True))
    large = bool(req.get("large_data", False))

    scores = []
    for key, p in PROFILES.items():
        s = 0.0
        s += (p["conf"] * 4 if need_c else 0) + (p["integ"] * 3 if need_i else 0) + (p["auth"] * 3 if need_a else 0)
        s += p["speed"] * (3 if large else 1)
        s += min(p["keyspace_bits"], 128) / 128 * 10
        if p["status"] == "broken":
            s *= 0.15
        if scenario == "password":
            s = 60 if key == "pbkdf2" else s * 0.2
        if scenario == "signature" and key != "rsa":
            s *= 0.4
        if (scenario == "keyexchange" or not shared_key) and key == "rsa":
            s += 25
        if scenario == "integrity" and key in ("hmac", "aes-gcm"):
            s += 15
        if not need_c and p["conf"] and not p["integ"]:
            s *= 0.5
        scores.append({"id": key, "name": p["name"], "score": round(s, 1), "status": p["status"]})
    scores.sort(key=lambda x: -x["score"])
    top = scores[0]["id"]
    why = {
        "aes-gcm": "AES-GCM gives confidentiality AND integrity in one pass, is hardware-accelerated and any "
                   "tampering makes decryption fail.",
        "rsa": "RSA lets you encrypt for someone without a pre-shared secret and sign so others can verify you. "
               "In practice: RSA protects an AES key (hybrid encryption).",
        "pbkdf2": "Passwords must be hashed with a slow, salted KDF (PBKDF2 / bcrypt / Argon2), never encrypted "
                  "or hashed with plain SHA-256.",
        "hmac": "HMAC-SHA256 detects any modification and proves the sender holds the shared key.",
        "sha256": "SHA-256 gives a fingerprint to compare, but anyone can recompute it — use HMAC for authenticity.",
    }.get(top, "Highest weighted score for your requirements.")
    combo = []
    if scenario in ("message", "file") and not shared_key:
        combo = ["RSA-OAEP to wrap a random AES-256 key", "AES-256-GCM for the data", "RSA-PSS signature"]
    elif scenario == "password":
        combo = ["PBKDF2-SHA256 ≥ 600,000 iterations", "16-byte random salt per user", "constant-time compare"]
    return {"scenario": SCENARIOS.get(scenario, scenario), "ranking": scores, "best": scores[0], "why": why, "combo": combo}


def build_report(events: list[dict]) -> dict:
    """Aggregate session evidence into a security score (0–100)."""
    score, findings = 100, []
    used = {}
    for e in events:
        k = e.get("kind")
        if k == "battle":
            algo = e.get("algorithm", "?")
            used[algo] = used.get(algo, 0) + 1
            if e.get("cracked"):
                score -= 12
                findings.append({"level": "critical", "text": f"{algo} was broken by the Red Team in {e.get('seconds', 0)} s"})
            else:
                findings.append({"level": "good", "text": f"{algo} withstood the Red Team attack"})
        elif k == "ecb":
            score -= 8
            findings.append({"level": "high", "text": "ECB mode leaked image structure — switch to GCM"})
        elif k == "password" and e.get("score", 4) < 2:
            score -= 10
            findings.append({"level": "high", "text": f"Weak password detected ({e.get('bits')} bits effective entropy)"})
        elif k == "password":
            findings.append({"level": "good", "text": f"Strong password ({e.get('bits')} bits)"})
        elif k == "scan" and e.get("classification") == "confidential":
            findings.append({"level": "medium", "text": f"Confidential data found ({e.get('entities', 0)} entities) — must be encrypted"})
        elif k == "tamper":
            if e.get("detected"):
                findings.append({"level": "good", "text": f"Tampering detected by {e.get('algorithm')}"})
            else:
                score -= 10
                findings.append({"level": "critical", "text": f"Tampering NOT detected with {e.get('algorithm')} (no authentication)"})
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    if not events:
        findings.append({"level": "medium", "text": "No activity yet — run some battles in the Arena first"})
    return {"score": score, "grade": grade, "findings": findings, "algorithms_used": used,
            "recommendation": recommend({"scenario": "message"})["best"],
            "generated": time.strftime("%Y-%m-%d %H:%M"), "events": len(events)}
