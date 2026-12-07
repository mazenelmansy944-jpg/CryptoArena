"""Cipher Detective — a machine-learning classifier that identifies the
algorithm that produced a ciphertext, from the ciphertext alone.

Pipeline
  1. Synthetic dataset: corpus sentences encrypted with random keys by every
     algorithm in the engine (+ plain text and Base64 as "not encryption").
  2. 24 hand-engineered cryptanalytic features (IoC, entropy, χ², n-gram
     score, best Caesar-shift score, doubled digraphs, Base64 structure, ...).
  3. Random-Forest classifier, evaluated with a held-out test split.
"""
from __future__ import annotations

import base64
import binascii
import math
import os
import random
import re
import string
import threading
import time
from collections import Counter

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split

from engine import classical as C
from engine import modern as M

from .corpus import COMMON_WORDS, KEYWORDS, SENTENCES
from .language import chi_squared, index_of_coincidence, letters_only, model, word_ratio

CLASSES = ["plaintext", "caesar", "vigenere", "playfair", "railfence",
           "aes", "rsa", "sha256", "base64"]

LABELS = {
    "plaintext": "Plain English (not encrypted)", "caesar": "Caesar Cipher", "vigenere": "Vigenère Cipher",
    "playfair": "Playfair Cipher", "railfence": "Rail Fence Cipher", "aes": "AES (block cipher)",
    "rsa": "RSA-OAEP", "sha256": "SHA-256 / HMAC digest", "base64": "Base64 encoding (not encryption!)",
}

FEATURE_NAMES = [
    "length(log)", "alpha_ratio", "upper_ratio", "lower_ratio", "digit_ratio", "space_ratio",
    "punct_ratio", "distinct_chars", "shannon_entropy", "ioc", "chi_squared(log)", "trigram_score",
    "word_ratio", "is_hex", "is_base64_shape", "b64_len_mod16", "b64_len_is_rsa", "b64_entropy",
    "b64_printable", "has_J", "doubled_digraph", "even_letters", "best_shift_score", "best_shift_gain",
    "word_len_spread",
]


def _shift_scores(letters: str) -> tuple[float, float]:
    """Best trigram score over all 26 Caesar shifts, and its gain over the unshifted text."""
    if len(letters) < 3:
        return -6.0, 0.0
    m = model()
    base = m.score(letters)
    best = max(m.score("".join(chr((ord(c) - 65 - k) % 26 + 65) for c in letters)) for k in range(26))
    return best, best - base

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _entropy(data) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def features(text: str) -> list[float]:
    t = text.strip()
    n = max(len(t), 1)
    letters = letters_only(t)
    nl = max(len(letters), 1)
    compact = "".join(t.split())
    is_hex = bool(_HEX_RE.match(compact)) and len(compact) % 2 == 0
    b64_ok, dec = False, b""
    # Base64 may be wrapped over lines but never contains spaces (avoids "valid Base64" on spaced classical text)
    if " " not in t and _B64_RE.match(compact) and len(compact) % 4 == 0 and len(compact) >= 8:
        try:
            dec = base64.b64decode(compact, validate=True)
            b64_ok = True
        except (binascii.Error, ValueError):
            pass
    printable = sum(32 <= b < 127 for b in dec) / len(dec) if dec else 0.0
    pairs = [letters[i:i + 2] for i in range(0, len(letters) - 1, 2)]
    best_shift, shift_gain = _shift_scores(letters[:300])
    doubled = sum(p[0] == p[1] for p in pairs) / max(len(pairs), 1)
    # Spread of word lengths: natural word boundaries (Caesar, Vigenère) vary, while Playfair output is
    # unspaced or grouped in equal blocks of 2 or 5 letters.
    lens = [len(w) for w in t.split()]
    spread = (sum((x - sum(lens) / len(lens)) ** 2 for x in lens) / len(lens)) ** 0.5 if len(lens) > 1 else 0.0
    return [
        math.log(n + 1),
        sum(c.isalpha() for c in t) / n,
        sum(c.isupper() for c in t) / n,
        sum(c.islower() for c in t) / n,
        sum(c.isdigit() for c in t) / n,
        t.count(" ") / n,
        sum(c in string.punctuation for c in t) / n,
        len(set(t)),
        _entropy(t),
        index_of_coincidence(t),
        math.log10(chi_squared(t) + 1) if letters else 6,
        model().score(t) if len(letters) >= 3 else -6,
        word_ratio(t),
        float(is_hex),
        float(b64_ok),
        (len(dec) % 16) / 16 if b64_ok else -1,
        # RSA-2048/3072/4096 output sizes (RSA-1024 is deprecated and its 128 bytes collide with common AES-CBC output)
        float(b64_ok and len(dec) in (256, 384, 512)),
        _entropy(dec) / 8 if dec else 0.0,
        printable,
        float("J" in letters),
        doubled,
        float(len(letters) % 2 == 0),
        best_shift,
        shift_gain,
        min(spread, 10.0),
    ]


# ─────────────────────────── dataset ───────────────────────────

def _random_plain(rng: random.Random) -> str:
    k = rng.choice([1, 1, 2, 2, 3, 4])
    s = " ".join(rng.choice(SENTENCES) for _ in range(k))
    r = rng.random()
    if r < 0.25:
        s = " ".join(rng.choice(COMMON_WORDS) for _ in range(rng.randint(6, 40)))
    elif r < 0.5:  # short messages make the model robust on brief ciphertexts
        s = s[:rng.randint(18, 60)].strip()
    r = rng.random()
    if r < 0.3:  # many users type messages in capitals
        s = s.upper()
    elif r < 0.5:
        s = s.lower()
    return s


_RSA_PUB = None


def _rsa_pub():
    global _RSA_PUB
    if _RSA_PUB is None:
        _RSA_PUB = [M.rsa_generate(2048)["public_pem"], M.rsa_generate(3072)["public_pem"]]
    return _RSA_PUB


def _sample(label: str, rng: random.Random) -> str:
    p = _random_plain(rng)
    if label == "plaintext":
        return p
    if label == "caesar":
        return C.caesar_encrypt(p, rng.randint(1, 25))
    if label == "vigenere":
        key = rng.choice(KEYWORDS) if rng.random() < 0.6 else "".join(rng.choice(string.ascii_uppercase) for _ in range(rng.randint(3, 12)))
        return C.vigenere_encrypt(p, key)
    if label == "playfair":
        out = C.playfair_encrypt(p, rng.choice(KEYWORDS))
        if rng.random() < 0.5:
            out = " ".join(out[i:i + 2] for i in range(0, len(out), 2))
        elif rng.random() < 0.3:
            out = " ".join(out[i:i + 5] for i in range(0, len(out), 5))
        return out
    if label == "railfence":
        return C.railfence_encrypt(p, rng.randint(2, 8))
    if label == "aes":
        mode = rng.choice(M.AES_MODES)
        km = rng.choice(["hex", "hex", "sha256"])
        key = M.random_key_hex(rng.choice([128, 256])) if km == "hex" else rng.choice(KEYWORDS)
        if rng.random() < 0.2:  # very short messages → a single 16-byte block
            p = p[:rng.randint(1, 15)]
        return M.aes_encrypt(p, key, mode, km)
    if label == "rsa":
        return M.rsa_encrypt(p[:60], rng.choice(_rsa_pub()))
    if label == "sha256":
        h = M.sha256_hex(p) if rng.random() < 0.5 else M.hmac_sha256(p, rng.choice(KEYWORDS))
        return h.upper() if rng.random() < 0.1 else h
    if label == "base64":
        if rng.random() < 0.2:
            p = p[:rng.randint(4, 20)]
        return base64.b64encode(p.encode()).decode()
    raise ValueError(label)


class CipherDetective:
    def __init__(self):
        self.clf: RandomForestClassifier | None = None
        self.metrics: dict = {}
        self._lock = threading.Lock()

    def train(self, per_class: int = 260, seed: int = 7) -> dict:
        with self._lock:
            t0 = time.perf_counter()
            rng = random.Random(seed)
            X, y = [], []
            for label in CLASSES:
                for _ in range(per_class):
                    X.append(features(_sample(label, rng)))
                    y.append(label)
            X, y = np.array(X), np.array(y)
            Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=seed, stratify=y)
            clf = RandomForestClassifier(n_estimators=160, max_depth=None, random_state=seed, n_jobs=-1)
            clf.fit(Xtr, ytr)
            pred = clf.predict(Xte)
            cm = confusion_matrix(yte, pred, labels=CLASSES)
            importances = sorted(zip(FEATURE_NAMES, clf.feature_importances_), key=lambda x: -x[1])
            self.clf = clf
            self.metrics = {
                "accuracy": round(float(accuracy_score(yte, pred)) * 100, 2),
                "train_size": int(len(ytr)), "test_size": int(len(yte)),
                "classes": CLASSES, "labels": [LABELS[c] for c in CLASSES],
                "confusion": cm.tolist(),
                "importances": [{"feature": f, "weight": round(float(w), 4)} for f, w in importances],
                "model": "RandomForestClassifier(n_estimators=160)",
                "n_features": len(FEATURE_NAMES),
                "train_seconds": round(time.perf_counter() - t0, 2),
            }
            return self.metrics

    def ensure(self):
        if self.clf is None:
            self.train()

    def predict(self, text: str) -> dict:
        if not text or not text.strip():
            raise ValueError("Paste a ciphertext to analyse.")
        self.ensure()
        f = features(text)
        proba = self.clf.predict_proba([f])[0]
        ranked = sorted(zip(self.clf.classes_, proba), key=lambda x: -x[1])
        top = ranked[0][0]
        named = dict(zip(FEATURE_NAMES, f))
        return {
            "prediction": top, "label": LABELS[top], "confidence": round(float(ranked[0][1]) * 100, 1),
            "ranking": [{"cls": c, "label": LABELS[c], "p": round(float(p) * 100, 1)} for c, p in ranked],
            "evidence": _evidence(text, named, top),
            "features": {k: round(float(v), 4) for k, v in named.items()},
        }


def _evidence(text: str, f: dict, top: str) -> list[str]:
    ev = []
    ioc = f["ioc"]
    if f["alpha_ratio"] > 0.6:
        ev.append(f"Index of Coincidence = {ioc:.4f} (English ≈ 0.0667, random ≈ 0.0385)")
        if ioc > 0.058:
            ev.append("High IoC → monoalphabetic or transposition (letter frequencies preserved)")
        elif ioc < 0.050:
            ev.append("Low IoC → polyalphabetic / digraph substitution flattens the frequencies")
        ev.append(f"Trigram language score = {f['trigram_score']:.2f} (English ≈ -2.7)")
        if f["word_ratio"] > 0.5:
            ev.append(f"{f['word_ratio'] * 100:.0f}% of characters form dictionary words")
        if top == "playfair":
            ev.append(f"No 'J' present: {not f['has_J']}; doubled letters inside digraphs: {f['doubled_digraph'] * 100:.0f}%")
    if f["is_hex"]:
        ev.append(f"Pure hexadecimal string of {len(text.strip())} chars → {len(text.strip()) * 4} bits")
    if f["is_base64_shape"]:
        ev.append(f"Valid Base64 — decoded entropy {f['b64_entropy'] * 8:.2f} bits/byte (max 8.0)")
        if f["b64_printable"] > 0.95:
            ev.append("Decoded bytes are readable text → it is only an encoding")
        if f["b64_len_is_rsa"]:
            ev.append("Decoded length equals an RSA-2048/3072/4096 output size (256/384/512 bytes)")
        if top in ("aes", "rsa") and f["b64_len_mod16"] == 0:
            ev.append("Note: random blocks of this size can be AES-CBC/ECB or RSA — both are strong, modern ciphers")
    ev.append(f"Shannon entropy = {f['shannon_entropy']:.2f} bits/char")
    return ev


DETECTIVE = CipherDetective()
