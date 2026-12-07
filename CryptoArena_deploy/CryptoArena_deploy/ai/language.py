"""Statistical English language model used to *recognise* a correct decryption.

Combines three signals:
  • Chi-squared distance of letter frequencies from English
  • Character n-gram (trigram) log-likelihood learned from the corpus
  • Fraction of dictionary words (when spaces are preserved)
"""
from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache

from .corpus import COMMON_WORDS, SENTENCES, WORDSET

# Standard English letter frequencies (%)
ENGLISH_FREQ = {
    "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702, "F": 2.228, "G": 2.015, "H": 6.094,
    "I": 6.966, "J": 0.153, "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507, "P": 1.929,
    "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056, "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150,
    "Y": 1.974, "Z": 0.074,
}
ENGLISH_IOC = 0.0667
RANDOM_IOC = 1 / 26


def letters_only(text: str) -> str:
    return "".join(c for c in text.upper() if "A" <= c <= "Z")


def letter_counts(text: str) -> dict[str, int]:
    c = Counter(letters_only(text))
    return {ch: c.get(ch, 0) for ch in ENGLISH_FREQ}


def chi_squared(text: str) -> float:
    s = letters_only(text)
    n = len(s)
    if n == 0:
        return 1e9
    c = Counter(s)
    return sum((c.get(ch, 0) - n * f / 100) ** 2 / (n * f / 100) for ch, f in ENGLISH_FREQ.items())


def index_of_coincidence(text: str) -> float:
    s = letters_only(text)
    n = len(s)
    if n < 2:
        return 0.0
    c = Counter(s)
    return sum(v * (v - 1) for v in c.values()) / (n * (n - 1))


class NGramModel:
    def __init__(self, n: int = 3):
        self.n = n
        text = letters_only(" ".join(SENTENCES * 2) + " " + " ".join(COMMON_WORDS))
        grams = Counter(text[i:i + n] for i in range(len(text) - n + 1))
        total = sum(grams.values())
        self.floor = math.log10(0.01 / total)
        self.logp = {g: math.log10(v / total) for g, v in grams.items()}

    def score(self, text: str) -> float:
        """Average log10 probability per n-gram (higher = more English-like)."""
        s = letters_only(text)
        if len(s) < self.n:
            return self.floor
        lp, get, fl, n = self.logp, self.logp.get, self.floor, self.n
        total = sum(get(s[i:i + n], fl) for i in range(len(s) - n + 1))
        return total / (len(s) - n + 1)


@lru_cache(maxsize=1)
def model() -> NGramModel:
    return NGramModel(3)


_WORD_RE = re.compile(r"[A-Za-z]+")


def word_ratio(text: str) -> float:
    words = _WORD_RE.findall(text.lower())
    if not words:
        return 0.0
    return sum(len(w) for w in words if w in WORDSET) / max(1, sum(len(w) for w in words))


def english_fitness(text: str) -> float:
    """0‥100 confidence that `text` is readable English."""
    s = letters_only(text)
    if len(s) < 4:
        return 0.0
    ng = model().score(text)               # ≈ -2.6 for English, ≈ -5.5 for gibberish
    ng_part = max(0.0, min(1.0, (ng - model().floor * 0.92) / (-2.7 - model().floor * 0.92)))
    chi = chi_squared(text)
    chi_part = max(0.0, min(1.0, 1 - math.log10(max(chi, 10)) / 3.3 + 0.3))
    has_spaces = " " in text.strip()
    if has_spaces:
        wr = word_ratio(text)
        return round(100 * (0.45 * ng_part + 0.2 * chi_part + 0.35 * wr), 1)
    return round(100 * (0.7 * ng_part + 0.3 * chi_part), 1)
