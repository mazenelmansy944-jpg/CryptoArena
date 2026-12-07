"""Sensitive-Data Scanner (Data-Loss-Prevention before encryption).

Two layers:
  1. Entity detectors — regular expressions + validators (Luhn checksum for
     cards, Egyptian national-ID structure, IBAN mod-97, ...).
  2. A Naive-Bayes text classifier (TF-IDF word + char n-grams) that rates the
     whole message as Public / Internal / Confidential, even when no explicit
     entity is present ("the merger will be announced Monday").
"""
from __future__ import annotations

import re
from functools import lru_cache

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import FeatureUnion, Pipeline


def _luhn(num: str) -> bool:
    digits = [int(d) for d in num if d.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def _egypt_nid(num: str) -> bool:
    # 14 digits: century(2/3) YYMMDD governorate(2) serial(4) check(1)
    if len(num) != 14 or num[0] not in "23":
        return False
    mm, dd = int(num[3:5]), int(num[5:7])
    gov = int(num[7:9])
    return 1 <= mm <= 12 and 1 <= dd <= 31 and (1 <= gov <= 35 or gov == 88)


def _iban(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    r = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in r)) % 97 == 1
    except ValueError:
        return False


DETECTORS = [
    ("Credit card", "critical", re.compile(r"\b(?:\d[ -]?){13,19}\b"), _luhn),
    ("Egyptian national ID", "critical", re.compile(r"\b[23]\d{13}\b"), _egypt_nid),
    ("IBAN", "critical", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b"), _iban),
    ("Password in text", "critical", re.compile(r"(?i)\b(?:password|passwd|pwd|pass|كلمة السر)\s*[:=]\s*\S+"), None),
    ("API key / secret token", "critical",
     re.compile(r"\b(?:sk|pk|api|key|token|ghp|AKIA)[-_A-Za-z0-9]{16,}\b"), None),
    ("JWT token", "high", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), None),
    ("Private key block", "critical", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), None),
    ("Email address", "medium", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), None),
    ("Phone number", "medium", re.compile(r"(?:\+?20|0)1[0125]\d{8}\b|\+\d{1,3}[ -]?\d{3,4}[ -]?\d{3,4}[ -]?\d{3,4}"), None),
    ("IP address", "low", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), None),
    ("Date of birth", "medium", re.compile(r"(?i)\b(?:dob|born|birth(?:day| date)?)\D{0,12}\d{1,4}[/-]\d{1,2}[/-]\d{1,4}"), None),
]

TRAIN = [
    # (text, label)
    ("my password for the bank account is hidden in the drawer", "confidential"),
    ("here are the login credentials for the admin panel", "confidential"),
    ("the patient was diagnosed with diabetes and needs insulin", "confidential"),
    ("salary details for all employees are attached", "confidential"),
    ("please transfer the money to my account number today", "confidential"),
    ("my credit card number and the security code are below", "confidential"),
    ("the merger with the competitor will be announced next monday keep it secret", "confidential"),
    ("do not share this document it contains customer personal data", "confidential"),
    ("the private key for the server is stored in this file", "confidential"),
    ("national id number and date of birth of the applicant", "confidential"),
    ("medical records and test results for the patient", "confidential"),
    ("the verification code sent to your phone is", "confidential"),
    ("our quarterly losses are much bigger than what we told investors", "confidential"),
    ("the passport scan and home address of the new hire", "confidential"),
    ("bank statement showing the balance of my savings account", "confidential"),
    ("secret access token for the production database", "confidential"),
    ("he was arrested last year but the case is confidential", "confidential"),
    ("the exam answers for tomorrow are attached do not forward", "confidential"),
    ("the team meeting is moved to thursday afternoon", "internal"),
    ("please review the project plan before our next sprint", "internal"),
    ("the internal wiki has been updated with the new procedures", "internal"),
    ("budget draft for next quarter please send comments", "internal"),
    ("we will deploy the new version of the server on friday night", "internal"),
    ("the office will be closed for maintenance on saturday", "internal"),
    ("reminder submit your timesheets by the end of the day", "internal"),
    ("the architecture diagram for the new system is in the shared folder", "internal"),
    ("our team needs two more laptops for the new developers", "internal"),
    ("notes from the planning meeting with the department head", "internal"),
    ("the vendor contract renewal is under discussion", "internal"),
    ("the test environment will be down during the upgrade", "internal"),
    ("draft agenda for the board meeting next week", "internal"),
    ("roadmap priorities for the mobile application", "internal"),
    ("the weather is lovely today let us go to the beach", "public"),
    ("our shop opens at nine and closes at ten every day", "public"),
    ("join us for the university open day next month", "public"),
    ("the new phone model was released with a better camera", "public"),
    ("the football match ended with a draw", "public"),
    ("read our latest blog post about healthy cooking", "public"),
    ("the museum offers free entry for students on sundays", "public"),
    ("happy birthday hope you have a wonderful day", "public"),
    ("the conference will be held in cairo this year", "public"),
    ("check out the photos from our trip to the mountains", "public"),
    ("the library has added many new books to its collection", "public"),
    ("public announcement the road will be closed for repairs", "public"),
    ("our company won an award for customer service", "public"),
    ("the recipe needs two eggs flour and a cup of milk", "public"),
    ("the lecture slides on classical ciphers are on the course website", "public"),
    ("thank you for visiting our website", "public"),
]


@lru_cache(maxsize=1)
def classifier() -> Pipeline:
    feats = FeatureUnion([
        ("words", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
        ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)),
    ])
    pipe = Pipeline([("features", feats), ("nb", ComplementNB(alpha=0.3))])
    texts, labels = zip(*TRAIN)
    pipe.fit(texts, labels)
    return pipe


SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5}


def mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 4:
        return "•" * len(v)
    return v[:2] + "•" * min(len(v) - 4, 8) + v[-2:]


def scan(text: str) -> dict:
    if not text or not text.strip():
        raise ValueError("Paste a message to scan.")
    found, taken = [], []
    for name, sev, rx, validator in DETECTORS:
        for m in rx.finditer(text):
            s, e = m.span()
            if any(s < te and e > ts for ts, te in taken):
                continue
            raw = m.group(0)
            if validator and not validator(re.sub(r"[ -]", "", raw) if name != "IBAN" else raw):
                continue
            taken.append((s, e))
            found.append({"type": name, "severity": sev, "start": s, "end": e, "masked": mask(raw)})
    found.sort(key=lambda f: f["start"])
    clf = classifier()
    proba = dict(zip(clf.classes_, clf.predict_proba([text.lower()])[0]))
    label = max(proba, key=proba.get)
    risk = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in found) + int(proba.get("confidential", 0) * 45))
    if found and label == "public":
        label = "internal" if risk < 40 else "confidential"
    if any(f["severity"] == "critical" for f in found):
        label = "confidential"
    redacted, last = [], 0
    for f in found:
        redacted.append(text[last:f["start"]])
        redacted.append(f"[{f['type'].upper()}]")
        last = f["end"]
    redacted.append(text[last:])
    rec = {"confidential": "Encrypt with AES-256-GCM (authenticated) and share the key via RSA/secure channel. "
                           "Consider redacting entities that the receiver does not need.",
           "internal": "Encrypt in transit and at rest (AES-GCM). Limit distribution to the team.",
           "public": "No sensitive data detected — encryption optional, signing recommended for integrity."}[label]
    return {"entities": found, "classification": label,
            "probabilities": {k: round(float(v) * 100, 1) for k, v in proba.items()},
            "risk": risk, "redacted": "".join(redacted), "recommendation": rec}
