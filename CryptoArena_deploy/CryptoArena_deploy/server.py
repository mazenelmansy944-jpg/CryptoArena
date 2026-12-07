"""CryptoArena — FastAPI backend.

Run:  python server.py        (opens http://127.0.0.1:8000 in the browser)
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
import uuid
import webbrowser
from pathlib import Path

from fastapi import Body, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from ai import advisor, cracker, ecb, passwords, scanner
from ai.detective import DETECTIVE, LABELS
from engine import aes_edu, classical as C, labs, modern as M, rsa_edu

ROOT = Path(__file__).parent
STATIC = ROOT / "static"
app = FastAPI(title="CryptoArena", version="1.0")
app.mount("/static", StaticFiles(directory=STATIC), name="static")

EVENTS: list[dict] = []          # session evidence for the security report
CHALLENGES: dict[str, dict] = {}  # arena battles (public parameters only are given to the attacker)


@app.exception_handler(C.CipherError)
@app.exception_handler(ValueError)
async def _friendly(_: Request, exc: Exception):
    return JSONResponse({"error": str(exc), "kind": type(exc).__name__}, status_code=400)


@app.exception_handler(KeyError)
async def _missing(_: Request, exc: KeyError):
    return JSONResponse({"error": f"Missing field: {exc}"}, status_code=400)


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


def log_event(**e):
    e["t"] = time.time()
    EVENTS.append(e)
    del EVENTS[:-200]


# ─────────────────────────── Blue Team lab ───────────────────────────

CLASSICAL = {
    "caesar": (C.caesar_encrypt, C.caesar_decrypt),
    "vigenere": (C.vigenere_encrypt, C.vigenere_decrypt),
    "playfair": (C.playfair_encrypt, C.playfair_decrypt),
    "railfence": (C.railfence_encrypt, C.railfence_decrypt),
}


def run_cipher(algo: str, op: str, text: str, key: str, mode: str = "GCM", key_mode: str = "hex") -> str:
    if text is None or text == "":
        raise C.CipherError("Input text is empty.")
    if algo in CLASSICAL:
        if key in (None, ""):
            raise C.CipherError("A key is required.")
        enc, dec = CLASSICAL[algo]
        return enc(text, key) if op == "encrypt" else dec(text, key)
    if algo == "aes":
        return M.aes_encrypt(text, key, mode, key_mode) if op == "encrypt" else M.aes_decrypt(text, key, mode, key_mode)
    if algo == "rsa":
        return M.rsa_encrypt(text, key) if op == "encrypt" else M.rsa_decrypt(text, key)
    raise C.CipherError(f"Unknown algorithm '{algo}'.")


@app.post("/api/cipher")
def cipher(p: dict = Body(...)):
    t = time.perf_counter()
    out = run_cipher(p["algo"], p.get("op", "encrypt"), p.get("text", ""), p.get("key", ""),
                     p.get("mode", "GCM"), p.get("key_mode", "hex"))
    return {"output": out, "ms": round((time.perf_counter() - t) * 1000, 3)}


@app.post("/api/keygen")
def keygen(p: dict = Body(...)):
    if p.get("algo") == "rsa":
        return M.rsa_generate(int(p.get("bits", 2048)))
    return {"key": M.random_key_hex(int(p.get("bits", 256)))}


@app.post("/api/hash")
def hash_(p: dict = Body(...)):
    algo, text = p.get("algo", "sha256"), p.get("text", "")
    t = time.perf_counter()
    if algo == "sha256":
        out = {"digest": M.sha256_hex(text), "avalanche": M.avalanche(text)}
    elif algo == "hmac":
        if p.get("verify"):
            ok = M.hmac_verify(text, p.get("key", ""), p.get("tag", ""))
            log_event(kind="tamper", algorithm="HMAC-SHA256", detected=not ok)
            out = {"valid": ok}
        else:
            out = {"digest": M.hmac_sha256(text, p.get("key", ""))}
    elif algo == "pbkdf2":
        out = M.pbkdf2(text, p.get("salt") or None, p.get("iterations", M.PBKDF2_ITERATIONS))
    else:
        raise C.CipherError("Unknown hash algorithm.")
    out["ms"] = round((time.perf_counter() - t) * 1000, 3)
    return out


@app.post("/api/sign")
def sign(p: dict = Body(...)):
    if p.get("verify"):
        ok = M.rsa_verify(p.get("text", ""), p.get("signature", ""), p.get("key", ""))
        log_event(kind="tamper", algorithm="RSA-PSS", detected=not ok)
        return {"valid": ok}
    return {"signature": M.rsa_sign(p.get("text", ""), p.get("key", ""))}


@app.post("/api/file")
def file_crypt(p: dict = Body(...)):
    data = base64.b64decode(p["data"])
    if len(data) > 20 * 1024 * 1024:
        raise C.CipherError("File too large (max 20 MB).")
    t = time.perf_counter()
    if p.get("op", "encrypt") == "encrypt":
        out = M.aes_encrypt_bytes(data, p["key"], p.get("mode", "GCM"), p.get("key_mode", "pbkdf2"))
    else:
        out = M.aes_decrypt_bytes(data, p["key"], p.get("mode", "GCM"), p.get("key_mode", "pbkdf2"))
    return {"data": base64.b64encode(out).decode(), "size": len(out), "ms": round((time.perf_counter() - t) * 1000, 2),
            "sha256": M.sha256_hex(out)}


@app.post("/api/explain")
def explain(p: dict = Body(...)):
    algo, text, key = p["algo"], p.get("text", ""), p.get("key", "")
    if algo == "caesar":
        return C.caesar_trace(text, key)
    if algo == "vigenere":
        return C.vigenere_trace(text, key)
    if algo == "playfair":
        return C.playfair_trace(text, key)
    if algo == "railfence":
        return C.railfence_trace(text, key)
    if algo == "aes":
        block = (text.encode() + b"\x00" * 16)[:16]
        k = (key.encode() + b"\x00" * 16)[:16] if len(key) != 32 else bytes.fromhex(key)
        tr = aes_edu.aes128_trace(block, k)
        tr["block_hex"], tr["key_hex"] = block.hex(), k.hex()
        return tr
    if algo == "rsa":
        return rsa_edu.rsa_toy(text or "HI", p.get("p"), p.get("q"))
    if algo == "sha256":
        return M.avalanche(text)
    raise C.CipherError("No explanation available for this algorithm.")


# ─────────────────────────── AI: detective ───────────────────────────

@app.post("/api/detect")
def detect(p: dict = Body(...)):
    return DETECTIVE.predict(p.get("text", ""))


@app.get("/api/model")
def model_card():
    DETECTIVE.ensure()
    return DETECTIVE.metrics


@app.post("/api/model/retrain")
def retrain(p: dict = Body({})):
    return DETECTIVE.train(per_class=int(p.get("per_class", 160)), seed=int(p.get("seed", int(time.time()) % 1000)))


# ─────────────────────────── Arena ───────────────────────────

@app.post("/api/arena/challenge")
def challenge(p: dict = Body(...)):
    """Blue Team creates a challenge; Red Team only receives the ciphertext + public parameters."""
    algo = p.get("algo")
    text = p.get("text", "")
    info = {}
    if algo == "paste":
        ct = text.strip()
        if not ct:
            raise C.CipherError("Paste a ciphertext first.")
    elif algo == "aes":
        mode = p.get("mode", "GCM")
        key_mode = p.get("key_mode", "hex")
        key = p.get("key") or M.random_key_hex(256)
        ct = M.aes_encrypt(text, key, mode, key_mode)
        blob = M.b64d(ct)
        info = {"mode": mode, "key_mode": key_mode, "bits": 256 if key_mode != "hex" else len(M.parse_hex_key(key)) * 8,
                "repeated_blocks": ecb.detect_ecb(blob)["repeated_blocks"] if mode == "ECB" else 0}
    elif algo == "rsa":
        k = M.rsa_generate(int(p.get("bits", 2048)))
        ct = M.rsa_encrypt(text, k["public_pem"])
        info = {"bits": k["bits"]}
    elif algo == "sha256":
        ct = M.sha256_hex(text)
    elif algo == "base64":
        ct = base64.b64encode(text.encode()).decode()
    else:
        ct = run_cipher(algo, "encrypt", text, p.get("key", ""))
    cid = uuid.uuid4().hex[:10]
    CHALLENGES[cid] = {"algo": algo, "ciphertext": ct, "info": info, "created": time.time()}
    if len(CHALLENGES) > 100:
        CHALLENGES.pop(next(iter(CHALLENGES)))
    return {"id": cid, "ciphertext": ct, "public": info}


DELAYS = {"candidate": 0.07, "ioc": 0.05, "phase": 0.45, "log": 0.25, "freq": 0.3, "result": 0.1}


@app.get("/api/arena/attack/{cid}")
def attack(cid: str, speed: float = 1.0):
    ch = CHALLENGES.get(cid)
    if not ch:
        raise C.CipherError("Unknown or expired challenge.")
    speed = max(0.0, min(speed, 5.0))

    def stream():
        def send(ev):
            return f"data: {json.dumps(ev)}\n\n"
        yield send({"type": "phase", "text": "Red Team intercepted the ciphertext"})
        time.sleep(0.4 * speed)
        n_letters = sum(c.isascii() and c.isalpha() for c in ch["ciphertext"])
        if ch["algo"] in ("caesar", "vigenere", "railfence", "playfair", "paste") and n_letters < 25:
            yield send({"type": "log", "text": f"⚠ Only {n_letters} letters intercepted — statistical analysis needs "
                                               "a full sentence (25+ letters); identification may be unreliable"})
        det = DETECTIVE.predict(ch["ciphertext"])
        yield send({"type": "detect", **det})
        time.sleep(1.2 * speed)
        kind = det["prediction"]
        yield send({"type": "phase", "text": f"Cipher Detective: {det['label']} ({det['confidence']}% confidence) → launching attack"})
        time.sleep(0.4 * speed)
        result = None
        for ev in cracker.attack(kind, ch["ciphertext"], ch["info"]):
            if ev["type"] == "result":
                result = ev
            yield send(ev)
            time.sleep(DELAYS.get(ev["type"], 0.05) * speed)
        true_algo = ch["algo"] if ch["algo"] != "paste" else kind
        correct = ch["algo"] == "paste" or ch["algo"] == kind
        yield send({"type": "done", "detected_correctly": correct, "true_algorithm": true_algo})
        log_event(kind="battle", algorithm=LABELS.get(true_algo, true_algo), cracked=bool(result and result["success"]
                  and result.get("confidence", "high") != "low"
                  and true_algo not in ("plaintext",)), seconds=result["seconds"] if result else 0)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ─────────────────────────── Labs ───────────────────────────

@app.post("/api/ecb")
def ecb_lab(p: dict = Body({})):
    data = base64.b64decode(p["image"].split(",")[-1]) if p.get("image") else None
    try:
        out = ecb.analyse_image(data)
    except OSError:
        raise C.CipherError("Could not read the image — use PNG, JPG, BMP or GIF.")
    log_event(kind="ecb", repeated=out["ECB"]["leak"]["repeated_ratio"])
    return out


@app.post("/api/password")
def password(p: dict = Body(...)):
    res = passwords.kdf_lab(p.get("password", ""))
    log_event(kind="password", score=res["analysis"]["score"], bits=res["analysis"]["effective_bits"])
    return res


@app.post("/api/password/quick")
def password_quick(p: dict = Body(...)):
    return passwords.analyse(p.get("password", ""))


@app.post("/api/scan")
def scan(p: dict = Body(...)):
    res = scanner.scan(p.get("text", ""))
    log_event(kind="scan", classification=res["classification"], entities=len(res["entities"]))
    return res


@app.post("/api/tamper/prepare")
def tamper_prepare(p: dict = Body(...)):
    return labs.tamper_prepare(p.get("message", ""))


@app.post("/api/tamper/verify")
def tamper_verify(p: dict = Body(...)):
    res = labs.tamper_verify(p["kind"], p)
    names = {"gcm": "AES-GCM", "cbc": "AES-CBC", "hmac": "HMAC-SHA256", "rsa": "RSA-PSS", "sha256": "SHA-256"}
    if p.get("modified"):
        detected = res.get("detected", False)
        log_event(kind="tamper", algorithm=names.get(p["kind"], p["kind"]), detected=detected)
    return res


@app.get("/api/tamper/cbc-flip")
def cbc_flip(amount: str = "0100"):
    if not (amount.isdigit() and len(amount) == 4):
        raise C.CipherError("Amount must be exactly 4 digits.")
    return labs.cbc_bitflip_demo(amount)


@app.get("/api/benchmark")
def bench(size_kb: int = 64):
    return labs.benchmark(size_kb)


@app.post("/api/recommend")
def recommend(p: dict = Body(...)):
    return advisor.recommend(p)


@app.get("/api/report")
def report():
    return advisor.build_report(EVENTS)


@app.post("/api/report/reset")
def report_reset():
    EVENTS.clear()
    return {"ok": True}


@app.get("/api/tests")
def tests():
    import selftest
    return selftest.run_all()


@app.get("/api/health")
def health():
    return {"ok": True, "model_ready": DETECTIVE.clf is not None}


def _warmup():
    DETECTIVE.ensure()
    scanner.classifier()


@app.on_event("startup")
def _start_warmup():
    # Train the ML models in the background so it works under uvicorn / Docker / Render too
    threading.Thread(target=_warmup, daemon=True).start()


if __name__ == "__main__":
    import sys

    import uvicorn

    port = next((int(a) for a in sys.argv[1:] if a.isdigit()), int(os.environ.get("PORT", 8000)))
    if "--no-browser" not in sys.argv:
        threading.Timer(1.5, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
