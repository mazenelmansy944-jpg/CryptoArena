"""ECB Weakness Detector — encrypt an image's raw pixels with ECB / CBC / CTR
and measure the structure that leaks through.

Leak metrics (computed on the ciphertext only, as an attacker would):
  • repeated-block ratio — fraction of 16-byte blocks that occur more than once
  • neighbour similarity — how often adjacent pixels stay identical
"""
from __future__ import annotations

import base64
import io
import os
from collections import Counter

from PIL import Image, ImageDraw, ImageFont

from engine.modern import aes_cbc_raw, aes_ctr_raw, aes_ecb_raw

MAX_SIDE = 360


def demo_image() -> Image.Image:
    """Flat-colour shield logo (large uniform regions make ECB leakage obvious)."""
    w, h = 360, 270
    img = Image.new("RGB", (w, h), (245, 246, 250))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, 60], fill=(30, 64, 175))
    d.polygon([(180, 70), (280, 105), (270, 190), (180, 250), (90, 190), (80, 105)], fill=(220, 38, 38))
    d.polygon([(180, 95), (255, 122), (247, 185), (180, 228), (113, 185), (105, 122)], fill=(255, 255, 255))
    d.rectangle([150, 140, 210, 195], fill=(17, 24, 39))
    d.arc([157, 108, 203, 160], 180, 360, fill=(17, 24, 39), width=10)
    d.ellipse([173, 155, 187, 169], fill=(250, 204, 21))
    try:
        font = ImageFont.truetype("arialbd.ttf", 30)
    except OSError:
        font = ImageFont.load_default()
    d.text((w // 2, 30), "CRYPTO ARENA", fill=(255, 255, 255), anchor="mm", font=font)
    return img


def _prepare(img: Image.Image) -> Image.Image:
    img = img.convert("RGB")
    if max(img.size) > MAX_SIDE:
        img.thumbnail((MAX_SIDE, MAX_SIDE))
    w = img.width - img.width % 16 or 16  # 16 px × 3 bytes = 48 bytes = 3 AES blocks per row chunk
    return img.crop((0, 0, w, img.height))


def _png(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def _leak(ct: bytes, width: int) -> dict:
    blocks = [ct[i:i + 16] for i in range(0, len(ct), 16)]
    c = Counter(blocks)
    repeated = sum(v for v in c.values() if v > 1)
    row = width * 3
    same = sum(ct[i:i + 3] == ct[i + 3:i + 6] for i in range(0, len(ct) - 6, 3) if (i + 3) % row)
    return {"blocks": len(blocks), "unique_blocks": len(c),
            "repeated_ratio": round(repeated / len(blocks) * 100, 1),
            "neighbour_similarity": round(same / max(1, len(ct) // 3) * 100, 1)}


def _block_map(plane_ct: bytes, w: int, h: int) -> str:
    """One colour per 16-byte ciphertext block: identical blocks → identical colour."""
    cells = bytearray()
    for i in range(0, len(plane_ct), 16):
        cells += plane_ct[i:i + 3]
    small = Image.frombytes("RGB", (w // 16, h), bytes(cells))
    return _png(small.resize((w, h), Image.NEAREST))


def analyse_image(data: bytes | None) -> dict:
    img = Image.open(io.BytesIO(data)) if data else demo_image()
    img = _prepare(img)
    # Encrypt each colour plane separately (1 byte per pixel → 16 pixels per AES block)
    # so uniform regions map to identical blocks, exactly like the classic "ECB penguin".
    planes = [p.tobytes() for p in img.split()]
    raw = b"".join(planes)
    key = os.urandom(16)
    out = {"original": _png(img), "width": img.width, "height": img.height, "key": key.hex()}
    out["leak_original"] = _leak(raw, img.width)
    modes = {"ECB": lambda d: aes_ecb_raw(d, key),
             "CBC": lambda d: aes_cbc_raw(d, key, os.urandom(16)),
             "CTR": lambda d: aes_ctr_raw(d, key, os.urandom(16))}
    for name, fn in modes.items():
        enc_planes = [fn(p) for p in planes]
        ct = b"".join(enc_planes)
        enc = Image.merge("RGB", [Image.frombytes("L", img.size, p) for p in enc_planes])
        leak = _leak(ct, img.width)
        out.setdefault("maps", {})[name] = _block_map(enc_planes[0], img.width, img.height)
        leak["verdict"] = "LEAKS STRUCTURE" if leak["repeated_ratio"] > 1 else "No visible pattern"
        out[name] = {"image": _png(enc), "leak": leak}
    return out


def detect_ecb(blob: bytes) -> dict:
    """Ciphertext-only ECB test usable on any AES ciphertext."""
    blocks = [blob[i:i + 16] for i in range(0, len(blob) - len(blob) % 16, 16)]
    c = Counter(blocks)
    dup = sum(v - 1 for v in c.values() if v > 1)
    return {"blocks": len(blocks), "repeated_blocks": dup, "ecb_suspected": dup > 0}
