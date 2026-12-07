"""Modern cryptography: AES (ECB/CBC/GCM), RSA (OAEP + PSS signatures),
SHA-256, HMAC-SHA256 and PBKDF2.

The heavy lifting uses the audited `cryptography` library (never roll your own
crypto in production). The educational from-scratch AES lives in aes_edu.py and
is verified against this implementation in the test-suite.

AES blob layout (then Base64-encoded):
    ECB : [salt16]? ‖ ciphertext
    CBC : [salt16]? ‖ IV16 ‖ ciphertext
    GCM : [salt16]? ‖ nonce12 ‖ ciphertext ‖ tag16
The salt is present only when the key is derived from a passphrase.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as apad
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .classical import CipherError

PBKDF2_ITERATIONS = 200_000
AES_MODES = ("ECB", "CBC", "GCM")
KEY_MODES = ("hex", "pbkdf2", "sha256")  # sha256 = deliberately weak (unsalted, single hash)


class IntegrityError(CipherError):
    """Raised when authentication fails: wrong key OR tampered ciphertext."""


# ───────────────────────────── helpers ─────────────────────────────

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    try:
        s = "".join(s.split())
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise CipherError("Input is not valid Base64.")


def random_key_hex(bits: int = 256) -> str:
    if bits not in (128, 192, 256):
        raise CipherError("AES key size must be 128, 192 or 256 bits.")
    return os.urandom(bits // 8).hex()


def parse_hex_key(key_hex: str) -> bytes:
    key_hex = (key_hex or "").strip().lower().removeprefix("0x")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        raise CipherError("AES key must be hexadecimal (0-9, a-f).")
    if len(key) not in (16, 24, 32):
        raise CipherError(f"AES key must be 16, 24 or 32 bytes (32/48/64 hex chars); got {len(key)} bytes.")
    return key


def derive_key(passphrase: str, salt: bytes | None, kdf: str, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if not passphrase:
        raise CipherError("Passphrase must not be empty.")
    if kdf == "sha256":
        return hashlib.sha256(passphrase.encode()).digest()
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, iterations, 32)


def _resolve_key(key: str, key_mode: str, salt: bytes | None):
    if key_mode not in KEY_MODES:
        raise CipherError("Unknown key mode.")
    if key_mode == "hex":
        return parse_hex_key(key), b""
    if key_mode == "pbkdf2":
        salt = salt if salt is not None else os.urandom(16)
        return derive_key(key, salt, "pbkdf2"), salt
    return derive_key(key, None, "sha256"), b""


# ─────────────────────────────── AES ───────────────────────────────

def aes_encrypt_bytes(data: bytes, key: str, mode: str = "GCM", key_mode: str = "hex") -> bytes:
    mode = mode.upper()
    if mode not in AES_MODES:
        raise CipherError("AES mode must be ECB, CBC or GCM.")
    k, salt = _resolve_key(key, key_mode, None)
    if mode == "GCM":
        nonce = os.urandom(12)
        return salt + nonce + AESGCM(k).encrypt(nonce, data, None)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    if mode == "ECB":
        enc = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
        return salt + enc.update(padded) + enc.finalize()
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
    return salt + iv + enc.update(padded) + enc.finalize()


def aes_decrypt_bytes(blob: bytes, key: str, mode: str = "GCM", key_mode: str = "hex") -> bytes:
    mode = mode.upper()
    if mode not in AES_MODES:
        raise CipherError("AES mode must be ECB, CBC or GCM.")
    salt = None
    if key_mode == "pbkdf2":
        if len(blob) < 16:
            raise CipherError("Ciphertext too short (missing salt).")
        salt, blob = blob[:16], blob[16:]
    k, _ = _resolve_key(key, key_mode, salt)
    if mode == "GCM":
        if len(blob) < 28:
            raise CipherError("Ciphertext too short for AES-GCM (nonce + tag = 28 bytes minimum).")
        try:
            return AESGCM(k).decrypt(blob[:12], blob[12:], None)
        except InvalidTag:
            raise IntegrityError("Authentication FAILED — wrong key or the ciphertext was tampered with.")
    if mode == "CBC":
        if len(blob) < 32 or len(blob) % 16:
            raise CipherError("AES-CBC ciphertext must be IV + a multiple of 16 bytes.")
        dec = Cipher(algorithms.AES(k), modes.CBC(blob[:16])).decryptor()
        padded = dec.update(blob[16:]) + dec.finalize()
    else:
        if not blob or len(blob) % 16:
            raise CipherError("AES-ECB ciphertext length must be a multiple of 16 bytes.")
        dec = Cipher(algorithms.AES(k), modes.ECB()).decryptor()
        padded = dec.update(blob) + dec.finalize()
    try:
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise CipherError("Decryption failed — invalid padding (wrong key or corrupted data).")


def aes_encrypt(text: str, key: str, mode: str = "GCM", key_mode: str = "hex") -> str:
    return b64e(aes_encrypt_bytes(text.encode(), key, mode, key_mode))


def aes_decrypt(token: str, key: str, mode: str = "GCM", key_mode: str = "hex") -> str:
    data = aes_decrypt_bytes(b64d(token), key, mode, key_mode)
    try:
        return data.decode()
    except UnicodeDecodeError:
        raise CipherError("Decrypted bytes are not valid text — the key is probably wrong.")


def aes_ecb_raw(data: bytes, key: bytes) -> bytes:
    """Encrypt already block-aligned bytes in ECB (used by the image demo)."""
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def aes_cbc_raw(data: bytes, key: bytes, iv: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def aes_ctr_raw(data: bytes, key: bytes, nonce: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return enc.update(data) + enc.finalize()


# ─────────────────────────────── RSA ───────────────────────────────

def rsa_generate(bits: int = 2048) -> dict:
    if bits not in (1024, 2048, 3072, 4096):
        raise CipherError("RSA key size must be 1024, 2048, 3072 or 4096 bits.")
    t = time.perf_counter()
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    ms = (time.perf_counter() - t) * 1000
    pub = priv.public_key()
    nums = priv.private_numbers()
    return {
        "private_pem": priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()).decode(),
        "public_pem": pub.public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
        "bits": bits, "e": 65537, "keygen_ms": round(ms, 1),
        "n_preview": hex(nums.public_numbers.n)[:42] + "…",
    }


def _load_public(pem: str):
    try:
        key = serialization.load_pem_public_key(pem.encode())
    except Exception:
        raise CipherError("Invalid RSA public key (PEM expected).")
    if not isinstance(key, rsa.RSAPublicKey):
        raise CipherError("Key is not an RSA public key.")
    return key


def _load_private(pem: str):
    try:
        key = serialization.load_pem_private_key(pem.encode(), password=None)
    except Exception:
        raise CipherError("Invalid RSA private key (PEM expected).")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CipherError("Key is not an RSA private key.")
    return key


_OAEP = apad.OAEP(mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = apad.PSS(mgf=apad.MGF1(hashes.SHA256()), salt_length=apad.PSS.MAX_LENGTH)


def rsa_encrypt(text: str, public_pem: str) -> str:
    key = _load_public(public_pem)
    max_len = key.key_size // 8 - 2 * 32 - 2
    data = text.encode()
    if len(data) > max_len:
        raise CipherError(f"Message too long for RSA-OAEP with this key (max {max_len} bytes). "
                          "Real systems use hybrid encryption: RSA encrypts an AES key.")
    return b64e(key.encrypt(data, _OAEP))


def rsa_decrypt(token: str, private_pem: str) -> str:
    key = _load_private(private_pem)
    try:
        return key.decrypt(b64d(token), _OAEP).decode()
    except ValueError:
        raise IntegrityError("RSA decryption failed — wrong private key or modified ciphertext.")


def rsa_sign(text: str, private_pem: str) -> str:
    return b64e(_load_private(private_pem).sign(text.encode(), _PSS, hashes.SHA256()))


def rsa_verify(text: str, signature: str, public_pem: str) -> bool:
    key = _load_public(public_pem)
    try:
        key.verify(b64d(signature), text.encode(), _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ─────────────────────── Hashing / MAC / KDF ───────────────────────

def sha256_hex(data: str | bytes) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def hmac_sha256(message: str, key: str) -> str:
    if not key:
        raise CipherError("HMAC key must not be empty.")
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def hmac_verify(message: str, key: str, tag: str) -> bool:
    return hmac.compare_digest(hmac_sha256(message, key), (tag or "").strip().lower())


def pbkdf2(password: str, salt_hex: str | None = None, iterations: int = PBKDF2_ITERATIONS) -> dict:
    if not password:
        raise CipherError("Password must not be empty.")
    try:
        iterations = int(iterations)
    except (TypeError, ValueError):
        raise CipherError("Iterations must be an integer.")
    if not 1 <= iterations <= 2_000_000:
        raise CipherError("Iterations must be between 1 and 2,000,000.")
    try:
        salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    except ValueError:
        raise CipherError("Salt must be hexadecimal.")
    t = time.perf_counter()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, 32)
    ms = (time.perf_counter() - t) * 1000
    return {"derived_key": dk.hex(), "salt": salt.hex(), "iterations": iterations, "ms": round(ms, 2),
            "stored": f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"}


def avalanche(text: str) -> dict:
    """Flip one bit of the input and measure how many output bits change."""
    data = bytearray(text.encode() or b"\x00")
    h1 = hashlib.sha256(bytes(data)).digest()
    data[0] ^= 1
    h2 = hashlib.sha256(bytes(data)).digest()
    b1 = "".join(f"{b:08b}" for b in h1)
    b2 = "".join(f"{b:08b}" for b in h2)
    diff = sum(x != y for x, y in zip(b1, b2))
    return {"hash_a": h1.hex(), "hash_b": h2.hex(), "bits_a": b1, "bits_b": b2,
            "changed": diff, "percent": round(diff / 256 * 100, 1),
            "modified_input": bytes(data).decode(errors="replace")}
