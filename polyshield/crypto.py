"""AEAD sealing for the protected representation.

Prefers a vetted AEAD — AES-256-GCM, via the `cryptography` package — and falls
back to a pure-standard-library encrypt-then-MAC construction (a SHA-256
counter-mode keystream for confidentiality, HMAC-SHA256 for integrity, keyed
separately) when `cryptography` is not installed, so the prototype still runs
with zero third-party dependencies. `AEAD_BACKEND` names the one in use.

In the real PolyShield design the AEAD runs inside the secure hardware module,
never in host-visible code like this. The stdlib fallback in particular is a
stand-in only: do not use it to protect anything real.
"""

from __future__ import annotations

import hashlib
import hmac
import os


class IntegrityError(Exception):
    """Raised when the ciphertext fails its authentication tag check."""


_TAMPER_MSG = "authentication tag mismatch — representation tampered"

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    _HAVE_AESGCM = True
    AEAD_BACKEND = "AES-256-GCM (cryptography)"
except Exception:  # pragma: no cover - exercised only when the dep is absent
    _HAVE_AESGCM = False
    AEAD_BACKEND = "SHA-256-CTR + HMAC-SHA256 (stdlib stand-in)"

# GCM's standard/recommended nonce size. The stdlib fallback is happy with any
# length, so a single nonce size keeps both backends interchangeable.
_NONCE_LEN = 12


def new_nonce() -> bytes:
    return os.urandom(_NONCE_LEN)


# --- stdlib fallback primitives -------------------------------------------

def _subkey(key: bytes, label: bytes) -> bytes:
    return hmac.new(key, label, hashlib.sha256).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _seal_stdlib(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    enc_key = _subkey(key, b"polyshield/enc")
    mac_key = _subkey(key, b"polyshield/mac")
    ks = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(p ^ k for p, k in zip(plaintext, ks))
    tag = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    return tag + ciphertext


def _open_stdlib(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes:
    if len(sealed) < 32:
        raise IntegrityError("sealed blob too short")
    enc_key = _subkey(key, b"polyshield/enc")
    mac_key = _subkey(key, b"polyshield/mac")
    tag, ciphertext = sealed[:32], sealed[32:]
    expected = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise IntegrityError(_TAMPER_MSG)
    ks = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(c ^ k for c, k in zip(ciphertext, ks))


# --- public API ------------------------------------------------------------

def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Authenticated-encrypt `plaintext` with associated data `aad`."""
    if _HAVE_AESGCM:
        return AESGCM(key).encrypt(nonce, plaintext, aad)
    return _seal_stdlib(key, nonce, plaintext, aad)


def open_(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    """Verify and decrypt. Raises IntegrityError on tampering or wrong key."""
    if _HAVE_AESGCM:
        try:
            return AESGCM(key).decrypt(nonce, sealed, aad)
        except InvalidTag as e:
            raise IntegrityError(_TAMPER_MSG) from e
    return _open_stdlib(key, nonce, sealed, aad)
