"""Minimal AEAD built on the Python standard library only.

This is a *stand-in* so the prototype runs with zero third-party dependencies.
It is encrypt-then-MAC: a SHA-256 counter-mode keystream for confidentiality and
HMAC-SHA256 for integrity, with the two roles keyed separately.

A production PolyShield would use a vetted AEAD (AES-256-GCM or
ChaCha20-Poly1305) implemented in the secure hardware module, never this. Do not
use this module to protect anything real.
"""

from __future__ import annotations

import hashlib
import hmac
import os


class IntegrityError(Exception):
    """Raised when the ciphertext fails its authentication tag check."""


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


def new_nonce() -> bytes:
    return os.urandom(16)


def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt-then-MAC. Returns tag(32) || ciphertext."""
    enc_key = _subkey(key, b"polyshield/enc")
    mac_key = _subkey(key, b"polyshield/mac")
    ks = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(p ^ k for p, k in zip(plaintext, ks))
    tag = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    return tag + ciphertext


def open_(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    """Verify the tag and decrypt. Raises IntegrityError on tampering."""
    if len(sealed) < 32:
        raise IntegrityError("sealed blob too short")
    enc_key = _subkey(key, b"polyshield/enc")
    mac_key = _subkey(key, b"polyshield/mac")
    tag, ciphertext = sealed[:32], sealed[32:]
    expected = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise IntegrityError("authentication tag mismatch — representation tampered")
    ks = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(c ^ k for c, k in zip(ciphertext, ks))
