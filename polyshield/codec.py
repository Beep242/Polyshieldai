"""Serialize the sealed payload to/from bytes.

The payload is what lives only inside the secure module's key domain: the
inverse opcode map plus the mutated instruction list produced by mutation.py.
Keeping its wire format here means the plaintext representation is defined in one
place, separate from the opaque ProtectedUnit the host holds.
"""

from __future__ import annotations

import json


def payload_to_bytes(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def payload_from_bytes(blob: bytes) -> dict:
    return json.loads(blob.decode("utf-8"))
