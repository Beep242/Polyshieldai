"""Serialize the IR instruction list to/from bytes for sealing.

Kept separate from the representation so the wire format of the *plaintext*
(what lives only inside the secure module) is defined in one place.
"""

from __future__ import annotations

import json


def ir_to_bytes(code: list) -> bytes:
    # Tuples -> lists for JSON; the VM treats both the same on the way back.
    return json.dumps(code, separators=(",", ":")).encode("utf-8")


def ir_from_bytes(blob: bytes) -> list:
    raw = json.loads(blob.decode("utf-8"))
    return [(op, (tuple(arg) if isinstance(arg, list) else arg)) for op, arg in raw]
