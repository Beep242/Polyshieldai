"""The protected representation shared between the three layers.

A `ProtectedUnit` is what the encoder produces and the decoder consumes. It is
deliberately opaque: the body is encrypted, and only the secure runtime module
holds the key needed to decrypt it. Everything outside the secure module ever
sees is this struct — never the plaintext logic.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field


REPRESENTATION_VERSION = 1


@dataclass
class ProtectedUnit:
    """One unit of protected logic (in this prototype, one function)."""

    unit_id: str
    """Stable identifier the host uses to ask for this unit, e.g. "price_quote"."""

    entrypoint: str
    """Name of the callable to invoke once the unit is decoded."""

    ciphertext: bytes
    """AEAD-encrypted protected representation. Opaque outside the secure module."""

    nonce: bytes
    """Per-unit nonce for the AEAD seal."""

    version: int = REPRESENTATION_VERSION

    # Non-secret metadata the host may read without decoding.
    meta: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "unit_id": self.unit_id,
                "entrypoint": self.entrypoint,
                "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
                "nonce": base64.b64encode(self.nonce).decode("ascii"),
                "version": self.version,
                "meta": self.meta,
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, blob: str) -> "ProtectedUnit":
        d = json.loads(blob)
        return cls(
            unit_id=d["unit_id"],
            entrypoint=d["entrypoint"],
            ciphertext=base64.b64decode(d["ciphertext"]),
            nonce=base64.b64decode(d["nonce"]),
            version=d.get("version", REPRESENTATION_VERSION),
            meta=d.get("meta", {}),
        )
