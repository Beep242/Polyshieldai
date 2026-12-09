"""Layer 2: the authorized decoder.

The decoder cannot read a ProtectedUnit on its own — it holds no keys. It must
present a valid grant from the secure module, redeem it for the unit key, and
only then can it turn the ciphertext back into runnable IR.

    ProtectedUnit + grant --(redeem key, open seal)--> stack IR

This is the "authorized AI decoder interprets the representation" layer. The
authorization is enforced by the secure module (secure_module.py), not trusted
to the caller.
"""

from __future__ import annotations

from . import crypto
from .codec import ir_from_bytes
from .representation import ProtectedUnit
from .secure_module import Grant, SecureModule


def decode(module: SecureModule, unit: ProtectedUnit, grant: Grant) -> list:
    if grant.unit_id != unit.unit_id:
        raise crypto.IntegrityError("grant is for a different unit")
    key = module.redeem(grant)            # single-use, time-boxed; may raise
    aad = unit.unit_id.encode("utf-8")
    plaintext = crypto.open_(key, unit.nonce, unit.ciphertext, aad=aad)
    return ir_from_bytes(plaintext)
