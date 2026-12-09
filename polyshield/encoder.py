"""Layer 1: the encoder.

Takes ordinary 'sensitive logic' (a restricted expression plus its parameter
names) and produces a sealed ProtectedUnit:

    source expression --(dsl.compile)--> canonical stack IR
                      --(mutation.mutate, per-build seed)--> unusual representation
                      --(seal with unit key)--> ciphertext

The unit key and the mutation seed are both minted by the secure module at
provision time. The seed makes the representation different on every build; the
key seals it. After this step the plaintext representation exists only inside
the secure module's key domain; the host holds nothing but the opaque
ProtectedUnit.
"""

from __future__ import annotations

from . import crypto, mutation
from .codec import payload_to_bytes
from .dsl import compile_source
from .representation import ProtectedUnit
from .secure_module import SecureModule


def encode(
    module: SecureModule,
    unit_id: str,
    expr_source: str,
    params,
    entrypoint: str | None = None,
) -> ProtectedUnit:
    code = compile_source(expr_source, params)

    key, seed = module.provision_unit(unit_id)
    payload = mutation.mutate(code, seed)
    plaintext = payload_to_bytes(payload)

    nonce = crypto.new_nonce()
    # Bind the seal to the unit id so a unit can't be replayed under another id.
    aad = unit_id.encode("utf-8")
    ciphertext = crypto.seal(key, nonce, plaintext, aad=aad)

    return ProtectedUnit(
        unit_id=unit_id,
        entrypoint=entrypoint or unit_id,
        ciphertext=ciphertext,
        nonce=nonce,
        meta={"params": list(params), "ir_ops": len(payload["code"])},
    )
