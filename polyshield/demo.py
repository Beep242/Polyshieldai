"""End-to-end demo: protect a proprietary formula and run it through all layers.

    python -m polyshield.demo

The 'sensitive logic' is a made-up proprietary pricing rule - the kind of thing
a company would not want an insider to read out of the binary. Watch the output:
the host only ever holds the opaque ProtectedUnit and gets back results, while
the secure module's audit log records every authorization.
"""

from __future__ import annotations

from . import crypto
from .encoder import encode
from .representation import ProtectedUnit
from .runtime import SecureRuntime
from .secure_module import SecureModule, AuthorizationError


# A stand-in "proprietary algorithm": a dynamic quote with volume discount,
# loyalty bonus, and a floor price. In a real deployment this is the IP you are
# trying to keep off the host in readable form.
PRICING_RULE = """
max(
    floor,
    base * units
    * (0.85 if units >= 100 else (0.95 if units >= 10 else 1.0))
    - (loyalty_years * 2.0)
)
"""
PARAMS = ["base", "units", "floor", "loyalty_years"]


def banner(title: str) -> None:
    print("\n" + title)
    print("-" * len(title))


def main() -> None:
    print(f"AEAD backend: {crypto.AEAD_BACKEND}")
    module = SecureModule()

    banner("Layer 1 - Encoder: source -> protected representation")
    unit = encode(module, "price_quote", PRICING_RULE, PARAMS, entrypoint="quote")
    print(f"  compiled to {unit.meta['ir_ops']} IR instructions")
    print(f"  ProtectedUnit the host holds (plaintext logic NOT present):")
    blob = unit.to_json()
    for line in blob.splitlines():
        print("    " + line)

    # Prove the host cannot read the logic without the secure module.
    banner("Host's view: what can be recovered without authorization?")
    print("  The host has only ciphertext + nonce. No key, no grant => no logic.")

    banner("Per-build mutation: encode the same source a second time")
    module2 = SecureModule()
    unit2 = encode(module2, "price_quote", PRICING_RULE, PARAMS, entrypoint="quote")
    print(f"  build #1 representation: {unit.meta['ir_ops']} instructions")
    print(f"  build #2 representation: {unit2.meta['ir_ops']} instructions")
    print(f"  ciphertexts differ: {unit.ciphertext != unit2.ciphertext}")
    print("  Same source, same results (shown below) -- but a different, freshly")
    print("  mutated representation sealed under a different off-host seed.")

    banner("Layers 2+3 - authorized decode and sandboxed execution")
    runtime = SecureRuntime(module, requester="billing-service")
    cases = [
        {"base": 10.0, "units": 5, "floor": 20.0, "loyalty_years": 0},
        {"base": 10.0, "units": 50, "floor": 20.0, "loyalty_years": 3},
        {"base": 10.0, "units": 500, "floor": 20.0, "loyalty_years": 10},
    ]
    for c in cases:
        result = runtime.invoke(unit, c)
        print(f"  quote({c}) = {result}")

    banner("Tamper check - flip one byte of the representation")
    tampered = ProtectedUnit.from_json(blob)
    tampered.ciphertext = bytes([tampered.ciphertext[0] ^ 0x01]) + tampered.ciphertext[1:]
    try:
        runtime.invoke(tampered, cases[0])
        print("  ERROR: tampered unit executed (should not happen)")
    except Exception as e:
        print(f"  rejected as expected: {type(e).__name__}: {e}")

    banner("Authorization check - decode an un-provisioned unit")
    try:
        runtime.invoke(
            ProtectedUnit("ghost", "ghost", unit.ciphertext, unit.nonce),
            cases[0],
        )
    except AuthorizationError as e:
        print(f"  rejected as expected: {e}")

    banner("Secure module audit log")
    for entry in module.audit_log:
        print(f"  {entry}")


if __name__ == "__main__":
    main()
