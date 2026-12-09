"""Self-contained tests. Run with:  python -m tests.test_roundtrip

No pytest dependency so the prototype stays stdlib-only. Exits non-zero on any
failure and prints a summary.
"""

from __future__ import annotations

import sys

from polyshield import crypto, mutation, vm
from polyshield.dsl import compile_source, CompileError
from polyshield.encoder import encode
from polyshield.representation import ProtectedUnit
from polyshield.runtime import SecureRuntime
from polyshield.secure_module import SecureModule, AuthorizationError


_failures = []


def check(name, cond):
    print(("  ok  " if cond else "FAIL  ") + name)
    if not cond:
        _failures.append(name)


def roundtrip(expr, params, inputs):
    module = SecureModule()
    unit = encode(module, "u", expr, params)
    return SecureRuntime(module).invoke(unit, inputs)


def main() -> int:
    print("arithmetic and branching")
    check("basic arithmetic", roundtrip("a * b + 1", ["a", "b"], {"a": 3, "b": 4}) == 13)
    check("conditional true branch",
          roundtrip("10 if x >= 5 else 0", ["x"], {"x": 9}) == 10)
    check("conditional false branch",
          roundtrip("10 if x >= 5 else 0", ["x"], {"x": 2}) == 0)
    check("min/max calls", roundtrip("max(a, min(b, 100))", ["a", "b"], {"a": 5, "b": 250}) == 100)
    check("short-circuit and (falsey kept)",
          roundtrip("(x > 0) and (y > 0)", ["x", "y"], {"x": -1, "y": 5}) is False)
    check("short-circuit or (truthy kept)",
          roundtrip("(x > 0) or (y > 0)", ["x", "y"], {"x": -1, "y": 5}) is True)

    print("security properties")
    module = SecureModule()
    unit = encode(module, "secret", "a + b", ["a", "b"])
    rt = SecureRuntime(module)

    tampered = ProtectedUnit(unit.unit_id, unit.entrypoint,
                             bytes([unit.ciphertext[0] ^ 1]) + unit.ciphertext[1:],
                             unit.nonce)
    try:
        rt.invoke(tampered, {"a": 1, "b": 2}); tamper_ok = False
    except crypto.IntegrityError:
        tamper_ok = True
    check("tampered ciphertext rejected", tamper_ok)

    try:
        rt.invoke(ProtectedUnit("nope", "nope", unit.ciphertext, unit.nonce),
                  {"a": 1, "b": 2}); auth_ok = False
    except AuthorizationError:
        auth_ok = True
    check("un-provisioned unit rejected", auth_ok)

    grant = module.authorize_decode("secret", "t")
    module.redeem(grant)
    try:
        module.redeem(grant); reuse_ok = False
    except AuthorizationError:
        reuse_ok = True
    check("grant is single-use", reuse_ok)

    print("compiler guards")
    try:
        compile_source("__import__('os').system('x')", []); rej = False
    except CompileError:
        rej = True
    check("disallowed syntax rejected", rej)
    try:
        compile_source("a + unknown", ["a"]); rej2 = False
    except CompileError:
        rej2 = True
    check("unknown parameter rejected", rej2)

    print("crypto (AEAD)")
    k = __import__("os").urandom(32)
    n = crypto.new_nonce()
    sealed = crypto.seal(k, n, b"secret payload", aad=b"ctx")
    check("seal/open round-trips", crypto.open_(k, n, sealed, aad=b"ctx") == b"secret payload")
    try:
        crypto.open_(k, n, bytes([sealed[0] ^ 1]) + sealed[1:], aad=b"ctx"); ct_ok = False
    except crypto.IntegrityError:
        ct_ok = True
    check("flipped ciphertext rejected", ct_ok)
    try:
        crypto.open_(k, n, sealed, aad=b"wrong"); aad_ok = False
    except crypto.IntegrityError:
        aad_ok = True
    check("wrong associated data rejected", aad_ok)
    print(f"  (backend: {crypto.AEAD_BACKEND})")

    print("per-build mutation")
    # The representation must differ every build but compute the same result.
    expr = "max(floor, base * units - loyalty_years * 2.0)"
    params = ["base", "units", "floor", "loyalty_years"]
    inputs_cases = [
        {"base": 10.0, "units": 5, "floor": 20.0, "loyalty_years": 0},
        {"base": 10.0, "units": 50, "floor": 20.0, "loyalty_years": 3},
        {"base": 2.0, "units": 1, "floor": 99.0, "loyalty_years": 40},
    ]

    m1 = SecureModule(); u1 = encode(m1, "u", expr, params)
    m2 = SecureModule(); u2 = encode(m2, "u", expr, params)
    rt1, rt2 = SecureRuntime(m1), SecureRuntime(m2)
    same_result = all(rt1.invoke(u1, c) == rt2.invoke(u2, c) for c in inputs_cases)
    check("two builds compute identical results", same_result)
    check("two builds differ in ciphertext", u1.ciphertext != u2.ciphertext)
    check("two builds differ in representation length" if u1.meta["ir_ops"] != u2.meta["ir_ops"]
          else "two builds differ (same length, different bytes)",
          u1.ciphertext != u2.ciphertext)

    # Mutation is deterministic given a seed (a build is reproducible)...
    code = compile_source(expr, params)
    check("same seed -> identical mutation",
          mutation.mutate(code, b"seed-A") == mutation.mutate(code, b"seed-A"))
    # ...but different across seeds.
    check("different seed -> different mutation",
          mutation.mutate(code, b"seed-A") != mutation.mutate(code, b"seed-B"))

    # Mutation is result-preserving against a direct canonical-IR run.
    demuted = mutation.demutate(mutation.mutate(code, b"seed-A"))
    equiv = True
    for c in inputs_cases:
        if vm.run(demuted, c) != vm.run(code, c):
            equiv = False
    check("mutated IR equals canonical IR on every input", equiv)
    # Mutation genuinely adds instructions (junk prologue / dead blocks / tail).
    check("mutation injects junk (longer than canonical)", len(demuted) > len(code))
    # The opcode vocabulary is remapped, not the canonical names.
    tokens = [tok for tok, _ in mutation.mutate(code, b"seed-A")["code"]]
    check("opcode vocabulary is remapped",
          all(t not in mutation.CANONICAL_OPS for t in tokens))

    print()
    if _failures:
        print(f"{len(_failures)} FAILED: {_failures}")
        return 1
    print("all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
