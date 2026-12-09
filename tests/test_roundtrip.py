"""Self-contained tests. Run with:  python -m tests.test_roundtrip

No pytest dependency so the prototype stays stdlib-only. Exits non-zero on any
failure and prints a summary.
"""

from __future__ import annotations

import sys

from polyshield import crypto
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

    print()
    if _failures:
        print(f"{len(_failures)} FAILED: {_failures}")
        return 1
    print("all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
