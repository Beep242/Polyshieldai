"""Layer 1 (back half): per-build mutation of the protected representation.

The DSL compiles sensitive logic into a canonical stack IR (dsl.py). That IR is
the *same* every time for the same source, which makes it a poor protected
representation on its own: two builds of the same product would ship an
identical blob, and the opcode vocabulary (PUSH/LOAD/BINOP/...) is fixed and
well known. This module is where "an AI transforms code into an *unusual*
representation" actually bites — it rewrites the canonical IR into a form that
is different on every build while computing exactly the same result.

Two mutations are applied, both driven by a per-unit seed that the secure module
mints and holds off-host (secure_module.py). Because the seed is a secret the
host never sees, the host cannot reproduce or undo the mutation; only an
authorized decode recovers a runnable program.

  1. Opcode-vocabulary remap. Every canonical opcode is renamed to a random
     per-build token. The sealed payload carries the inverse map so an
     authorized decoder can translate the tokens back; nothing outside the
     secure module's key domain ever sees it.

  2. Junk + opaque-predicate injection. A net-zero junk prologue and an
     always-skipped dead block are woven in, and a dead tail is appended past
     the RET. None of it changes the result (the prologue is stack-neutral, the
     dead block is guarded by a constant-false predicate, the tail is after
     RET), but it changes the shape and length of the representation per build.

In production this is where a learned, far-less-legible, per-build-mutated
representation would live. The transforms here are deterministic given the seed
(so a build is reproducible) but random across seeds (so builds differ), and
every one is provably result-preserving — see each helper's comment.
"""

from __future__ import annotations

import random


PAYLOAD_VERSION = 2

# The full canonical instruction set (see dsl.py / vm.py). The whole vocabulary
# is remapped every build, not just the opcodes a given program happens to use,
# so the token set never leaks which instructions are present.
CANONICAL_OPS = [
    "PUSH", "LOAD", "POP", "BINOP", "CMP", "NOT", "CALL",
    "JMP", "JMPF", "JMPF_KEEP", "JMPT_KEEP", "RET",
]

# Opcodes whose argument is an absolute instruction index; their targets must be
# relocated when instructions are inserted ahead of the real program.
_JUMP_OPS = frozenset({"JMP", "JMPF", "JMPF_KEEP", "JMPT_KEEP"})


def _opcode_tokens(rng: random.Random) -> dict:
    """Assign every canonical opcode a unique random token for this build."""
    tokens = set()
    mapping = {}
    for op in CANONICAL_OPS:
        while True:
            tok = "%06x" % rng.randrange(16 ** 6)
            if tok not in tokens:
                break
        tokens.add(tok)
        mapping[op] = tok
    return mapping


def _safe_junk(rng: random.Random, n_pairs: int) -> list:
    """A stack-neutral instruction run: n_pairs of (PUSH k, POP).

    Pushes then immediately pops, so the stack depth is identical before and
    after. Safe to execute (the prologue) and safe even if somehow reached (the
    dead blocks), which keeps the mutation robust against an off-by-one.
    """
    junk = []
    for _ in range(n_pairs):
        junk.append(("PUSH", rng.randint(-9999, 9999)))
        junk.append(("POP", None))
    return junk


def mutate(code: list, seed: bytes) -> dict:
    """Rewrite canonical IR `code` into a per-build-unique sealed payload.

    Returns a JSON-serializable payload dict: an inverse opcode map plus the
    mutated, tokenized instruction list. `demutate` inverts it to runnable IR.
    """
    rng = random.Random(seed)

    # --- Build the instruction prefix that runs before the real program ------
    prefix: list = []
    prefix += _safe_junk(rng, rng.randint(2, 6))          # net-zero prologue

    # Opaque predicate: push a constant-false value, then JMPF over a dead block
    # straight to the real program. JMPF pops and jumps when the top is falsey;
    # 0 is always falsey, so the dead block is never executed — but a reader
    # cannot see that without constant-folding the guard.
    guard_ip = len(prefix)
    prefix.append(("PUSH", 0))
    prefix.append(("JMPF", None))                         # target patched below
    prefix += _safe_junk(rng, rng.randint(1, 4))          # dead block (skipped)

    real_start = len(prefix)
    prefix[guard_ip + 1] = ("JMPF", real_start)           # skip to real program

    # --- Relocate the real program's internal jump targets by the prefix size -
    shifted: list = []
    for op, arg in code:
        if op in _JUMP_OPS and arg is not None:
            shifted.append((op, arg + real_start))
        else:
            shifted.append((op, arg))

    # Dead tail: unreachable, sits past the program's single RET.
    tail = _safe_junk(rng, rng.randint(1, 4))

    full = prefix + shifted + tail

    # --- Tokenize the opcode vocabulary --------------------------------------
    tok_of = _opcode_tokens(rng)
    inverse = {tok: op for op, tok in tok_of.items()}
    tokenized = [[tok_of[op], arg] for op, arg in full]

    return {"v": PAYLOAD_VERSION, "om": inverse, "code": tokenized}


def demutate(payload: dict) -> list:
    """Invert `mutate`: translate tokens back to canonical IR ready for the VM.

    Junk instructions are left in place deliberately — they are result-neutral,
    so the VM runs the prologue (net zero), skips the guarded dead block, and
    never reaches the tail. Stripping them is unnecessary and would be one more
    thing to get wrong.
    """
    version = payload.get("v")
    if version != PAYLOAD_VERSION:
        raise ValueError(f"unsupported payload version {version!r}")
    inverse = payload["om"]
    code = []
    for tok, arg in payload["code"]:
        op = inverse.get(tok)
        if op is None:
            raise ValueError("payload references an unknown opcode token")
        # CALL's argument is a (name, argc) pair; JSON round-trips it as a list.
        code.append((op, tuple(arg) if isinstance(arg, list) else arg))
    return code
