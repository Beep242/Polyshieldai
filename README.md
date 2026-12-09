# PolyShield AI — prototype

A minimal, runnable prototype of **PolyShield AI**, an AI-native software
protection platform. It demonstrates the three-layer concept end to end:

1. **Encoder** — an AI transforms ordinary source code into an unusual,
   encrypted *protected representation*.
2. **Authorized decoder** — interprets that representation back into executable
   logic, but only with authorization.
3. **Secure runtime** — executes only the decoded sensitive logic, backed by a
   secure hardware module that holds the keys off-host.

The host that runs protected software only ever holds an opaque blob and gets
back *results*; it never holds the proprietary logic in readable form.

## Run it

Pure Python standard library, no dependencies, Python 3.10+.

```powershell
python -m polyshield.demo
```

```powershell
python -m tests.test_roundtrip
```

The demo protects a made-up proprietary pricing formula, runs three queries
through all three layers, then shows the tamper check and the authorization
check rejecting bad inputs, and prints the secure module's audit log.

## How the layers map to the code

| Layer | Concept | Files |
|---|---|---|
| 1 | Source → unusual protected representation | `polyshield/dsl.py` (lower to stack IR), `polyshield/encoder.py` (seal it) |
| 2 | Authorized decoder interprets the representation | `polyshield/decoder.py` |
| 3 | Secure runtime executes only decoded logic | `polyshield/runtime.py`, `polyshield/vm.py` |
| — | Secure hardware module (key holder + authorizer) | `polyshield/secure_module.py` |
| — | Opaque representation + AEAD | `polyshield/representation.py`, `polyshield/crypto.py`, `polyshield/codec.py` |

The protected representation is a flat, stack-based instruction list
(`PUSH`/`LOAD`/`BINOP`/`JMPF`/…) — deliberately unlike the source it came from —
that is then AEAD-sealed under a key only the secure module holds. The decoder
must redeem a short-lived, single-use grant from the module to get the key, and
the runtime runs the decoded instructions in a tiny sandboxed VM with no I/O,
no imports, and no attribute access.

## What is real vs. stubbed

**Real in this prototype**

- A full encode → authorize → decode → execute pipeline that runs.
- Source is genuinely lowered into a different representation (stack IR) and
  executed from that representation, not from the original source.
- Encrypt-then-MAC sealing with integrity checking (tampering is detected).
- Per-call authorization that is single-use, time-boxed, and audit-logged.
- A sandboxed executor whose entire attack surface is one small file.

**Stubbed / stand-ins (do not use for real protection)**

- **The "AI" transform is deterministic, not a model.** The encoder lowers a
  restricted expression to stack IR. In the real design this is where a learned,
  per-build-mutated, far-less-legible representation would be produced.
- **The secure module is in-process memory, not hardware.** There is no real
  isolation; a privileged process could read the keys. It stands in for the
  secure element (PCIe card / USB-C dongle / OEM module) so the *protocol*
  between layers is concrete.
- **Crypto is a stdlib stand-in** (SHA-256 CTR keystream + HMAC), not a vetted
  AEAD. Production would use AES-256-GCM or ChaCha20-Poly1305 in the hardware
  module. See the warning in `polyshield/crypto.py`.
- **The protected logic is a small expression DSL**, not arbitrary code.

## Assumptions I made (please redirect if any are wrong)

The request was just "start work on PolyShield AI" and you were away, so I made
these calls to get something concrete running:

1. **This is the AI obfuscator side, not the hardware side.** The existing
   `E:\Poly-Gaurd` repo is the hardware/firmware appliance ("PolyShield
   Guardian"), and its own `CLAUDE.md` says the PolyShield *obfuscator* is a
   separate repo. The project topic here describes the AI encoder/decoder/
   runtime concept, so I built that as a new, separate prototype.
2. **This empty repo (`E:\polyshieldai`,
   `github.com/Beep242/Polyshieldai.git`) is the intended home for it.** It was
   already git-initialized with that remote and had no commits.
3. **Python for a fast, dependency-free, readable demo.** Your other PolyShield
   work is Rust/TS; if you want this prototype in Rust (or merged into the
   Guardian workspace), say so and I'll port it.
4. **I did not commit or push anything.** Everything is local, on `main`,
   uncommitted, per the "keep it local" guidance. Tell me if you want it
   committed to the dev branch and a draft PR opened.

## Likely next steps

- Swap the deterministic lowering for a real model-driven transform and/or
  per-build mutation (ties into Guardian's `polyshield-mutation` idea).
- Replace the stdlib crypto with a real AEAD and move key custody into an actual
  secure element or TEE.
- Widen the DSL, or support protecting real compiled functions instead of a
  toy expression language.
- Decide whether this lives standalone or inside the `Poly-Gaurd` host
  workspace.
