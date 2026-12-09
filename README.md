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

Python 3.10+. Runs on the standard library alone. Optionally
`pip install -r requirements.txt` (the `cryptography` package) to upgrade the
AEAD from the stdlib stand-in to AES-256-GCM automatically — nothing else
depends on it.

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
| 1 | Source → unusual protected representation | `polyshield/dsl.py` (lower to stack IR), `polyshield/mutation.py` (per-build mutate), `polyshield/encoder.py` (seal it) |
| 2 | Authorized decoder interprets the representation | `polyshield/decoder.py` |
| 3 | Secure runtime executes only decoded logic | `polyshield/runtime.py`, `polyshield/vm.py` |
| — | Secure hardware module (key holder + authorizer) | `polyshield/secure_module.py` |
| — | Opaque representation + AEAD | `polyshield/representation.py`, `polyshield/crypto.py`, `polyshield/codec.py` |

The protected representation is a flat, stack-based instruction list
(`PUSH`/`LOAD`/`BINOP`/`JMPF`/…) — deliberately unlike the source it came from —
that is then *mutated per build* (randomized opcode vocabulary, injected junk and
opaque-predicate dead code) and AEAD-sealed under a key only the secure module
holds. The mutation is driven by a per-unit seed the module mints and keeps
off-host, so every build ships a different blob for the same source. The decoder
must redeem a short-lived, single-use grant from the module to get the key, and
the runtime runs the decoded instructions in a tiny sandboxed VM with no I/O,
no imports, and no attribute access.

## What is real vs. stubbed

**Real in this prototype**

- A full encode → authorize → decode → execute pipeline that runs.
- Source is genuinely lowered into a different representation (stack IR) and
  executed from that representation, not from the original source.
- The representation is **mutated per build** from a module-held seed — a
  randomized opcode vocabulary plus result-neutral junk/opaque-predicate
  injection — so two builds of the same source ship different blobs while
  computing identical results. Every mutation is provably result-preserving and
  covered by tests (`polyshield/mutation.py`).
- Authenticated encryption with integrity checking (tampering is detected):
  AES-256-GCM when `cryptography` is installed, a stdlib encrypt-then-MAC
  stand-in otherwise. `crypto.AEAD_BACKEND` reports which is active.
- Per-call authorization that is single-use, time-boxed, and audit-logged.
- A sandboxed executor whose entire attack surface is one small file.

**Stubbed / stand-ins (do not use for real protection)**

- **The transform is rule-based, not a learned model.** The encoder lowers a
  restricted expression to stack IR and mutates it per build with hand-written
  rules. It is no longer identical across builds, but in the real design this is
  where a *learned*, far-less-legible representation would be produced.
- **The secure module is in-process memory, not hardware.** There is no real
  isolation; a privileged process could read the keys. It stands in for the
  secure element (PCIe card / USB-C dongle / OEM module) so the *protocol*
  between layers is concrete.
- **Crypto runs in host-visible code, not in hardware.** With `cryptography`
  installed the seal is real AES-256-GCM; without it, a stdlib encrypt-then-MAC
  stand-in (SHA-256 CTR + HMAC — do not rely on it for real protection). Either
  way, in production the AEAD and the keys would live inside the secure hardware
  module, never in host code. See the note in `polyshield/crypto.py`.
- **The protected logic is a small expression DSL**, not arbitrary code.

## Design decisions & context

1. **This is the AI obfuscator side, not the hardware side.** `E:\Poly-Gaurd`
   is the hardware/firmware appliance ("PolyShield Guardian"); the main
   `E:\Code-Cove` repo is the Rust source obfuscator (`shield`). This repo is
   the AI encoder/decoder/runtime concept from the project topic, built as its
   own prototype.
2. **Python, for a readable, near-dependency-free demo.** The rest of PolyShield
   is Rust/TS. If this should be ported to Rust or surfaced inside the main
   PolyShield GUI as a tab, that's a cross-language step not yet taken — see the
   project thread.
3. **Still a concept prototype.** The transform is rule-based (not a learned
   model) and the secure module is in-process memory (not real hardware); see
   "What is real vs. stubbed" above.

## Likely next steps

- Swap the rule-based transform for a real model-driven one (per-build mutation
  is now implemented in `polyshield/mutation.py`; the learned-representation step
  is the remaining gap — ties into Guardian's `polyshield-mutation` idea).
- Move key custody and the AEAD itself into an actual secure element or TEE
  (AES-256-GCM is wired up via `cryptography`, but it still runs in host-visible
  code here).
- Widen the DSL, or support protecting real compiled functions instead of a
  toy expression language.
- Decide whether this lives standalone or inside the `Poly-Gaurd` host
  workspace.
