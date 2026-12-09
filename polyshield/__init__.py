"""PolyShield AI — prototype of an AI-native software protection platform.

Three layers, demonstrated locally:

    source code  --[encoder]-->  protected representation
                                        |
                 [secure runtime module] authorizes a decode
                                        |
    protected representation  --[decoder]-->  decoded logic  --[secure runtime]--> result

The encoder turns ordinary source into an unusual, encrypted "protected
representation". An authorized decoder can interpret it back into executable
logic, but only after the secure runtime module (a stub for a secure hardware
element) grants a short-lived, per-call authorization and hands over the key it
holds off-host. The runtime executes only the decoded sensitive logic and never
lets the full plaintext persist.

This is a concept prototype, not a security product. See README.md for what is
real, what is stubbed, and what a production system would do instead.
"""

__version__ = "0.0.1"
