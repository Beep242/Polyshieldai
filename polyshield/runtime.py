"""Layer 3 (orchestration): the secure runtime.

Given a ProtectedUnit and call inputs, the runtime drives the whole protected
call path and makes sure plaintext logic lives for exactly one execution:

    1. ask the secure module to authorize a decode   (policy + audit)
    2. hand the grant to the decoder to recover IR    (single-use key)
    3. run the IR in the sandboxed VM                  (decoded logic only)
    4. drop the decoded IR

The host that calls `invoke` learns the *result* of the proprietary logic,
never the logic itself.
"""

from __future__ import annotations

from .decoder import decode
from .representation import ProtectedUnit
from .secure_module import SecureModule
from . import vm


class SecureRuntime:
    def __init__(self, module: SecureModule, requester: str = "host"):
        self.module = module
        self.requester = requester

    def invoke(self, unit: ProtectedUnit, inputs: dict):
        grant = self.module.authorize_decode(unit.unit_id, self.requester)
        code = decode(self.module, unit, grant)
        try:
            return vm.run(code, inputs)
        finally:
            # Decoded plaintext does not outlive the call.
            del code
