"""Layer 3a: the secure runtime module (stub for a secure hardware element).

In the real PolyShield design the root of trust lives on a discrete secure
processor (PCIe card / USB-C dongle / OEM module) that the host OS cannot fully
see. This class stands in for that element. It:

  * holds the unit key off-host (here: in-process memory the host "can't read"),
  * authorizes exactly one decode at a time via a short-lived, single-use grant,
  * records an append-only audit log of every authorization decision.

What is faithful to the design: the key never leaves the module except as a
per-call grant, authorizations are explicit and logged, and nothing here trusts
the host's claims. What is a stub: there is no real hardware isolation — a
process with enough privilege could read this memory. The point is to make the
*protocol* between layers concrete, not to provide isolation.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field


class AuthorizationError(Exception):
    """Raised when a decode is requested without a valid, current grant."""


@dataclass
class Grant:
    """A short-lived, single-use authorization to decode one unit."""

    unit_id: str
    key: bytes
    token: str
    expires_at: float
    used: bool = False


@dataclass
class SecureModule:
    """Off-host key holder and decode authorizer."""

    # unit_id -> key. A real module derives these from a key hierarchy
    # (DRK -> DIK -> MCK -> SCK) and never exposes them like this.
    _keys: dict = field(default_factory=dict)
    # unit_id -> per-build mutation seed. Held off-host like the key: the host
    # never sees it, so it cannot reproduce or undo the representation mutation.
    _seeds: dict = field(default_factory=dict)
    _audit: list = field(default_factory=list)
    grant_ttl_seconds: float = 5.0

    def provision_unit(self, unit_id: str) -> tuple:
        """Mint and store a fresh key and mutation seed for a unit. Both are
        returned to the encoder only at provisioning time; afterwards they live
        solely inside the module. The seed makes each build's representation
        unique (see mutation.py)."""
        key = os.urandom(32)
        seed = os.urandom(16)
        self._keys[unit_id] = key
        self._seeds[unit_id] = seed
        self._log("provision", unit_id, ok=True)
        return key, seed

    def authorize_decode(self, unit_id: str, requester: str) -> Grant:
        """Policy check happens here. This stub authorizes any provisioned unit;
        a real module would check device integrity, presence, org policy, and
        revocation before issuing a grant."""
        if unit_id not in self._keys:
            self._log("authorize", unit_id, ok=False, reason="unknown unit")
            raise AuthorizationError(f"no key provisioned for unit {unit_id!r}")
        grant = Grant(
            unit_id=unit_id,
            key=self._keys[unit_id],
            token=os.urandom(8).hex(),
            expires_at=time.monotonic() + self.grant_ttl_seconds,
        )
        self._log("authorize", unit_id, ok=True, requester=requester, token=grant.token)
        return grant

    def redeem(self, grant: Grant) -> bytes:
        """The decoder redeems a grant for the key. Single-use and time-boxed."""
        if grant.used:
            self._log("redeem", grant.unit_id, ok=False, reason="grant already used")
            raise AuthorizationError("grant already redeemed")
        if time.monotonic() > grant.expires_at:
            self._log("redeem", grant.unit_id, ok=False, reason="grant expired")
            raise AuthorizationError("grant expired")
        grant.used = True
        self._log("redeem", grant.unit_id, ok=True, token=grant.token)
        return grant.key

    def _log(self, action: str, unit_id: str, *, ok: bool, **extra) -> None:
        self._audit.append(
            {"t": round(time.monotonic(), 4), "action": action, "unit_id": unit_id,
             "ok": ok, **extra}
        )

    @property
    def audit_log(self) -> list:
        return list(self._audit)
