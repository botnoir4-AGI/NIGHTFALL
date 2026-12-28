"""Local principal and capability authorization for NIGHTFALL control surfaces.

This module is a reference gate, not a substitute for OS account isolation,
secret management, or enforcement at the host runtime.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    principal_id: str
    role: str
    capabilities: frozenset[str]
    active: bool = True


class AccessController:
    """Fail-closed allowlist. Wildcard grants are deliberately unsupported."""

    def __init__(self, principals: Iterable[Principal]):
        self._principals: dict[str, Principal] = {}
        for principal in principals:
            if not principal.principal_id or principal.principal_id in self._principals:
                raise ValueError("principal IDs must be non-empty and unique")
            if "*" in principal.capabilities:
                raise ValueError("wildcard capabilities are forbidden")
            self._principals[principal.principal_id] = principal

    def authorize(self, principal_id: str, capability: str) -> bool:
        principal = self._principals.get(principal_id)
        return bool(principal and principal.active and capability in principal.capabilities)

    def require(self, principal_id: str, capability: str) -> None:
        if not self.authorize(principal_id, capability):
            raise PermissionError(f"principal {principal_id!r} lacks capability {capability!r}")

    @classmethod
    def from_config(cls, config: dict) -> AccessController:
        if config.get("mode") != "allowlist":
            raise ValueError("access mode must explicitly be 'allowlist'")
        entries = config.get("principals")
        if not isinstance(entries, list) or not entries:
            raise ValueError("at least one principal must be configured")
        principals = []
        for item in entries:
            if not isinstance(item, dict) or not item.get("id") or not item.get("role"):
                raise ValueError("each principal requires id and role")
            caps = item.get("capabilities", [])
            if not isinstance(caps, list) or not all(isinstance(x, str) and x for x in caps):
                raise ValueError("capabilities must be a list of non-empty strings")
            principals.append(Principal(
                principal_id=item["id"], role=item["role"],
                capabilities=frozenset(caps), active=item.get("active", True) is True,
            ))
        return cls(principals)
