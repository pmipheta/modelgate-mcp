from __future__ import annotations

import hashlib
import secrets
from contextvars import ContextVar
from dataclasses import dataclass

from modelgate_mcp.errors import AuthError, InvalidInputError

ROLES = ("viewer", "operator", "approver", "admin")
ROLE_RANK = {"viewer": 0, "operator": 1, "approver": 2, "admin": 3}


@dataclass(frozen=True, slots=True)
class Principal:
    token_id: str
    name: str
    role: str

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


principal_var: ContextVar[Principal | None] = ContextVar("modelgate_principal", default=None)


def role_at_least(role: str, minimum: str) -> bool:
    if role not in ROLE_RANK or minimum not in ROLE_RANK:
        return False
    return ROLE_RANK[role] >= ROLE_RANK[minimum]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token() -> str:
    return "mg_" + secrets.token_urlsafe(32)


def current_principal() -> Principal | None:
    return principal_var.get()


def require_principal(principal: Principal | None, minimum: str = "viewer") -> Principal:
    if principal is None:
        raise AuthError("A valid bearer token is required")
    if principal.role not in ROLE_RANK:
        raise InvalidInputError(f"unknown role {principal.role!r}")
    if not role_at_least(principal.role, minimum):
        from modelgate_mcp.errors import PermissionDeniedError

        raise PermissionDeniedError(
            f"role {principal.role!r} lacks required role {minimum!r} for this operation"
        )
    return principal
