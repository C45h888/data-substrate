from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


CREDENTIAL_KINDS = ("public", "service")
CREDENTIAL_EVENTS = ("created", "rotated", "revoked", "expired")
AUTHORIZATION_SOURCES = ("operator", "nhost_jwt")
LIFECYCLE_MEMBERSHIP_ROLES = ("owner",)

SCOPE_ROLES = {
    "public_read": "client_public",
    "service_read": "service_reader",
    "service_write": "service_writer",
}


@dataclass(frozen=True)
class CredentialPrincipal:
    user_id: str
    membership_role: str


@dataclass(frozen=True)
class CredentialRequest:
    project_id: str
    credential_kind: str
    scopes: tuple[str, ...]
    principal: CredentialPrincipal
    name: str | None = None
    expires_at: datetime | None = None


@dataclass(frozen=True)
class IssuedCredential:
    credential_id: str
    secret: str | None


