from __future__ import annotations

from .errors import CredentialDenied
from .models import CredentialRequest


KIND_ALLOWED_SCOPES = {
    "public": frozenset({"public_read"}),
    "service": frozenset({"service_read", "service_write"}),
}
KIND_DEFAULT_SCOPES = {
    "public": ("public_read",),
    "service": ("service_read",),
}

RUNTIME_OWNER_ROLES = ("owner",)


def validate_kind(kind: str) -> None:
    if kind not in KIND_ALLOWED_SCOPES:
        raise CredentialDenied("invalid_credential_kind")


def validate_scopes(kind: str, scopes: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    allowed = KIND_ALLOWED_SCOPES[kind]
    normalized = tuple(dict.fromkeys(scopes))
    if not normalized:
        normalized = KIND_DEFAULT_SCOPES[kind]
    if any(scope not in allowed for scope in normalized):
        raise CredentialDenied("invalid_scopes_for_kind")
    if kind == "public" and normalized != ("public_read",):
        raise CredentialDenied("invalid_scopes_for_kind")
    if kind == "service" and "service_read" not in normalized:
        raise CredentialDenied("service_requires_service_read")
    return normalized


def validate_issuer(principal, authorization_source: str) -> None:
    if authorization_source not in ("operator", "nhost_jwt"):
        raise CredentialDenied("invalid_authorization_source")
    if authorization_source == "nhost_jwt" and principal.membership_role != "owner":
        raise CredentialDenied("owner_membership_required")


def validate_credential_row(row) -> None:
    if row.get("status") != "active" or row.get("revoked_at") is not None:
        raise CredentialDenied("unknown_or_revoked_credential")
    expires_at = row.get("expires_at")
    if expires_at is not None and expires_at <= now_utc():
        raise CredentialDenied("credential_expired")


def now_utc():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


def validate_runtime_owner(owner_user_id: str) -> None:
    if not isinstance(owner_user_id, str) or not owner_user_id:
        raise CredentialDenied("owner_membership_inactive")

