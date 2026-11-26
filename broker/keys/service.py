from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from .errors import CredentialDenied, CredentialNotFound
from .models import LIFECYCLE_MEMBERSHIP_ROLES, CredentialPrincipal, CredentialRequest
from .policy import (
    validate_issuer,
    validate_kind,
    validate_runtime_owner,
    validate_scopes,
)


def generate_credential_id(kind: str) -> str:
    prefix = "pub" if kind == "public" else "svc"
    return prefix + "_" + secrets.token_urlsafe(18)


def generate_service_secret() -> str:
    return secrets.token_urlsafe(32)


def hash_secret(secret: str) -> bytes:
    return hashlib.sha256(secret.encode()).digest()


@dataclass(frozen=True)
class IssuedCredential:
    credential_id: str
    secret: str | None


class KeyLifecycleService:
    def __init__(self, repository):
        self.repository = repository

    def issue(
        self,
        request: CredentialRequest,
        *,
        authorization_source: str,
        now: datetime | None = None,
    ) -> IssuedCredential:
        validate_kind(request.credential_kind)
        scopes = validate_scopes(request.credential_kind, request.scopes)
        validate_issuer(request.principal, authorization_source)
        self._require_project(request.project_id)
        self._require_membership(request.project_id, request.principal)
        if request.expires_at is not None:
            reference = now or datetime.now(request.expires_at.tzinfo)
            if request.expires_at <= reference:
                raise CredentialDenied("invalid_expiry")

        secret = generate_service_secret() if request.credential_kind == "service" else None
        credential_id = generate_credential_id(request.credential_kind)
        row = self.repository.create_credential(
            {
                "credential_id": credential_id,
                "project_id": request.project_id,
                "credential_kind": request.credential_kind,
                "secret_hash": hash_secret(secret) if secret else None,
                "scopes": list(scopes),
                "created_by_user_id": request.principal.user_id,
                "owner_user_id": request.principal.user_id,
                "authorization_source": authorization_source,
                "name": request.name,
                "expires_at": request.expires_at,
                "status": "active",
                "revoked_at": None,
            }
        )
        self.repository.record_event(
            {
                "event": "created",
                "credential_id": credential_id,
                "actor_user_id": request.principal.user_id,
                "project_id": request.project_id,
                "authorization_source": authorization_source,
                "detail": ",".join(scopes),
            }
        )
        return IssuedCredential(credential_id=row["credential_id"], secret=secret)

    def revoke(
        self,
        credential_id: str,
        principal: CredentialPrincipal,
        *,
        authorization_source: str = "nhost_jwt",
    ) -> None:
        row = self.repository.get_credential(credential_id)
        if not row:
            raise CredentialNotFound("credential_not_found")
        validate_issuer(principal, authorization_source)
        self._require_project(row["project_id"])
        self._require_membership(row["project_id"], principal)
        if not self.repository.revoke_credential(
            credential_id,
            {
                "credential_id": credential_id,
                "project_id": row["project_id"],
                "user_id": principal.user_id,
            },
        ):
            raise CredentialDenied("credential_not_active")
        self.repository.record_event(
            {
                "event": "revoked",
                "credential_id": credential_id,
                "actor_user_id": principal.user_id,
                "project_id": row["project_id"],
                "authorization_source": authorization_source,
            }
        )

    def _require_project(self, project_id: str) -> None:
        if not self.repository.get_project(project_id):
            raise CredentialDenied("project_not_found")

    def _require_membership(
        self, project_id: str, principal: CredentialPrincipal
    ) -> None:
        membership = self.repository.get_active_membership(project_id, principal.user_id)
        if (
            not membership
            or membership.get("membership_role") not in LIFECYCLE_MEMBERSHIP_ROLES
            or membership.get("membership_role") != principal.membership_role
        ):
            raise CredentialDenied("active_owner_membership_required")

    def validate_runtime_membership(self, row: Mapping[str, Any]) -> None:
        owner_user_id = row.get("owner_user_id")
        if not owner_user_id:
            return
        validate_runtime_owner(owner_user_id)
        membership = self.repository.get_active_membership(row["project_id"], owner_user_id)
        if (
            not membership
            or membership.get("membership_role") not in LIFECYCLE_MEMBERSHIP_ROLES
        ):
            raise CredentialDenied("owner_membership_inactive")
