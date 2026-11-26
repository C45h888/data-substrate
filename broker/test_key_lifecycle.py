from datetime import datetime, timedelta, timezone

import pytest

from keys.errors import CredentialDenied, CredentialNotFound
from keys.models import CredentialPrincipal, CredentialRequest
from keys.policy import validate_credential_row, validate_scopes
from keys.service import KeyLifecycleService


USER_ID = "00000000-0000-0000-0000-000000000001"
PROJECT_ID = "01M71YVC337C0NQQ9FY8B3NH2H"


class FakeLifecycleRepository:
    def __init__(self):
        self.projects = {PROJECT_ID: {"id": PROJECT_ID}}
        self.memberships = {(PROJECT_ID, USER_ID): {"membership_role": "owner"}}
        self.credentials = {}
        self.events = []

    def get_project(self, project_id):
        return self.projects.get(project_id)

    def get_active_membership(self, project_id, user_id):
        return self.memberships.get((project_id, user_id))

    def get_credential(self, credential_id):
        return self.credentials.get(credential_id)

    def create_credential(self, record):
        self.credentials[record["credential_id"]] = record
        return record

    def revoke_credential(self, credential_id, principal):
        row = self.credentials.get(credential_id)
        if not row or row.get("status") != "active":
            return False
        row["status"] = "revoked"
        row["revoked_at"] = datetime.now(timezone.utc)
        return True

    def record_event(self, event):
        self.events.append(event)


def request(kind="service", scopes=("service_read",), role="owner"):
    return CredentialRequest(
        project_id=PROJECT_ID,
        credential_kind=kind,
        scopes=scopes,
        principal=CredentialPrincipal(USER_ID, role),
    )


def issue_service(service, scopes=("service_read",)):
    return service.issue(request(scopes=scopes), authorization_source="operator")


def test_owner_can_issue_service_credential_and_secret_is_hashed():
    repository = FakeLifecycleRepository()
    service = KeyLifecycleService(repository)
    issued = issue_service(service)

    assert issued.credential_id.startswith("svc_")
    assert issued.secret is not None
    row = repository.credentials[issued.credential_id]
    assert row["secret_hash"] != issued.secret.encode()
    assert row["owner_user_id"] == USER_ID
    assert row["authorization_source"] == "operator"
    assert any(event["event"] == "created" for event in repository.events)


def test_non_owner_and_missing_membership_cannot_issue_via_nhost_jwt():
    service = KeyLifecycleService(FakeLifecycleRepository())

    with pytest.raises(CredentialDenied, match="owner_membership_required"):
        service.issue(request(role="member"), authorization_source="nhost_jwt")

    repository = FakeLifecycleRepository()
    repository.memberships.clear()
    with pytest.raises(CredentialDenied, match="active_owner_membership_required"):
        KeyLifecycleService(repository).issue(
            request(), authorization_source="nhost_jwt"
        )


def test_invalid_scope_combinations_are_denied():
    with pytest.raises(CredentialDenied, match="invalid_scopes_for_kind"):
        validate_scopes("public", ("service_read",))
    with pytest.raises(CredentialDenied, match="service_requires_service_read"):
        validate_scopes("service", ("service_write",))
    assert validate_scopes("service", ("service_read", "service_write")) == (
        "service_read",
        "service_write",
    )


def test_service_secret_is_hashed_and_never_stored_in_clear():
    repository = FakeLifecycleRepository()
    issued = issue_service(KeyLifecycleService(repository))
    stored = repository.credentials[issued.credential_id]["secret_hash"]
    assert issued.secret not in str(repository.credentials)
    assert len(stored) == 32


def test_expiry_is_stored_and_rejected_after_expiry():
    repository = FakeLifecycleRepository()
    request = CredentialRequest(
        project_id=PROJECT_ID,
        credential_kind="public",
        scopes=("public_read",),
        principal=CredentialPrincipal(USER_ID, "owner"),
        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
    )
    issued = KeyLifecycleService(repository).issue(request, authorization_source="operator")
    row = repository.credentials[issued.credential_id]
    row.update({"status": "active", "revoked_at": None})
    validate_credential_row(row)

    row["expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
    with pytest.raises(CredentialDenied, match="credential_expired"):
        validate_credential_row(row)


def test_revocation_records_event_and_is_idempotent():
    repository = FakeLifecycleRepository()
    service = KeyLifecycleService(repository)
    issued = issue_service(service)
    service.revoke(issued.credential_id, CredentialPrincipal(USER_ID, "owner"))
    assert repository.credentials[issued.credential_id]["status"] == "revoked"

    with pytest.raises(CredentialDenied, match="credential_not_active"):
        service.revoke(issued.credential_id, CredentialPrincipal(USER_ID, "owner"))
    assert len([event for event in repository.events if event["event"] == "revoked"]) == 1


def test_revocation_requires_owner_membership():
    repository = FakeLifecycleRepository()
    service = KeyLifecycleService(repository)
    issued = issue_service(service)
    principal = CredentialPrincipal(USER_ID, "member")
    with pytest.raises(CredentialDenied, match="owner_membership_required"):
        service.revoke(issued.credential_id, principal)


def test_missing_credential_is_not_found():
    service = KeyLifecycleService(FakeLifecycleRepository())
    with pytest.raises(CredentialNotFound):
        service.revoke("svc_missingcredential", CredentialPrincipal(USER_ID, "owner"))
