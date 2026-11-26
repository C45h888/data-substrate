import hashlib
import json
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app import HASURA_CLAIMS, Settings, create_app
PROJECT_ID = "01M71YVC337C0NQQ9FY8B3NH2H"
USER_ID = "00000000-0000-0000-0000-000000000001"


class FakeRepository:
    def __init__(self):
        self.rows = {}

    def get(self, credential_id):
        return self.rows.get(credential_id)


class FakeLifecycleRepository:
    def __init__(self):
        self.projects = {PROJECT_ID: {"id": PROJECT_ID}}
        self.memberships = {}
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
        row["revoked_at"] = "now"
        return True

    def record_event(self, event):
        self.events.append(event)


class RecordingAudit:
    def __init__(self):
        self.events = []

    def record(self, decision, credential_id=None, role=None, jti=None, detail=None):
        self.events.append(
            {
                "decision": decision,
                "credential_id": credential_id,
                "role": role,
                "jti": jti,
                "detail": detail,
            }
        )


def setup_client(membership_role="owner"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    settings = Settings(
        database_url="unused",
        auth_url="http://auth:4000/v1",
        issuer="https://api.888intelligence.org/broker",
        audience="hasura",
        private_key_file="unused",
        public_key_file="unused",
    )
    repo = FakeRepository()
    lifecycle = FakeLifecycleRepository()
    audit = RecordingAudit()
    lifecycle.memberships[(PROJECT_ID, USER_ID)] = {
        "membership_role": membership_role
    }
    app = create_app(
        settings,
        repo,
        auth_verify=lambda _token: True,
        private_key=private,
        public_key=public,
        audit=audit,
        lifecycle_repository=lifecycle,
    )
    client = TestClient(app)
    return client, repo, lifecycle, audit, private


def nhost_token(user_id=USER_ID, default_role="user"):
    return jwt.encode(
        {
            "sub": user_id,
            "exp": int(time.time()) + 60,
            HASURA_CLAIMS: {
                "x-hasura-user-id": user_id,
                "x-hasura-default-role": default_role,
                "x-hasura-allowed-roles": [default_role],
            },
        },
        "test-key-with-at-least-thirty-two-bytes",
        algorithm="HS256",
    )


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_nhost_owner_can_issue_service_credential_once():
    client, repo, lifecycle, audit, private = setup_client()
    response = client.post(
        "/v1/credentials",
        headers=auth_headers(nhost_token()),
        json={
            "project_id": PROJECT_ID,
            "credential_kind": "service",
            "scopes": ["service_read", "service_write"],
        },
    )
    assert response.status_code == 200
    result = response.json()
    assert result["credential_id"].startswith("svc_")
    assert result["secret"] is not None
    row = lifecycle.credentials[result["credential_id"]]
    assert row["secret_hash"] == hashlib.sha256(result["secret"].encode()).digest()
    assert row["authorization_source"] == "nhost_jwt"
    assert audit.events == []


def test_non_owner_cannot_issue_credential():
    client, _repo, _lifecycle, audit, _private = setup_client(membership_role="member")
    response = client.post(
        "/v1/credentials",
        headers=auth_headers(nhost_token()),
        json={"project_id": PROJECT_ID, "credential_kind": "service"},
    )
    assert response.status_code == 401
    assert any(
        event["detail"] == "active_owner_membership_required" for event in audit.events
    )


def test_invalid_token_is_denied():
    client, _repo, _lifecycle, _audit, _private = setup_client()
    response = client.post(
        "/v1/credentials",
        headers=auth_headers("not-a-jwt"),
        json={"project_id": PROJECT_ID, "credential_kind": "service"},
    )
    assert response.status_code == 401


def test_invalid_scope_is_denied():
    client, _repo, _lifecycle, audit, _private = setup_client()
    response = client.post(
        "/v1/credentials",
        headers=auth_headers(nhost_token()),
        json={
            "project_id": PROJECT_ID,
            "credential_kind": "service",
            "scopes": ["service_write"],
        },
    )
    assert response.status_code == 401
    assert any(event["detail"] == "service_requires_service_read" for event in audit.events)


def test_owner_can_revoke_issued_credential():
    client, _repo, lifecycle, _audit, _private = setup_client()
    issued = client.post(
        "/v1/credentials",
        headers=auth_headers(nhost_token()),
        json={"project_id": PROJECT_ID, "credential_kind": "service"},
    ).json()
    response = client.delete(
        f"/v1/credentials/{issued['credential_id']}",
        headers=auth_headers(nhost_token()),
    )
    assert response.status_code == 200
    assert lifecycle.credentials[issued["credential_id"]]["status"] == "revoked"
    assert any(event["event"] == "revoked" for event in lifecycle.events)


def test_member_cannot_revoke_credential():
    client, _repo, lifecycle, audit, _private = setup_client(membership_role="member")
    issued = client.post(
        "/v1/credentials",
        headers=auth_headers(nhost_token(USER_ID)),
        json={"project_id": PROJECT_ID, "credential_kind": "service"},
    )
    assert issued.status_code == 401
    credential_id = "svc_abcdefghijk1234"
    lifecycle.credentials[credential_id] = {
        "credential_id": credential_id,
        "project_id": PROJECT_ID,
        "status": "active",
    }
    response = client.delete(
        f"/v1/credentials/{credential_id}",
        headers=auth_headers(nhost_token()),
    )
    assert response.status_code == 401
    assert lifecycle.credentials[credential_id]["status"] == "active"
