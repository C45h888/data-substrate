"""Black-box auth simulation executed inside the Docker runtime.

The simulator is a normal client of Auth, broker, and Hasura. It never imports
broker code and never prints tokens, passwords, or secrets.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

import httpx
import jwt
import psycopg


HASURA_CLAIMS = "https://hasura.io/jwt/claims"
RUN_ID = "auth-sim-" + uuid.uuid4().hex[:8]


@dataclass(frozen=True)
class Settings:
    broker_base_url: str
    hasura_graphql_url: str
    auth_base_url: str
    database_dsn: str
    project_id: str
    owner_email: str
    owner_password: str
    member_email: str = ""
    member_password: str = ""
    hasura_admin_secret: str = ""
    broker_down_test: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            broker_base_url=os.environ.get("SIM_BROKER_BASE_URL", "http://credential-broker:8000").rstrip("/"),
            hasura_graphql_url=os.environ.get("SIM_HASURA_GRAPHQL_URL", "http://graphql:8080/v1/graphql"),
            auth_base_url=os.environ.get("SIM_AUTH_BASE_URL", "http://auth:4000/v1").rstrip("/"),
            database_dsn=os.environ["SIM_DATABASE_DSN"],
            project_id=os.environ["SIM_PROJECT_ID"],
            owner_email=os.environ["SIM_OWNER_EMAIL"],
            owner_password=os.environ["SIM_OWNER_PASSWORD"],
            member_email=os.getenv("SIM_MEMBER_EMAIL", ""),
            member_password=os.getenv("SIM_MEMBER_PASSWORD", ""),
            hasura_admin_secret=os.getenv("SIM_HASURA_ADMIN_SECRET", ""),
            broker_down_test=os.getenv("SIM_BROKER_DOWN_TEST", "false").lower() == "true",
        )


class Matrix:
    def __init__(self) -> None:
        self.results: list[dict[str, Any]] = []
        self.started_at = time.time()

    def record(self, name: str, passed: bool, *, mandatory: bool = True, detail: str | None = None) -> bool:
        result = {"name": name, "ok": bool(passed), "mandatory": mandatory, "detail": detail}
        self.results.append(result)
        print(("PASS" if passed else "FAIL") + " " + name + (f"; {detail}" if detail else ""), flush=True)
        return result["ok"]

    def check(self, name: str, operation: Callable[[], Any], *, mandatory: bool = True) -> Any:
        try:
            value = operation()
            passed = bool(value)
            return self.record(name, passed, mandatory=mandatory)
        except Exception as exc:
            detail = f"{type(exc).__name__}: {str(exc).splitlines()[0][:180]}"
            self.record(name, False, mandatory=mandatory, detail=detail)
            return False

    def summary(self) -> dict[str, Any]:
        failed = [result for result in self.results if not result["ok"]]
        mandatory_failed = [result for result in failed if result["mandatory"]]
        return {
            "run_id": RUN_ID,
            "duration_seconds": round(time.time() - self.started_at, 3),
            "total": len(self.results),
            "passed": len(self.results) - len(failed),
            "failed": len(failed),
            "mandatory_failed": len(mandatory_failed),
            "results": self.results,
        }


class Simulation:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.http = httpx.Client(timeout=10.0)
        self.matrix = Matrix()
        self.owner_token: str | None = None
        self.member_token: str | None = None
        self.service_credential_id: str | None = None
        self.service_secret: str | None = None
        self.public_credential_id: str | None = None
        self.service_token: str | None = None
        self.public_token: str | None = None

    def run(self) -> int:
        self.preflight()
        self.identity()
        self.issuance()
        self.exchange_and_claims()
        self.hasura_enforcement()
        self.audit()
        self.cleanup()
        report = self.matrix.summary()
        print(json.dumps(report, indent=2), flush=True)
        return 1 if report["mandatory_failed"] else 0

    def preflight(self) -> None:
        self.matrix.check("health_broker", lambda: self.http.get(self.settings.broker_base_url + "/healthz").status_code == 200)
        self.matrix.check("health_hasura", lambda: self.http.get(self.settings.hasura_graphql_url.rsplit("/v1/graphql", 1)[0] + "/healthz").status_code == 200)
        self.matrix.check("health_auth", lambda: self.http.get(self.settings.auth_base_url + "/healthz").status_code == 200)
        self.matrix.check("jwks_available", lambda: bool(self.http.get(self.settings.broker_base_url + "/.well-known/jwks.json").json().get("keys")))
        self.matrix.check("schema_required_tables", self._required_tables_exist)

    def _required_tables_exist(self) -> bool:
        with psycopg.connect(self.settings.database_dsn, connect_timeout=3) as conn:
            rows = conn.execute(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema='platform'
                  AND table_name IN ('api_credentials','credential_decisions','credential_events')
                """
            ).fetchall()
            return len(rows) == 3

    def signin(self, email: str, password: str) -> httpx.Response:
        return self.http.post(
            self.settings.auth_base_url + "/signin/emailpassword",
            json={"email": email, "password": password},
        )

    def identity(self) -> None:
        response = self.signin(self.settings.owner_email, self.settings.owner_password)
        self.owner_token = response.json().get("accessToken") if response.status_code == 200 else None
        self.matrix.check("nhost_owner_signin", response.status_code == 200 and bool(self.owner_token))
        if self.owner_token:
            self.matrix.check(
                "nhost_owner_claims",
                self._has_user_identity(self.owner_token),
            )
        self.matrix.check(
            "invalid_jwt_denied",
            lambda: self.http.post(
                self.settings.broker_base_url + "/internal/hasura-auth",
                json={"headers": {"Authorization": "Bearer not-a-jwt"}},
            ).status_code == 401,
        )
        if self.settings.member_email and self.settings.member_password:
            member_response = self.signin(self.settings.member_email, self.settings.member_password)
            self.member_token = member_response.json().get("accessToken") if member_response.status_code == 200 else None
            self.matrix.check("nhost_member_signin", member_response.status_code == 200 and bool(self.member_token))

    def _has_user_identity(self, token: str) -> bool:
        claims = jwt.decode(token, options={"verify_signature": False})
        namespace = claims.get(HASURA_CLAIMS, {})
        return isinstance(namespace, dict) and namespace.get("x-hasura-default-role") == "user" and bool(namespace.get("x-hasura-user-id"))

    def issue_credential(self, token: str, body: dict[str, Any]) -> httpx.Response:
        return self.http.post(
            self.settings.broker_base_url + "/v1/credentials",
            headers={"Authorization": f"Bearer {token}"},
            json=body,
        )

    def issuance(self) -> None:
        expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 900))
        response = self.issue_credential(
            self.owner_token or "",
            {
                "project_id": self.settings.project_id,
                "credential_kind": "service",
                "scopes": ["service_read", "service_write"],
                "name": RUN_ID,
                "expires_at": expires_at,
            },
        )
        body = response.json() if response.status_code == 200 else {}
        self.service_credential_id = body.get("credential_id")
        self.service_secret = body.get("secret")
        self.matrix.check("owner_issue_service_key", response.status_code == 200 and bool(self.service_credential_id and self.service_secret))

        public_response = self.issue_credential(
            self.owner_token or "",
            {
                "project_id": self.settings.project_id,
                "credential_kind": "public",
                "name": RUN_ID + "-public",
            },
        )
        public_body = public_response.json() if public_response.status_code == 200 else {}
        self.public_credential_id = public_body.get("credential_id")
        self.matrix.check("owner_issue_public_key", public_response.status_code == 200 and bool(self.public_credential_id))

        invalid_scope = self.issue_credential(
            self.owner_token or "",
            {
                "project_id": self.settings.project_id,
                "credential_kind": "service",
                "scopes": ["service_write"],
            },
        )
        self.matrix.check("invalid_scope_issuance_denied", invalid_scope.status_code == 401)
        if self.member_token:
            non_owner = self.issue_credential(
                self.member_token,
                {"project_id": self.settings.project_id, "credential_kind": "service"},
            )
            self.matrix.check("non_owner_issuance_denied", non_owner.status_code == 401)

    def exchange(self, body: dict[str, Any]) -> httpx.Response:
        return self.http.post(self.settings.broker_base_url + "/v1/token", json=body)

    def exchange_and_claims(self) -> None:
        if not self.service_credential_id or not self.service_secret:
            self.matrix.record("service_exchange", False, detail="credential unavailable")
            return
        response = self.exchange(
            {
                "key_id": self.service_credential_id,
                "key_secret": self.service_secret,
                "scope": "service_read",
            }
        )
        self.service_token = response.json().get("access_token") if response.status_code == 200 else None
        self.matrix.check("service_exchange", response.status_code == 200 and bool(self.service_token))
        self.matrix.check("wrong_secret_denied", self.exchange({"key_id": self.service_credential_id, "key_secret": "x" * 40}).status_code == 401)

        if self.public_credential_id:
            response = self.exchange({"key_id": self.public_credential_id})
            self.public_token = response.json().get("access_token") if response.status_code == 200 else None
            self.matrix.check("public_exchange", response.status_code == 200 and bool(self.public_token))

        if self.service_token:
            self.matrix.check("service_claims_valid", self._claims_valid(self.service_token, "service_read", "service_reader"))
        if self.public_token:
            self.matrix.check("public_claims_valid", self._claims_valid(self.public_token, "public_read", "client_public"))

    def _claims_valid(self, token: str, scope: str, role: str) -> bool:
        claims = jwt.decode(token, options={"verify_signature": False})
        namespace = claims.get(HASURA_CLAIMS, {})
        return (
            claims.get("project_id") == self.settings.project_id
            and claims.get("scope") == scope
            and claims.get("aud") == f"hasura:{self.settings.project_id}"
            and namespace.get("x-hasura-default-role") == role
            and namespace.get("x-hasura-project-id") == self.settings.project_id
        )

    def hook(self, token: str, headers: dict[str, str] | None = None) -> httpx.Response:
        payload = {"headers": {"Authorization": f"Bearer {token}"}}
        if headers:
            payload["headers"].update(headers)
        return self.http.post(self.settings.broker_base_url + "/internal/hasura-auth", json=payload)

    def hasura_enforcement(self) -> None:
        if self.service_token:
            self.matrix.check("hook_authorizes_service", self.hook(self.service_token).status_code == 200)
            response = self.graphql(self.service_token, "query { campaigns(limit: 1) { id } }")
            data = response.json().get("data", {}) if response.status_code == 200 else {}
            self.matrix.check("hasura_service_read", data.get("campaigns") is not None)

            response = self.graphql(self.service_token, "query { payments(limit: 1) { id } }")
            self.matrix.check("financial_table_denied", response.status_code == 200 and "errors" in response.json())

            response = self.graphql(self.service_token, "query { campaigns(limit: 1) { id } }", role="user")
            self.matrix.check("role_header_escalation_denied", response.status_code == 400 or "errors" in response.json())

            self.matrix.check("hook_role_escalation_denied", self.hook(self.service_token, {"X-Hasura-Role": "user"}).status_code == 401)

        if self.public_token:
            response = self.graphql(self.public_token, "query { campaigns(limit: 1) { id } }")
            data = response.json().get("data", {}) if response.status_code == 200 else {}
            self.matrix.check("hasura_public_read", data.get("campaigns") is not None)

    def graphql(self, token: str, query: str, *, role: str | None = None) -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}"}
        if role:
            headers["x-hasura-role"] = role
        return self.http.post(
            self.settings.hasura_graphql_url,
            headers=headers,
            json={"query": query, "variables": {}},
        )

    def audit(self) -> None:
        def decisions_present() -> bool:
            with psycopg.connect(self.settings.database_dsn, connect_timeout=3) as conn:
                return bool(conn.execute("SELECT 1 FROM platform.credential_decisions LIMIT 1").fetchone())

        def events_present() -> bool:
            if not self.service_credential_id:
                return False
            with psycopg.connect(self.settings.database_dsn, connect_timeout=3) as conn:
                return bool(conn.execute("SELECT 1 FROM platform.credential_events WHERE credential_id=%s LIMIT 1", (self.service_credential_id,)).fetchone())

        self.matrix.check("decision_audit_present", decisions_present)
        self.matrix.check("lifecycle_event_present", events_present)

    def cleanup(self) -> None:
        self.matrix.record(
            "cleanup_credentials_registered",
            bool(self.service_credential_id and self.public_credential_id),
        )
        for credential_id in (self.service_credential_id, self.public_credential_id):
            if not credential_id or not self.owner_token:
                continue
            response = self.http.delete(
                self.settings.broker_base_url + "/v1/credentials/" + credential_id,
                headers={"Authorization": f"Bearer {self.owner_token}"},
            )
            self.matrix.check(
                "cleanup_revoked_" + credential_id,
                response.status_code == 200,
            )


def main() -> int:
    simulation = Simulation(Settings.from_env())
    return simulation.run()


if __name__ == "__main__":
    raise SystemExit(main())
