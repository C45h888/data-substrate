from __future__ import annotations

from typing import Any, Protocol

class CredentialRepository(Protocol):
    def get(self, credential_id: str) -> dict[str, Any] | None: ...


class KeyLifecycleRepository(Protocol):
    def get_project(self, project_id: str) -> dict[str, Any] | None: ...

    def get_active_membership(
        self, project_id: str, user_id: str
    ) -> dict[str, Any] | None: ...

    def get_credential(self, credential_id: str) -> dict[str, Any] | None: ...

    def create_credential(self, record: dict[str, Any]) -> dict[str, Any]: ...

    def revoke_credential(
        self, credential_id: str, principal: dict[str, Any]
    ) -> bool: ...

    def record_event(self, event: dict[str, Any]) -> None: ...


class PostgresKeyLifecycleRepository:
    """Only module in the broker permitted to mutate API key state."""

    def __init__(self, dsn: str):
        self.dsn = dsn

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2) as conn:
            return conn.execute(
                "SELECT id FROM platform.projects WHERE id=%s", (project_id,)
            ).fetchone()

    def get_active_membership(
        self, project_id: str, user_id: str
    ) -> dict[str, Any] | None:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2) as conn:
            return conn.execute(
                """
                SELECT membership_role
                FROM platform.project_memberships
                WHERE project_id=%s AND user_id=%s::uuid AND status='active'
                """,
                (project_id, user_id),
            ).fetchone()

    def get_credential(self, credential_id: str) -> dict[str, Any] | None:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2) as conn:
            return conn.execute(
                """
                SELECT credential_id, project_id, credential_kind, secret_hash,
                       status, revoked_at, scopes, expires_at, owner_user_id
                FROM platform.api_credentials
                WHERE credential_id=%s
                """,
                (credential_id,),
            ).fetchone()

    def create_credential(self, record: dict[str, Any]) -> dict[str, Any]:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2) as conn:
            row = conn.execute(
                """
                INSERT INTO platform.api_credentials
                    (credential_id, project_id, credential_kind, secret_hash,
                     scopes, created_by_user_id, owner_user_id, authorization_source,
                     name, expires_at)
                VALUES (%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)
                RETURNING credential_id, project_id, credential_kind, scopes,
                          created_by_user_id, owner_user_id, authorization_source,
                          name, expires_at
                """,
                (
                    record["credential_id"],
                    record["project_id"],
                    record["credential_kind"],
                    record["secret_hash"],
                    record["scopes"],
                    record["created_by_user_id"],
                    record["owner_user_id"],
                    record["authorization_source"],
                    record.get("name"),
                    record.get("expires_at"),
                ),
            ).fetchone()
            conn.commit()
            return dict(row)

    def revoke_credential(
        self, credential_id: str, principal: dict[str, Any]
    ) -> bool:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2) as conn:
            changed = conn.execute(
                """
                UPDATE platform.api_credentials
                   SET status='revoked', revoked_at=now()
                 WHERE credential_id=%s AND status='active'
                   AND project_id=%s
                   AND EXISTS (
                       SELECT 1 FROM platform.project_memberships
                        WHERE project_id=%s
                          AND user_id=%s::uuid
                          AND status='active'
                          AND membership_role='owner'
                   )
                """,
                (credential_id, principal["project_id"], principal["project_id"], principal["user_id"]),
            ).rowcount
            conn.commit()
            return changed == 1

    def record_event(self, event: dict[str, Any]) -> None:
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=2) as conn:
            conn.execute(
                """
                INSERT INTO platform.credential_events
                    (event, credential_id, actor_user_id, project_id,
                     authorization_source, detail)
                VALUES (%s,%s,%s::uuid,%s,%s,%s)
                """,
                (
                    event["event"],
                    event["credential_id"],
                    event["actor_user_id"],
                    event["project_id"],
                    event["authorization_source"],
                    event.get("detail"),
                ),
            )
            conn.commit()
