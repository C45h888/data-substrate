#!/usr/bin/env python3
"""Create/revoke project credentials through the broker key lifecycle service.

The CLI is the operator-facing adapter. It requires a privileged DSN only at
run time and performs no direct credential SQL itself.
"""
import argparse
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from broker.keys.errors import CredentialDenied, CredentialNotFound
from broker.keys.models import CredentialPrincipal, CredentialRequest
from broker.keys.repository import PostgresKeyLifecycleRepository
from broker.keys.service import KeyLifecycleService



def main() -> int:
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--create", choices=("public", "service"))
    action.add_argument("--revoke", metavar="CREDENTIAL_ID")
    parser.add_argument("--project-id")
    parser.add_argument("--created-by-user-id", help="Nhost user UUID taking ownership")
    parser.add_argument("--membership-role", default="owner", choices=("owner", "member", "read_only"))
    parser.add_argument("--name")
    parser.add_argument("--expires-at", help="ISO-8601 timestamp; omit for no expiry")
    parser.add_argument(
        "--scopes",
        default=None,
        help="Comma-separated scopes (public: public_read only; service: service_read plus optional public_read,service_write)",
    )
    args = parser.parse_args()
    dsn = os.environ.get("BROKER_KEY_ADMIN_DATABASE_URL")
    if not dsn:
        print("BROKER_KEY_ADMIN_DATABASE_URL must be supplied in the operator environment.", file=sys.stderr)
        return 2

    if not args.created_by_user_id:
        parser.error("--created-by-user-id is required")
    if args.create and not args.project_id:
        parser.error("--project-id is required with --create")

    principal = CredentialPrincipal(args.created_by_user_id, args.membership_role)
    service = KeyLifecycleService(PostgresKeyLifecycleRepository(dsn))
    try:
        if args.revoke:
            service.revoke(args.revoke, principal, authorization_source="operator")
            print("REVOKE=OK; existing tokens are rejected by the auth hook.")
            return 0

        expires_at = datetime.fromisoformat(args.expires_at) if args.expires_at else None
        scopes = tuple(s.strip() for s in args.scopes.split(",") if s.strip()) if args.scopes else ()
        issued = service.issue(
            CredentialRequest(
                project_id=args.project_id,
                credential_kind=args.create,
                scopes=scopes,
                principal=principal,
                name=args.name,
                expires_at=expires_at,
            ),
            authorization_source="operator",
        )
    except CredentialNotFound as exc:
        print(f"KEY_CREATE=FAILED; {exc}")
        return 1
    except CredentialDenied as exc:
        print(f"KEY_CREATE=FAILED; {exc}")
        return 1

    if issued.secret:
        print("KEY_CREATE=OK; credential_id=" + issued.credential_id)
        print("KEY_SECRET=" + issued.secret)
        print("Store the secret in the trusted server's secret manager; it cannot be shown again.")
    else:
        print("KEY_CREATE=OK; public_key=" + issued.credential_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
