"""Static guardrails: object storage stays inside the defined bounds.

MinIO is the fundamental object store and storage access is user-role only:
no machine credential (public/service, any scope) may gain storage.files
permissions through the metadata scripts, and the broker mints no
storage-bearing claims.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [
    ROOT / "docs/api-gateway/project-isolation/apply-live-storage-metadata.py",
    ROOT / "docs/api-gateway/project-isolation/apply-stage-storage-metadata.py",
]

MACHINE_ROLES = ("client_public", "service_reader", "service_writer")


def test_storage_metadata_grants_user_role_only():
    for script in SCRIPTS:
        src = script.read_text()
        for role in MACHINE_ROLES:
            assert f"'role':'{role}'" not in src.replace(" ", ""), (
                f"{script.name}: machine role {role} in storage metadata"
            )


def test_broker_mints_no_storage_claims():
    for path in (
        ROOT / "broker" / "tokens.py",
        ROOT / "broker" / "app.py",
        ROOT / "broker" / "ratelimit.py",
        *(ROOT / "broker" / "keys").glob("*.py"),
    ):
        src = path.read_text()
        assert "storage" not in src.lower(), f"broker/{module} references storage"
