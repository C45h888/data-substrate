"""Static guardrails: service_writer stays inside the approved scoped set.

Parses the Hasura metadata scripts as text. Any writer permission touching a
denied table, or a writer insert/update missing the project fence, fails.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [
    ROOT / "docs/api-gateway/project-isolation/apply-live-metadata.py",
    ROOT / "docs/api-gateway/project-isolation/apply-stage-metadata.py",
]

# Owner decision: content tables plus campaigns. campaign_progress is a view.
ALLOWED_WRITER_TABLES = {"events", "galleries", "gallery_images", "static_pages", "campaigns"}
DENIED_TABLES = {
    "donations", "donors", "payments", "receipts", "payment_providers",
    "payment_document_assets", "idempotency_keys", "webhook_events",
    "failure_states", "audit_events", "contact_information",
    "trust_identities", "campaign_progress",
}


def _writer_block(src: str) -> str:
    return src[src.index("service_writer"):]


def test_writer_tables_match_allowlist():
    for script in SCRIPTS:
        block = _writer_block(script.read_text())
        assert "writer_tables" in block
        for table in sorted(ALLOWED_WRITER_TABLES):
            assert table in block, f"{script.name}: allowlisted table {table} missing"
        for table in sorted(DENIED_TABLES):
            assert f"'{table}'" not in block and f'"{table}"' not in block, (
                f"{script.name}: denied table {table} inside writer scope"
            )


def test_writer_ops_carry_project_fence_and_preset():
    for script in SCRIPTS:
        block = _writer_block(script.read_text())
        assert block.count("pg_create_insert_permission") >= 1
        assert block.count("pg_create_update_permission") >= 1
        # Every writer insert binds project_id from the session preset.
        assert "'project_id':'x-hasura-project-id'" in block.replace(" ", ""), (
            f"{script.name}: writer insert missing project preset"
        )
        assert "X-Hasura-Project-Id" in block


def test_broker_scope_map_unchanged():
    tokens_src = (ROOT / "broker" / "tokens.py").read_text()
    assert '"service_write": WRITER_ROLE' in tokens_src
    assert "KIND_ALLOWED_SCOPES" in tokens_src
