BEGIN;

ALTER TABLE platform.api_credentials
    ADD COLUMN created_by_user_id uuid,
    ADD COLUMN owner_user_id uuid,
    ADD COLUMN authorization_source text NOT NULL DEFAULT 'operator'
        CHECK (authorization_source IN ('operator', 'nhost_jwt')),
    ADD COLUMN name text,
    ADD COLUMN expires_at timestamptz,
    ADD COLUMN rotated_from text;

CREATE INDEX api_credentials_owner_status_idx
    ON platform.api_credentials(owner_user_id, status);
CREATE INDEX api_credentials_expiry_idx
    ON platform.api_credentials(expires_at);

CREATE TABLE platform.credential_events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    event text NOT NULL CHECK (event IN ('created', 'rotated', 'revoked', 'expired')),
    credential_id text NOT NULL,
    actor_user_id uuid,
    project_id char(26) NOT NULL,
    authorization_source text NOT NULL,
    detail text,
    FOREIGN KEY (credential_id) REFERENCES platform.api_credentials(credential_id)
        ON DELETE RESTRICT,
    FOREIGN KEY (project_id) REFERENCES platform.projects(id) ON DELETE RESTRICT,
    CHECK (authorization_source IN ('operator', 'nhost_jwt'))
);

CREATE INDEX credential_events_credential_time_idx
    ON platform.credential_events(credential_id, occurred_at DESC);
CREATE INDEX credential_events_project_time_idx
    ON platform.credential_events(project_id, occurred_at DESC);

REVOKE ALL ON platform.credential_events FROM PUBLIC;
GRANT USAGE ON SCHEMA platform TO nhost_broker;
GRANT INSERT ON platform.credential_events TO nhost_broker;

COMMENT ON COLUMN platform.api_credentials.created_by_user_id IS
    'Nhost user UUID that created this credential; nullable for legacy rows';
COMMENT ON COLUMN platform.api_credentials.owner_user_id IS
    'Nhost user UUID whose active membership authorizes this credential';
COMMENT ON COLUMN platform.api_credentials.authorization_source IS
    'How lifecycle authorization was performed: operator or Nhost JWT';

COMMIT;
