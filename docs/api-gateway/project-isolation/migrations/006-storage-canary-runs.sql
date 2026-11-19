BEGIN;

-- Append-only canary result trail. One row per check step; the prober
-- (canary_prober role) may only append, never read or alter history.
-- Never stores tokens, passwords, or object bytes — only identifiers,
-- pass/fail, latency, and short details.
CREATE TABLE platform.storage_canary_runs (
    run_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    tier text NOT NULL CHECK (tier IN ('staging', 'production')),
    step text NOT NULL,
    ok boolean NOT NULL,
    latency_ms integer,
    detail text
);

CREATE INDEX storage_canary_runs_time_idx
    ON platform.storage_canary_runs(occurred_at DESC);
CREATE INDEX storage_canary_runs_tier_time_idx
    ON platform.storage_canary_runs(tier, occurred_at DESC);

REVOKE ALL ON platform.storage_canary_runs FROM PUBLIC;
GRANT USAGE ON SCHEMA platform TO canary_prober;
GRANT INSERT ON platform.storage_canary_runs TO canary_prober;

COMMENT ON TABLE platform.storage_canary_runs IS
    'Durable trail of storage canary checks; alert on consecutive failures per tier';

COMMIT;
