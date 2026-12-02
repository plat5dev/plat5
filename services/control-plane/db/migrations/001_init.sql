-- The config, one revision per apply. The head is the current revision; an
-- apply locks its row, so writes are serialized and head order is commit order.
-- Readers long-poll on it.
CREATE TABLE IF NOT EXISTS config_head (
    id       BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    revision BIGINT NOT NULL
);

INSERT INTO config_head (id, revision) VALUES (true, 0) ON CONFLICT (id) DO NOTHING;

-- `config` is the source, the flat config as sent, so a pull gives back what
-- was applied. `gateway`, `identity`, and `services` are the bodies the feeds
-- serve, expanded at apply with defaults filled in, without their revision: a
-- feed read expands nothing. `summary` is the plan's summary.
CREATE TABLE IF NOT EXISTS config_revisions (
    revision          BIGINT PRIMARY KEY,
    config            JSONB NOT NULL,
    gateway           JSONB NOT NULL,
    identity          JSONB NOT NULL,
    services          JSONB NOT NULL,
    summary           JSONB NOT NULL,
    request_id        TEXT NOT NULL,
    actor_type        TEXT,
    actor_issuer      TEXT,
    actor_issuer_name TEXT,
    actor_subject     TEXT,
    change_reason     TEXT,
    change_ref        TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The latest report of each reader replica (gateway or identity), sent on its
-- long poll: the revision it serves, and the last one it refused with why.
-- `GET /status` lists the replicas seen in the last minute.
CREATE TABLE IF NOT EXISTS reader_replicas (
    reader  TEXT NOT NULL CHECK (reader IN ('gateway', 'identity')),
    replica TEXT NOT NULL,
    loaded  BIGINT NOT NULL,
    refused BIGINT,
    reason  TEXT,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (reader, replica)
);
