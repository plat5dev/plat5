-- Identity's schema (docs/internals/identity-schema.md).

CREATE TABLE nodes (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL,
    parent_id       TEXT REFERENCES nodes (id),
    root_id         TEXT NOT NULL REFERENCES nodes (id),
    slug            TEXT,
    display_name    TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'deleted', 'purged')),
    rate_limit_tier TEXT,
    deleted_at      TIMESTAMPTZ,
    purge_after     TIMESTAMPTZ,
    deletion_id     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT nodes_rate_limit_tier_root_chk CHECK (parent_id IS NULL OR rate_limit_tier IS NULL),
    CONSTRAINT nodes_root_parent_chk CHECK ((parent_id IS NULL) = (id = root_id)),
    CONSTRAINT nodes_deleted_metadata_chk CHECK (status <> 'deleted' OR (deleted_at IS NOT NULL AND purge_after IS NOT NULL AND deletion_id IS NOT NULL))
);
-- A purged root keeps its slug as a tombstone; a purged node below a root frees it.
CREATE UNIQUE INDEX nodes_slug_uidx ON nodes (COALESCE(parent_id, ''), kind, slug) WHERE slug IS NOT NULL;
CREATE INDEX nodes_slug_pattern_idx ON nodes (COALESCE(parent_id, ''), kind, slug text_pattern_ops) WHERE slug IS NOT NULL;
CREATE INDEX nodes_parent_idx ON nodes (parent_id, kind, status, id);
CREATE INDEX nodes_kind_status_id_idx ON nodes (kind, status, id);
CREATE INDEX nodes_root_id_idx ON nodes (root_id, id);
CREATE INDEX nodes_purge_idx ON nodes (purge_after) WHERE status = 'deleted';
CREATE INDEX nodes_deletion_idx ON nodes (deletion_id) WHERE deletion_id IS NOT NULL;

CREATE TABLE node_ancestors (
    node_id      TEXT NOT NULL REFERENCES nodes (id),
    ancestor_id  TEXT NOT NULL REFERENCES nodes (id),
    depth        INT  NOT NULL,
    PRIMARY KEY (node_id, ancestor_id)
);
CREATE INDEX node_ancestors_ancestor_idx ON node_ancestors (ancestor_id, node_id);

CREATE TABLE principals (
    id              TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('user', 'service_account')),
    user_id         TEXT UNIQUE,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    name            TEXT,
    email           TEXT,
    rate_limit_tier TEXT,
    node_id         TEXT REFERENCES nodes (id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((kind = 'service_account') = (node_id IS NOT NULL)),
    CHECK ((kind = 'user') = (user_id IS NOT NULL)),
    CONSTRAINT principals_rate_limit_tier_user_chk CHECK (kind = 'user' OR rate_limit_tier IS NULL)
);
CREATE INDEX principals_node_idx ON principals (node_id) WHERE node_id IS NOT NULL;

CREATE TABLE idp_links (
    id           TEXT PRIMARY KEY,
    issuer       TEXT NOT NULL,
    subject      TEXT NOT NULL,
    principal_id TEXT NOT NULL REFERENCES principals (id) ON DELETE CASCADE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX idp_links_principal_idx ON idp_links (principal_id);

CREATE TABLE members (
    id            TEXT PRIMARY KEY,
    principal_id  TEXT REFERENCES principals (id) ON DELETE SET NULL,
    -- The member's type outlives its principal: a removed service account
    -- or a deleted user still reads as one.
    member_type   TEXT NOT NULL CHECK (member_type IN ('user', 'service_account')),
    root_id       TEXT NOT NULL REFERENCES nodes (id),
    suspended_at  TIMESTAMPTZ,
    removed_at    TIMESTAMPTZ,
    -- Frozen display_name captured at removal / SA deletion / purge (NULL on GDPR DeleteAccount).
    removed_name  TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Only a removed member loses its principal: an active one always has one.
    CHECK (removed_at IS NOT NULL OR principal_id IS NOT NULL)
);
CREATE UNIQUE INDEX members_active_uidx ON members (principal_id, root_id) WHERE removed_at IS NULL;
CREATE INDEX members_root_idx ON members (root_id, id) WHERE removed_at IS NULL;
CREATE INDEX members_principal_idx ON members (principal_id) WHERE principal_id IS NOT NULL;

CREATE TABLE groups (
    id         TEXT PRIMARY KEY,
    root_id    TEXT NOT NULL REFERENCES nodes (id),
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX groups_root_idx ON groups (root_id, id);

CREATE TABLE group_members (
    group_id   TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    member_id  TEXT NOT NULL REFERENCES members (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, member_id)
);
CREATE INDEX group_members_member_idx ON group_members (member_id);

-- Per-root custom roles (ULID-keyed; never collides with letter-prefixed predefined slugs).
CREATE TABLE custom_roles (
    id           TEXT PRIMARY KEY,
    root_id      TEXT NOT NULL REFERENCES nodes (id),
    display_name TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    permissions  TEXT[] NOT NULL DEFAULT '{}',
    bindable_at  TEXT[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT custom_roles_no_wildcard_perm_chk CHECK (NOT ('*' = ANY(permissions)))
);
CREATE INDEX custom_roles_root_idx ON custom_roles (root_id, id);
CREATE UNIQUE INDEX custom_roles_root_name_uidx ON custom_roles (root_id, lower(display_name));

CREATE TABLE bindings (
    id          TEXT PRIMARY KEY,
    member_id   TEXT REFERENCES members (id),
    group_id    TEXT REFERENCES groups (id) ON DELETE CASCADE,
    node_id     TEXT NOT NULL REFERENCES nodes (id),
    role        TEXT NOT NULL,
    expires_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT bindings_subject_chk CHECK (((member_id IS NOT NULL)::int + (group_id IS NOT NULL)::int) = 1)
);
CREATE UNIQUE INDEX bindings_member_role_uidx ON bindings (member_id, node_id, role) WHERE member_id IS NOT NULL;
CREATE UNIQUE INDEX bindings_group_role_uidx ON bindings (group_id, node_id, role) WHERE group_id IS NOT NULL;
CREATE INDEX bindings_node_idx ON bindings (node_id);

CREATE TABLE user_api_keys (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES principals (user_id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    key_prefix          TEXT NOT NULL,
    key_hash            TEXT NOT NULL UNIQUE,
    allowed_cidrs       TEXT[] NOT NULL DEFAULT '{}',
    allowed_permissions TEXT[] NOT NULL DEFAULT '{}',
    allowed_roots       TEXT[] NOT NULL DEFAULT '{}',
    allow_user_scope    BOOLEAN NOT NULL DEFAULT true,
    allow_tree_scope    BOOLEAN NOT NULL DEFAULT true,
    expires_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT user_api_keys_scope_chk CHECK (allow_user_scope OR allow_tree_scope),
    CONSTRAINT user_api_keys_tree_roots_chk CHECK (allow_tree_scope OR cardinality(allowed_roots) = 0)
);
CREATE INDEX user_api_keys_user_idx ON user_api_keys (user_id);

CREATE TABLE member_api_keys (
    id                  TEXT PRIMARY KEY,
    member_id           TEXT NOT NULL REFERENCES members (id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    key_prefix          TEXT NOT NULL,
    key_hash            TEXT NOT NULL UNIQUE,
    allowed_cidrs       TEXT[] NOT NULL DEFAULT '{}',
    allowed_permissions TEXT[] NOT NULL DEFAULT '{}',
    expires_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX member_api_keys_member_idx ON member_api_keys (member_id);

CREATE TABLE service_account_api_keys (
    id                  TEXT PRIMARY KEY,
    member_id           TEXT NOT NULL REFERENCES members (id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    key_prefix          TEXT NOT NULL,
    key_hash            TEXT NOT NULL UNIQUE,
    allowed_cidrs       TEXT[] NOT NULL DEFAULT '{}',
    allowed_permissions TEXT[] NOT NULL DEFAULT '{}',
    expires_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX service_account_api_keys_member_idx ON service_account_api_keys (member_id);

CREATE TABLE root_security_policies (
    root_id                    TEXT PRIMARY KEY REFERENCES nodes (id),
    allow_personal_keys        BOOLEAN NOT NULL DEFAULT true,
    allow_member_keys          BOOLEAN NOT NULL DEFAULT true,
    allow_service_account_keys BOOLEAN NOT NULL DEFAULT true,
    allowed_cidrs              TEXT[]  NOT NULL DEFAULT '{}',
    required_idp_claims        JSONB   NOT NULL DEFAULT '{}'::jsonb,
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE invites (
    id           TEXT PRIMARY KEY,
    root_id      TEXT NOT NULL REFERENCES nodes (id),
    email        TEXT,
    role         TEXT,
    grants       JSONB NOT NULL DEFAULT '[]',
    token_hash   TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('active', 'redeemed', 'revoked', 'expired')),
    max_uses     INT,
    use_count    INT NOT NULL DEFAULT 0,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX invites_root_idx ON invites (root_id, id);
CREATE INDEX invites_expiry_idx ON invites (expires_at) WHERE status = 'active';

-- Singleton log metadata: DB-generated timeline_id (for deterministic PITR fork
-- detection) and the pruned watermark for admit_invalidations (P4-1, B-2).
CREATE TABLE log_state (
    id          BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    timeline_id TEXT    NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', ''),
    pruned_xid  XID8    NOT NULL DEFAULT '0'::xid8,
    pruned_seq  BIGINT  NOT NULL DEFAULT 0
);
INSERT INTO log_state (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

-- The lifecycle log: lock-free Postgres 17 commit-visibility order (txid, id),
-- append-only, outlives what it names (P4-1).
CREATE TABLE events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    txid        XID8        NOT NULL DEFAULT pg_current_xact_id(),
    type        TEXT        NOT NULL CHECK (type IN (
                    'node.created', 'node.deleted', 'node.restored', 'node.purged',
                    'member.created', 'member.suspended', 'member.reactivated', 'member.removed',
                    'user.created', 'user.suspended', 'user.reactivated', 'user.deleted'
                )),
    kind              TEXT,
    node_id           TEXT,
    parent_id         TEXT,
    creator_member_id TEXT,
    member_id         TEXT,
    member_type       TEXT,
    root_id           TEXT,
    user_id           TEXT,
    request_id        TEXT,
    occurred_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Each type carries its own fields and no others.
    CHECK ((type LIKE 'node.%') = (kind IS NOT NULL AND node_id IS NOT NULL)),
    CHECK ((type LIKE 'member.%') = (member_id IS NOT NULL AND member_type IS NOT NULL)),
    CHECK ((type LIKE 'user.%') = (user_id IS NOT NULL)),
    CHECK ((type LIKE 'user.%') = (root_id IS NULL)),
    CHECK (type LIKE 'node.%' OR (kind IS NULL AND node_id IS NULL AND parent_id IS NULL)),
    CHECK (type = 'node.created' OR creator_member_id IS NULL),
    CHECK (type LIKE 'member.%' OR (member_id IS NULL AND member_type IS NULL)),
    CHECK (member_type IS NULL OR member_type IN ('user', 'service_account'))
);
CREATE INDEX events_txid_id_idx ON events (txid, id);

-- Lock-free commit-visibility ordered admit cache invalidations for gateway
-- replicas (docs/reference/api/internal.md#admit-invalidations).
CREATE TABLE admit_invalidations (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    txid        XID8        NOT NULL DEFAULT pg_current_xact_id(),
    scope       TEXT        NOT NULL CHECK (scope IN ('key', 'user', 'member', 'root')),
    target      TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX admit_invalidations_txid_id_idx ON admit_invalidations (txid, id);
CREATE INDEX admit_invalidations_created_idx ON admit_invalidations (created_at);
