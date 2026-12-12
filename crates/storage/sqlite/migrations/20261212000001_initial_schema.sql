-- Initial schema of the SQLite backend (plan section 4).
--
-- Conventions:
-- - Every table is STRICT.
-- - Ids are UUIDv7 in lowercase hyphenated text, so text order equals id order.
-- - Timestamps are RFC 3339 UTC text with exactly nine fractional digits
--   (`2026-12-12T00:00:00.000000000Z`), so text order equals time order.
-- - JSON columns hold text checked with `json_valid`.
-- - Addresses are `family` (4 or 6) plus a 16-byte big-endian BLOB; IPv4 addresses are stored
--   IPv4-mapped (`::ffff:a.b.c.d`). Byte order equals numeric order, so range lookups such as
--   "which target contains this address" use an index.
-- - Booleans are INTEGER 0/1.

CREATE TABLE targets (
    id          TEXT    NOT NULL PRIMARY KEY,
    cidr        TEXT    NOT NULL UNIQUE,
    family      INTEGER NOT NULL CHECK (family IN (4, 6)),
    net_start   BLOB    NOT NULL CHECK (length(net_start) = 16),
    net_end     BLOB    NOT NULL CHECK (length(net_end) = 16),
    labels      TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(labels) AND json_type(labels) = 'array'),
    description TEXT,
    enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL,
    CHECK (net_start <= net_end)
) STRICT;

-- Coverage lookups: enabled targets whose range contains an address.
CREATE INDEX targets_range ON targets (family, net_start, net_end) WHERE enabled = 1;

CREATE TABLE rbls (
    id                TEXT    NOT NULL PRIMARY KEY,
    zone              TEXT    NOT NULL UNIQUE,
    name              TEXT    NOT NULL,
    families          TEXT    NOT NULL CHECK (json_valid(families)),
    listed_codes      TEXT    NOT NULL CHECK (json_valid(listed_codes)),
    error_codes       TEXT    NOT NULL CHECK (json_valid(error_codes)),
    ignored_codes     TEXT    NOT NULL CHECK (json_valid(ignored_codes)),
    fetch_txt         INTEGER NOT NULL CHECK (fetch_txt IN (0, 1)),
    confirm_listed    INTEGER NOT NULL CHECK (confirm_listed BETWEEN 1 AND 255),
    confirm_cleared   INTEGER NOT NULL CHECK (confirm_cleared BETWEEN 1 AND 255),
    max_qps           INTEGER NOT NULL CHECK (max_qps BETWEEN 1 AND 4294967295),
    max_concurrency   INTEGER NOT NULL CHECK (max_concurrency BETWEEN 1 AND 4294967295),
    health_overrides  TEXT    NOT NULL CHECK (json_valid(health_overrides)),
    enabled           INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    source            TEXT    NOT NULL CHECK (source IN ('builtin', 'custom')),
    health            TEXT    NOT NULL CHECK (health IN ('unknown', 'up', 'down')),
    health_reason     TEXT,
    health_checked_at TEXT,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL
) STRICT;

CREATE TABLE rbl_probes (
    seq         INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    rbl_id      TEXT    NOT NULL REFERENCES rbls (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL,
    address     TEXT    NOT NULL,
    outcome     TEXT    NOT NULL CHECK (json_valid(outcome)),
    passed      INTEGER NOT NULL CHECK (passed IN (0, 1)),
    detail      TEXT,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    at          TEXT    NOT NULL
) STRICT;

CREATE INDEX rbl_probes_history ON rbl_probes (rbl_id, at, seq);
CREATE INDEX rbl_probes_at ON rbl_probes (at);

CREATE TABLE listing_state (
    family             INTEGER NOT NULL CHECK (family IN (4, 6)),
    ip                 BLOB    NOT NULL CHECK (length(ip) = 16),
    rbl_id             TEXT    NOT NULL REFERENCES rbls (id) ON DELETE CASCADE,
    status             TEXT    NOT NULL CHECK (status IN ('unknown', 'listed', 'not_listed')),
    since              TEXT,
    pending_status     TEXT CHECK (pending_status IN ('unknown', 'listed', 'not_listed')),
    pending_count      INTEGER CHECK (pending_count BETWEEN 0 AND 255),
    pending_since      TEXT,
    consecutive_errors INTEGER NOT NULL CHECK (consecutive_errors >= 0),
    severity           TEXT CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    last_checked_at    TEXT,
    last_success_at    TEXT,
    last_answer        TEXT CHECK (json_valid(last_answer)),
    last_error         TEXT CHECK (json_valid(last_error)),
    -- No foreign key: scan runs are pruned by retention long before listing rows.
    last_scan_id       TEXT,
    PRIMARY KEY (family, ip, rbl_id),
    CHECK ((pending_status IS NULL) = (pending_count IS NULL)
        AND (pending_status IS NULL) = (pending_since IS NULL))
) STRICT, WITHOUT ROWID;

-- Listed rows per RBL (mass-clear guard, stats, `status=listed` listings).
CREATE INDEX listing_state_listed ON listing_state (rbl_id, family, ip) WHERE status = 'listed';
CREATE INDEX listing_state_rbl ON listing_state (rbl_id);
CREATE INDEX listing_state_recent ON listing_state (since DESC, family, ip, rbl_id);

CREATE TABLE scan_runs (
    id                  TEXT    NOT NULL PRIMARY KEY,
    trigger             TEXT    NOT NULL
        CHECK (trigger IN ('startup', 'schedule', 'catchup', 'manual', 'baseline')),
    status              TEXT    NOT NULL
        CHECK (status IN ('running', 'completed', 'failed', 'cancelled', 'interrupted')),
    notify              INTEGER NOT NULL CHECK (notify IN (0, 1)),
    requested_by        TEXT,
    scope               TEXT    NOT NULL CHECK (json_valid(scope)),
    lease_epoch         INTEGER NOT NULL CHECK (lease_epoch >= 0),
    started_at          TEXT    NOT NULL,
    finished_at         TEXT,
    ips_total           INTEGER NOT NULL DEFAULT 0,
    checks_total        INTEGER NOT NULL DEFAULT 0,
    checks_done         INTEGER NOT NULL DEFAULT 0,
    listed              INTEGER NOT NULL DEFAULT 0,
    not_listed          INTEGER NOT NULL DEFAULT 0,
    errors              INTEGER NOT NULL DEFAULT 0,
    skipped             INTEGER NOT NULL DEFAULT 0,
    transitions         INTEGER NOT NULL DEFAULT 0,
    error               TEXT,
    CHECK ((status = 'running') = (finished_at IS NULL))
) STRICT;

-- At most one running scan, enforced by the database.
CREATE UNIQUE INDEX scan_runs_one_running ON scan_runs (status) WHERE status = 'running';
CREATE INDEX scan_runs_started ON scan_runs (started_at, id);
CREATE INDEX scan_runs_finished ON scan_runs (finished_at) WHERE finished_at IS NOT NULL;

CREATE TABLE events (
    id          TEXT    NOT NULL PRIMARY KEY,
    type        TEXT    NOT NULL
        CHECK (type IN ('listing.listed', 'listing.cleared', 'rbl.health_changed', 'scan.failed')),
    occurred_at TEXT    NOT NULL,
    source      TEXT    NOT NULL CHECK (source IN ('scan', 'baseline', 'legacy', 'health')),
    family      INTEGER CHECK (family IN (4, 6)),
    ip          BLOB    CHECK (length(ip) = 16),
    -- No foreign keys: events outlive both their RBL (they keep a snapshot of the zone) and
    -- their scan run (retention 400 versus 90 days).
    rbl_id      TEXT,
    scan_id     TEXT,
    from_state  TEXT,
    to_state    TEXT,
    severity    TEXT CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    -- The typed event body (`{"type": .., "data": ..}`), the source of truth for reads.
    body        TEXT    NOT NULL CHECK (json_valid(body)),
    CHECK ((family IS NULL) = (ip IS NULL))
) STRICT;

CREATE INDEX events_time ON events (occurred_at, id);
CREATE INDEX events_scan ON events (scan_id, occurred_at, id) WHERE scan_id IS NOT NULL;
CREATE INDEX events_ip ON events (family, ip, occurred_at) WHERE ip IS NOT NULL;
CREATE INDEX events_rbl ON events (rbl_id, occurred_at) WHERE rbl_id IS NOT NULL;

CREATE TABLE leases (
    name       TEXT    NOT NULL PRIMARY KEY,
    holder_id  TEXT    NOT NULL,
    epoch      INTEGER NOT NULL CHECK (epoch >= 1),
    expires_at TEXT    NOT NULL
) STRICT;

CREATE TABLE channels (
    id         TEXT    NOT NULL PRIMARY KEY,
    name       TEXT    NOT NULL,
    kind       TEXT    NOT NULL CHECK (kind IN ('email', 'slack', 'webhook')),
    config     TEXT    NOT NULL CHECK (json_valid(config)),
    -- Versioned AES-256-GCM envelope; storage never sees plaintext.
    secret     BLOB,
    filter     TEXT    NOT NULL CHECK (json_valid(filter)),
    digest     INTEGER NOT NULL CHECK (digest IN (0, 1)),
    enabled    INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at TEXT    NOT NULL,
    updated_at TEXT    NOT NULL
) STRICT;

CREATE TABLE notifications (
    id               TEXT    NOT NULL PRIMARY KEY,
    channel_id       TEXT    NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    dedupe_key       TEXT    NOT NULL,
    payload          TEXT    NOT NULL CHECK (json_valid(payload)),
    status           TEXT    NOT NULL
        CHECK (status IN ('pending', 'sending', 'delivered', 'dead', 'suppressed')),
    attempts         INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at  TEXT    NOT NULL,
    locked_until     TEXT,
    last_error       TEXT,
    last_http_status INTEGER CHECK (last_http_status BETWEEN 0 AND 65535),
    created_at       TEXT    NOT NULL,
    delivered_at     TEXT,
    UNIQUE (channel_id, dedupe_key)
) STRICT;

-- Claiming: due pending rows and sending rows with an expired lock.
CREATE INDEX notifications_claim ON notifications (status, next_attempt_at, id)
    WHERE status IN ('pending', 'sending');
CREATE INDEX notifications_created ON notifications (created_at, id);

CREATE TABLE delivery_attempts (
    seq             INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    notification_id TEXT    NOT NULL REFERENCES notifications (id) ON DELETE CASCADE,
    attempt         INTEGER NOT NULL CHECK (attempt >= 0),
    started_at      TEXT    NOT NULL,
    duration_ms     INTEGER NOT NULL CHECK (duration_ms >= 0),
    outcome         TEXT    NOT NULL CHECK (outcome IN ('delivered', 'retryable', 'permanent')),
    http_status     INTEGER CHECK (http_status BETWEEN 0 AND 65535),
    error           TEXT
) STRICT;

CREATE INDEX delivery_attempts_notification ON delivery_attempts (notification_id, started_at, seq);
CREATE INDEX delivery_attempts_started ON delivery_attempts (started_at);

CREATE TABLE api_keys (
    id           TEXT NOT NULL PRIMARY KEY,
    key_id       TEXT NOT NULL UNIQUE,
    hash         BLOB NOT NULL,
    pepper_id    TEXT NOT NULL,
    scopes       TEXT NOT NULL CHECK (json_valid(scopes) AND json_type(scopes) = 'array'),
    name         TEXT NOT NULL,
    expires_at   TEXT,
    revoked_at   TEXT,
    last_used_at TEXT,
    created_at   TEXT NOT NULL
) STRICT;

CREATE TABLE audit_log (
    id           TEXT NOT NULL PRIMARY KEY,
    -- No foreign key: the trail must survive whatever happens to the key.
    actor_key_id TEXT,
    action       TEXT NOT NULL,
    resource     TEXT NOT NULL,
    resource_id  TEXT,
    diff         TEXT CHECK (json_valid(diff)),
    at           TEXT NOT NULL
) STRICT;

CREATE INDEX audit_log_at ON audit_log (at, id);
CREATE INDEX audit_log_resource ON audit_log (resource, resource_id, at);
