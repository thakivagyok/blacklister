-- Expand: allow the `listing.changed` event type (a listing that stays listed but whose return
-- codes changed or whose severity rose).
--
-- SQLite cannot alter a CHECK constraint, so `events` is rebuilt with the wider constraint
-- (https://www.sqlite.org/lang_altertable.html#otheralter): create the new table, copy every
-- row, drop the old table, rename, recreate the indexes. No other table, view or trigger
-- references `events`. The change is compatible: the previous release writes only types the
-- new constraint accepts. Migrations run in a transaction, after the automatic backup.

CREATE TABLE events_new (
    id          TEXT    NOT NULL PRIMARY KEY,
    type        TEXT    NOT NULL
        CHECK (type IN (
            'listing.listed', 'listing.cleared', 'listing.changed', 'rbl.health_changed',
            'scan.failed'
        )),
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

INSERT INTO events_new (
    id, type, occurred_at, source, family, ip, rbl_id, scan_id, from_state, to_state, severity,
    body
)
SELECT id, type, occurred_at, source, family, ip, rbl_id, scan_id, from_state, to_state, severity,
       body
FROM events;

DROP TABLE events;
ALTER TABLE events_new RENAME TO events;

CREATE INDEX events_time ON events (occurred_at, id);
CREATE INDEX events_scan ON events (scan_id, occurred_at, id) WHERE scan_id IS NOT NULL;
CREATE INDEX events_ip ON events (family, ip, occurred_at) WHERE ip IS NOT NULL;
CREATE INDEX events_rbl ON events (rbl_id, occurred_at) WHERE rbl_id IS NOT NULL;
