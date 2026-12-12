-- Expand: allow the `listing.changed` event type (a listing that stays listed but whose return
-- codes changed or whose severity rose). The new constraint only widens the old one, so a
-- replica still running the previous release keeps writing valid rows during a rolling deploy.
-- Existing rows already satisfy it; validation is a single scan of `events`.

ALTER TABLE events DROP CONSTRAINT events_type_check;
ALTER TABLE events ADD CONSTRAINT events_type_check CHECK (
    type IN (
        'listing.listed', 'listing.cleared', 'listing.changed', 'rbl.health_changed', 'scan.failed'
    )
);
