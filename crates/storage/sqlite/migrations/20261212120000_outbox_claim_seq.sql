-- Claim tokens of the outbox (expand-only).
--
-- `claim_seq` counts the claims of a row and never decreases (not on retry, release or
-- revive). Every claim increments it and hands the new value to the dispatcher as its claim
-- token; recording a result or releasing the claim requires the row to be `sending` with that
-- value, so the late result of a send that outlived its claim cannot overwrite the outcome of
-- the attempt that reclaimed the row. Existing rows start at 0; a row that is `sending` at
-- upgrade time is reclaimed once its lock expires (its old claim had no token to present).
ALTER TABLE notifications
    ADD COLUMN claim_seq INTEGER NOT NULL DEFAULT 0 CHECK (claim_seq >= 0);
